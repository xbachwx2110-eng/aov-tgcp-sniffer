/*
 * tgcp_sniffer.m — Diagnostic TGCP Lobby Packet Logger (.dylib for iOS IPA)
 *
 * Hooks tgcpapi_send / tgcpapi_recv inside UnityFramework to log decrypted
 * CSPKG MsgID + hex payload into Documents/tgcp_sniff.log inside the app sandbox.
 *
 * Build on macOS / GitHub Actions (macos-latest):
 *   xcrun -sdk iphoneos clang -arch arm64 -shared -fobjc-arc \
 *     -framework Foundation -framework UIKit \
 *     -Wl,-install_name,@executable_path/Frameworks/tgcp_sniffer.dylib \
 *     -o tgcp_sniffer.dylib tgcp_sniffer.m
 */

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Optional ElleKit / Substitute / CydiaSubstrate hooker resolved at runtime
typedef void (*MSHookFunction_t)(void *symbol, void *replace, void **result);

typedef int (*tgcpapi_send_t)(void *handle, const char *buf, int len, int timeout);
typedef int (*tgcpapi_recv_t)(void *handle, char *buf, int *len, int timeout);

static tgcpapi_send_t orig_tgcpapi_send = NULL;
static tgcpapi_recv_t orig_tgcpapi_recv = NULL;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log_fp = NULL;

static void ensure_log_open(void) {
    if (g_log_fp) return;
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = paths.firstObject ?: @"/tmp";
    NSString *logPath = [docDir stringByAppendingPathComponent:@"tgcp_sniff.log"];
    g_log_fp = fopen(logPath.UTF8String, "a");
    if (g_log_fp) {
        fprintf(g_log_fp, "=== tgcp_sniffer initialized ===\n");
        fflush(g_log_fp);
    }
}

static void log_packet(const char *dir, const uint8_t *buf, int len) {
    if (!buf || len <= 0) return;

    // Extract CSPKG MsgID (commonly 4-byte or 2-byte header depending on framing;
    // log first 64 bytes hex so we can identify both framing and MsgID cleanly)
    int dump_len = len > 96 ? 96 : len;
    char hex[96 * 2 + 1];
    for (int i = 0; i < dump_len; i++) {
        snprintf(hex + i * 2, 3, "%02x", buf[i]);
    }
    hex[dump_len * 2] = '\0';

    uint32_t u0 = (len >= 4)
        ? ((uint32_t)buf[0] << 24 | (uint32_t)buf[1] << 16 | (uint32_t)buf[2] << 8 | buf[3])
        : 0;
    uint32_t u4 = (len >= 8)
        ? ((uint32_t)buf[4] << 24 | (uint32_t)buf[5] << 16 | (uint32_t)buf[6] << 8 | buf[7])
        : 0;

    pthread_mutex_lock(&g_log_lock);
    ensure_log_open();
    if (g_log_fp) {
        fprintf(g_log_fp, "[%s] len=%d u0=%u u4=%u hex=%s\n", dir, len, u0, u4, hex);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_lock);
}

static int hook_tgcpapi_send(void *handle, const char *buf, int len, int timeout) {
    if (buf && len > 0) {
        log_packet("SEND", (const uint8_t *)buf, len);
    }
    return orig_tgcpapi_send ? orig_tgcpapi_send(handle, buf, len, timeout) : -1;
}

static int hook_tgcpapi_recv(void *handle, char *buf, int *len, int timeout) {
    int ret = orig_tgcpapi_recv ? orig_tgcpapi_recv(handle, buf, len, timeout) : -1;
    if (ret >= 0 && buf && len && *len > 0) {
        log_packet("RECV", (const uint8_t *)buf, *len);
    }
    return ret;
}

static MSHookFunction_t find_hooker(void) {
    const char *libs[] = {
        "@executable_path/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
        "@executable_path/Frameworks/libellekit.dylib",
        "/usr/lib/libellekit.dylib",
        "/usr/lib/libsubstitute.dylib",
        "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
        NULL
    };
    for (int i = 0; libs[i]; i++) {
        void *h = dlopen(libs[i], RTLD_NOW | RTLD_GLOBAL);
        if (h) {
            void *fn = dlsym(h, "MSHookFunction");
            if (fn) return (MSHookFunction_t)fn;
        }
    }
    void *fn = dlsym(RTLD_DEFAULT, "MSHookFunction");
    return (MSHookFunction_t)fn;
}

static void install_hooks(void) {
    MSHookFunction_t hook_fn = find_hooker();
    if (!hook_fn) {
        pthread_mutex_lock(&g_log_lock);
        ensure_log_open();
        if (g_log_fp) {
            fprintf(g_log_fp, "[WARN] MSHookFunction not found (inject CydiaSubstrate/libellekit)\n");
            fflush(g_log_fp);
        }
        pthread_mutex_unlock(&g_log_lock);
        return;
    }

    void *uf = dlopen("@executable_path/Frameworks/UnityFramework.framework/UnityFramework", RTLD_NOLOAD);
    if (!uf) uf = RTLD_DEFAULT;

    void *sym_send = dlsym(uf, "tgcpapi_send");
    void *sym_recv = dlsym(uf, "tgcpapi_recv");

    if (sym_send) {
        hook_fn(sym_send, (void *)hook_tgcpapi_send, (void **)&orig_tgcpapi_send);
    }
    if (sym_recv) {
        hook_fn(sym_recv, (void *)hook_tgcpapi_recv, (void **)&orig_tgcpapi_recv);
    }

    pthread_mutex_lock(&g_log_lock);
    ensure_log_open();
    if (g_log_fp) {
        fprintf(g_log_fp, "[INFO] Hooked send=%p recv=%p\n", sym_send, sym_recv);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_lock);
}

__attribute__((constructor))
static void tgcp_sniffer_ctor(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        install_hooks();
    });
}
