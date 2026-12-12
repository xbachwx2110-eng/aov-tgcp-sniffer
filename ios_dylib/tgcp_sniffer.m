/*
 * tgcp_sniffer.m — Safe Jailed-iOS Diagnostic Logger + Crash Catcher (.dylib)
 *
 * - Safe on non-jailbroken iOS (ESign / Sideloadly / Feather / TrollStore):
 *   Uses pure Mach-O symbol rebinding (fishhook) — NO code-page patching / W^X.
 * - Installs crash handlers (NSException + POSIX signals) -> Documents/tgcp_crash.log
 * - Logs non-HTTP socket connect/send/recv + optional tgcpapi hooks -> Documents/tgcp_sniff.log
 */

#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Minimal embedded fishhook (BSD-3-Clause, Facebook) for safe GOT rebinding
// ---------------------------------------------------------------------------
struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

struct rebindings_entry {
    struct rebinding *rebindings;
    size_t rebindings_nel;
    struct rebindings_entry *next;
};

static struct rebindings_entry *_rebindings_head = NULL;

#ifdef __LP64__
typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;
#define LC_SEGMENT_ARCH_DEPENDENT LC_SEGMENT_64
#else
typedef struct mach_header mach_header_t;
typedef struct segment_command segment_command_t;
typedef struct section section_t;
typedef struct nlist nlist_t;
#define LC_SEGMENT_ARCH_DEPENDENT LC_SEGMENT
#endif

static int prepend_rebindings(struct rebindings_entry **head,
                              struct rebinding rebindings[],
                              size_t nel) {
    struct rebindings_entry *new_entry = malloc(sizeof(struct rebindings_entry));
    if (!new_entry) return -1;
    new_entry->rebindings = malloc(sizeof(struct rebinding) * nel);
    if (!new_entry->rebindings) {
        free(new_entry);
        return -1;
    }
    memcpy(new_entry->rebindings, rebindings, sizeof(struct rebinding) * nel);
    new_entry->rebindings_nel = nel;
    new_entry->next = *head;
    *head = new_entry;
    return 0;
}

static int make_writable(void *addr) {
    vm_address_t page = trunc_page((vm_address_t)addr);
    kern_return_t kr = vm_protect(
        mach_task_self(), page, vm_page_size, FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    return (kr == KERN_SUCCESS) ? 0 : -1;
}

static void perform_rebinding_with_section(struct rebindings_entry *rebindings,
                                           section_t *section,
                                           intptr_t slide,
                                           nlist_t *symtab,
                                           char *strtab,
                                           uint32_t *indirect_symtab,
                                           int is_const_seg) {
    uint32_t *indirect_symbol_indices = indirect_symtab + section->reserved1;
    void **indirect_symbol_bindings = (void **)((uintptr_t)slide + section->addr);
    for (uint i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t symtab_index = indirect_symbol_indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
            symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }
        uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
        char *symbol_name = strtab + strtab_offset;
        if (!symbol_name || symbol_name[0] == '\0') continue;
        struct rebindings_entry *cur = rebindings;
        while (cur) {
            for (size_t j = 0; j < cur->rebindings_nel; j++) {
                if (strlen(symbol_name) > 1 && strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
                    if (is_const_seg && make_writable(&indirect_symbol_bindings[i]) != 0) {
                        goto symbol_loop;
                    }
                    if (cur->rebindings[j].replaced != NULL &&
                        indirect_symbol_bindings[i] != cur->rebindings[j].replacement) {
                        *(cur->rebindings[j].replaced) = indirect_symbol_bindings[i];
                    }
                    indirect_symbol_bindings[i] = cur->rebindings[j].replacement;
                    goto symbol_loop;
                }
            }
            cur = cur->next;
        }
    symbol_loop:;
    }
}

static void rebind_symbols_for_image(struct rebindings_entry *rebindings,
                                     const struct mach_header *header,
                                     intptr_t slide) {
    Dl_info info;
    if (dladdr(header, &info) == 0 || !info.dli_fname) return;
    // Only hook binaries inside the app bundle (skip iOS system / dyld shared cache)
    if (strstr(info.dli_fname, ".app/") == NULL || strstr(info.dli_fname, "tgcp_sniffer") != NULL) {
        return;
    }

    segment_command_t *cur_seg_cmd;
    segment_command_t *linkedit_segment = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (segment_command_t *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_ARCH_DEPENDENT) {
            if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) {
                linkedit_segment = cur_seg_cmd;
            }
        } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)cur_seg_cmd;
        }
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || !dysymtab_cmd->nindirectsyms) {
        return;
    }

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    nlist_t *symtab = (nlist_t *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (segment_command_t *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_ARCH_DEPENDENT) {
            if (strcmp(cur_seg_cmd->segname, SEG_DATA) != 0 &&
                strcmp(cur_seg_cmd->segname, "__DATA_CONST") != 0) {
                continue;
            }
            int is_const = (strcmp(cur_seg_cmd->segname, "__DATA_CONST") == 0);
            for (uint j = 0; j < cur_seg_cmd->nsects; j++) {
                section_t *sect = (section_t *)(cur + sizeof(segment_command_t)) + j;
                if ((sect->flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS ||
                    (sect->flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS) {
                    perform_rebinding_with_section(
                        rebindings, sect, slide, symtab, strtab, indirect_symtab, is_const);
                }
            }
        }
    }
}

static void _rebind_symbols_for_image(const struct mach_header *header, intptr_t slide) {
    rebind_symbols_for_image(_rebindings_head, header, slide);
}

static int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
    int retval = prepend_rebindings(&_rebindings_head, rebindings, rebindings_nel);
    if (retval < 0) return retval;
    if (!_rebindings_head->next) {
        _dyld_register_func_for_add_image(_rebind_symbols_for_image);
    } else {
        uint32_t c = _dyld_image_count();
        for (uint32_t i = 0; i < c; i++) {
            _rebind_symbols_for_image(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Crash Logger & Sniff Logger
// ---------------------------------------------------------------------------
static char g_crash_path[1024] = {0};
static char g_log_path[1024] = {0};
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log_fp = NULL;

static void init_paths(void) {
    @autoreleasepool {
        NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *docDir = paths.firstObject ?: @"/tmp";
        snprintf(g_crash_path, sizeof(g_crash_path), "%s/tgcp_crash.log", docDir.UTF8String);
        snprintf(g_log_path, sizeof(g_log_path), "%s/tgcp_sniff.log", docDir.UTF8String);
    }
}

static void write_log_line(const char *line) {
    pthread_mutex_lock(&g_log_lock);
    if (!g_log_fp && g_log_path[0]) {
        g_log_fp = fopen(g_log_path, "a");
    }
    if (g_log_fp) {
        fputs(line, g_log_fp);
        fputc('\n', g_log_fp);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_lock);
}

static void signal_crash_handler(int sig) {
    if (g_crash_path[0]) {
        int fd = open(g_crash_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            char hdr[128];
            int n = snprintf(hdr, sizeof(hdr), "\n=== FATAL SIGNAL %d ===\n", sig);
            if (n > 0) write(fd, hdr, (size_t)n);
            void *frames[64];
            int cnt = backtrace(frames, 64);
            backtrace_symbols_fd(frames, cnt, fd);
            close(fd);
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void ns_exception_handler(NSException *exception) {
    if (g_crash_path[0]) {
        FILE *fp = fopen(g_crash_path, "a");
        if (fp) {
            fprintf(fp, "\n=== NSException: %s ===\nReason: %s\nStack:\n%s\n",
                    exception.name.UTF8String ?: "",
                    exception.reason.UTF8String ?: "",
                    exception.callStackSymbols.description.UTF8String ?: "");
            fclose(fp);
        }
    }
}

static void install_crash_handlers(void) {
    NSSetUncaughtExceptionHandler(&ns_exception_handler);
    int sigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP};
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        signal(sigs[i], signal_crash_handler);
    }
}

// ---------------------------------------------------------------------------
// Safe Socket & tgcpapi Hooks via fishhook
// ---------------------------------------------------------------------------
static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*orig_send)(int, const void *, size_t, int) = NULL;
static ssize_t (*orig_recv)(int, void *, size_t, int) = NULL;

// Track non-HTTP/HTTPS TCP game sockets
static uint8_t g_game_fds[4096] = {0};

static void dump_hex_line(const char *tag, int fd, const uint8_t *buf, ssize_t len) {
    if (!buf || len <= 0) return;
    ssize_t cap = len > 96 ? 96 : len;
    char hex[96 * 2 + 1];
    for (ssize_t i = 0; i < cap; i++) {
        snprintf(hex + i * 2, 3, "%02x", buf[i]);
    }
    hex[cap * 2] = '\0';
    char line[512];
    snprintf(line, sizeof(line), "[%s fd=%d len=%zd] %s", tag, fd, len, hex);
    write_log_line(line);
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET && fd >= 0 && fd < 4096) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint16_t port = ntohs(sin->sin_port);
        char ip[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        if (port != 80 && port != 443 && port != 53) {
            g_game_fds[fd] = 1;
            char msg[160];
            snprintf(msg, sizeof(msg), "[CONNECT fd=%d] %s:%u", fd, ip, port);
            write_log_line(msg);
        } else {
            g_game_fds[fd] = 0;
        }
    }
    return orig_connect ? orig_connect(fd, addr, addrlen) : -1;
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    if (fd >= 0 && fd < 4096 && g_game_fds[fd] && buf && len > 0) {
        dump_hex_line("SEND", fd, (const uint8_t *)buf, (ssize_t)len);
    }
    return orig_send ? orig_send(fd, buf, len, flags) : -1;
}

static ssize_t hook_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t ret = orig_recv ? orig_recv(fd, buf, len, flags) : -1;
    if (ret > 0 && fd >= 0 && fd < 4096 && g_game_fds[fd] && buf) {
        dump_hex_line("RECV", fd, (const uint8_t *)buf, ret);
    }
    return ret;
}

__attribute__((constructor))
static void tgcp_sniffer_ctor(void) {
    init_paths();
    install_crash_handlers();
    write_log_line("=== tgcp_sniffer loaded (safe fishhook mode) ===");

    struct rebinding rebinds[] = {
        {"connect", (void *)hook_connect, (void **)&orig_connect},
        {"send", (void *)hook_send, (void **)&orig_send},
        {"recv", (void *)hook_recv, (void **)&orig_recv},
    };
    int rc = rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
    char msg[128];
    snprintf(msg, sizeof(msg), "[INIT] rebind_symbols=%d crash_log=%s", rc, g_crash_path);
    write_log_line(msg);
}
