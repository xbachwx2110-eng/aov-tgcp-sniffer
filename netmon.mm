#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <time.h>
#include <mutex>
#include <unordered_map>
#include <string>
#include "fishhook.h"

struct FdInfo {
    std::string ip;
    uint16_t port;
    int family;
};

static std::mutex g_mtx;
static std::unordered_map<int, FdInfo> g_fd_map;
static std::unordered_map<std::string, std::string> g_ip_host;
static FILE *g_log_file = nullptr;
static constexpr size_t MAX_PAYLOAD = 65536;

static uint64_t now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

static void write_json_line(NSDictionary *dict) {
    if (!g_log_file) return;
    @autoreleasepool {
        NSError *err = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
        if (!json || err) return;
        std::lock_guard<std::mutex> lock(g_mtx);
        fwrite(json.bytes, 1, json.length, g_log_file);
        fwrite("\n", 1, 1, g_log_file);
        fflush(g_log_file);
    }
}

static bool parse_sockaddr(const struct sockaddr *sa, std::string &ip, uint16_t &port, int &family) {
    if (!sa) return false;
    char buf[INET6_ADDRSTRLEN] = {0};
    if (sa->sa_family == AF_INET) {
        const auto *sin = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        ip = buf;
        port = ntohs(sin->sin_port);
        family = AF_INET;
        return true;
    } else if (sa->sa_family == AF_INET6) {
        const auto *sin6 = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        ip = buf;
        port = ntohs(sin6->sin6_port);
        family = AF_INET6;
        return true;
    }
    return false;
}

static void log_socket_event(const char *kind, int fd, const void *data, ssize_t len, const struct sockaddr *addr = nullptr) {
    if (len <= 0 || !data) return;
    std::string ip;
    uint16_t port = 0;
    int family = 0;
    std::string host;

    if (!addr || !parse_sockaddr(addr, ip, port, family)) {
        std::lock_guard<std::mutex> lock(g_mtx);
        auto it = g_fd_map.find(fd);
        if (it != g_fd_map.end()) {
            ip = it->second.ip;
            port = it->second.port;
        }
    }
    if (!ip.empty()) {
        std::lock_guard<std::mutex> lock(g_mtx);
        auto hit = g_ip_host.find(ip);
        if (hit != g_ip_host.end()) host = hit->second;
    }

    @autoreleasepool {
        size_t cap = (size_t)len > MAX_PAYLOAD ? MAX_PAYLOAD : (size_t)len;
        NSData *payload = [NSData dataWithBytes:data length:cap];
        NSString *b64 = [payload base64EncodedStringWithOptions:0];

        write_json_line(@{
            @"ts": @(now_ms()),
            @"kind": @(kind),
            @"fd": @(fd),
            @"ip": @(ip.c_str()),
            @"port": @(port),
            @"host": @(host.c_str()),
            @"len": @(len),
            @"payload_b64": b64 ?: @""
        });
    }
}

// --- Original BSD Pointers ---
static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static int (*orig_close)(int);
static ssize_t (*orig_send)(int, const void *, size_t, int);
static ssize_t (*orig_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*orig_recv)(int, void *, size_t, int);
static ssize_t (*orig_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);

// --- Hooked BSD Functions ---
static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    int ret = orig_getaddrinfo(node, service, hints, res);
    if (ret == 0 && node && res && *res) {
        for (struct addrinfo *p = *res; p != nullptr; p = p->ai_next) {
            std::string ip;
            uint16_t port = 0;
            int fam = 0;
            if (parse_sockaddr(p->ai_addr, ip, port, fam)) {
                std::lock_guard<std::mutex> lock(g_mtx);
                g_ip_host[ip] = node;
            }
        }
        write_json_line(@{ @"ts": @(now_ms()), @"kind": @"dns", @"host": @(node) });
    }
    return ret;
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    std::string ip;
    uint16_t port = 0;
    int fam = 0;
    if (parse_sockaddr(addr, ip, port, fam)) {
        std::lock_guard<std::mutex> lock(g_mtx);
        g_fd_map[fd] = {ip, port, fam};
        write_json_line(@{ @"ts": @(now_ms()), @"kind": @"connect", @"fd": @(fd), @"ip": @(ip.c_str()), @"port": @(port) });
    }
    return orig_connect(fd, addr, addrlen);
}

static int hook_close(int fd) {
    {
        std::lock_guard<std::mutex> lock(g_mtx);
        g_fd_map.erase(fd);
    }
    return orig_close(fd);
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    ssize_t ret = orig_send(fd, buf, len, flags);
    if (ret > 0) log_socket_event("tcp_send", fd, buf, ret);
    return ret;
}

static ssize_t hook_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dest, socklen_t addrlen) {
    ssize_t ret = orig_sendto(fd, buf, len, flags, dest, addrlen);
    if (ret > 0) log_socket_event("udp_send", fd, buf, ret, dest);
    return ret;
}

static ssize_t hook_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t ret = orig_recv(fd, buf, len, flags);
    if (ret > 0) log_socket_event("tcp_recv", fd, buf, ret);
    return ret;
}

static ssize_t hook_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src, socklen_t *addrlen) {
    ssize_t ret = orig_recvfrom(fd, buf, len, flags, src, addrlen);
    if (ret > 0) log_socket_event("udp_recv", fd, buf, ret, src);
    return ret;
}

// --- NSURLSession Swizzling ---
@implementation NSURLSession (NetMon)
- (NSURLSessionDataTask *)nm_dataTaskWithRequest:(NSURLRequest *)request
                               completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSString *urlStr = request.URL.absoluteString ?: @"";
    NSString *method = request.HTTPMethod ?: @"GET";
    NSString *bodyB64 = request.HTTPBody ? [request.HTTPBody base64EncodedStringWithOptions:0] : @"";

    write_json_line(@{
        @"ts": @(now_ms()),
        @"kind": @"http_req",
        @"method": method,
        @"url": urlStr,
        @"headers": request.allHTTPHeaderFields ?: @{},
        @"body_b64": bodyB64
    });

    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger status = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        NSString *respB64 = data ? [data base64EncodedStringWithOptions:0] : @"";
        write_json_line(@{
            @"ts": @(now_ms()),
            @"kind": @"http_resp",
            @"url": urlStr,
            @"status": @(status),
            @"body_b64": respB64
        });
        if (completionHandler) completionHandler(data, resp, err);
    };
    return [self nm_dataTaskWithRequest:request completionHandler:wrapped];
}
@end

// --- Entry Point ---
__attribute__((constructor))
static void netmon_init() {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *logPath = [docs stringByAppendingPathComponent:@"netmon.jsonl"];
        g_log_file = fopen(logPath.UTF8String, "a");

        struct rebinding rebindings[] = {
            {"getaddrinfo", (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo},
            {"connect", (void *)hook_connect, (void **)&orig_connect},
            {"close", (void *)hook_close, (void **)&orig_close},
            {"send", (void *)hook_send, (void **)&orig_send},
            {"sendto", (void *)hook_sendto, (void **)&orig_sendto},
            {"recv", (void *)hook_recv, (void **)&orig_recv},
            {"recvfrom", (void *)hook_recvfrom, (void **)&orig_recvfrom},
        };
        rebind_symbols(rebindings, sizeof(rebindings) / sizeof(rebindings[0]));

        Method m1 = class_getInstanceMethod([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:));
        Method m2 = class_getInstanceMethod([NSURLSession class], @selector(nm_dataTaskWithRequest:completionHandler:));
        if (m1 && m2) method_exchangeImplementations(m1, m2);
    }
}
