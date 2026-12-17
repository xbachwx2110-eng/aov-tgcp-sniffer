#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <time.h>
#include <atomic>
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
static NSString *g_log_path = nil;
static std::atomic<bool> g_enabled{true};
static std::atomic<uint64_t> g_cnt_dns{0};
static std::atomic<uint64_t> g_cnt_tcp{0};
static std::atomic<uint64_t> g_cnt_udp{0};
static std::atomic<uint64_t> g_cnt_http{0};
static constexpr size_t MAX_PAYLOAD = 65536;

static uint64_t now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

static void write_json_line(NSDictionary *dict) {
    if (!g_enabled.load(std::memory_order_relaxed) || !g_log_file) return;
    @autoreleasepool {
        NSError *err = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
        if (!json || err) return;
        std::lock_guard<std::mutex> lock(g_mtx);
        if (!g_log_file) return;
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
    if (!g_enabled.load(std::memory_order_relaxed) || len <= 0 || !data) return;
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

    if (kind[0] == 't') g_cnt_tcp.fetch_add(1, std::memory_order_relaxed);
    else if (kind[0] == 'u') g_cnt_udp.fetch_add(1, std::memory_order_relaxed);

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
static ssize_t (*orig_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*orig_recv)(int, void *, size_t, int);
static ssize_t (*orig_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*orig_recvmsg)(int, struct msghdr *, int);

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
        g_cnt_dns.fetch_add(1, std::memory_order_relaxed);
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

static ssize_t hook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    ssize_t ret = orig_sendmsg(fd, msg, flags);
    if (ret > 0 && msg && msg->msg_iovlen > 0 && msg->msg_iov) {
        const struct sockaddr *sa = (const struct sockaddr *)msg->msg_name;
        log_socket_event(sa ? "udp_send" : "tcp_send", fd, msg->msg_iov[0].iov_base,
                         (ssize_t)std::min<size_t>((size_t)ret, msg->msg_iov[0].iov_len), sa);
    }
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

static ssize_t hook_recvmsg(int fd, struct msghdr *msg, int flags) {
    ssize_t ret = orig_recvmsg(fd, msg, flags);
    if (ret > 0 && msg && msg->msg_iovlen > 0 && msg->msg_iov) {
        const struct sockaddr *sa = (const struct sockaddr *)msg->msg_name;
        log_socket_event(sa ? "udp_recv" : "tcp_recv", fd, msg->msg_iov[0].iov_base,
                         (ssize_t)std::min<size_t>((size_t)ret, msg->msg_iov[0].iov_len), sa);
    }
    return ret;
}

// --- NSURLSession Swizzling ---
static void log_http_req(NSURLRequest *request, NSData *extraBody) {
    if (!g_enabled.load(std::memory_order_relaxed)) return;
    g_cnt_http.fetch_add(1, std::memory_order_relaxed);
    NSString *urlStr = request.URL.absoluteString ?: @"";
    NSString *method = request.HTTPMethod ?: @"GET";
    NSData *body = extraBody ?: request.HTTPBody;
    NSString *bodyB64 = body ? [body base64EncodedStringWithOptions:0] : @"";
    write_json_line(@{
        @"ts": @(now_ms()),
        @"kind": @"http_req",
        @"method": method,
        @"url": urlStr,
        @"headers": request.allHTTPHeaderFields ?: @{},
        @"body_b64": bodyB64
    });
}

static void log_http_resp(NSString *urlStr, NSURLResponse *resp, NSData *data) {
    if (!g_enabled.load(std::memory_order_relaxed)) return;
    NSInteger status = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
    NSString *respB64 = data ? [data base64EncodedStringWithOptions:0] : @"";
    write_json_line(@{
        @"ts": @(now_ms()),
        @"kind": @"http_resp",
        @"url": urlStr ?: @"",
        @"status": @(status),
        @"body_b64": respB64
    });
}

@implementation NSURLSession (NetMon)
- (NSURLSessionDataTask *)nm_dataTaskWithRequest:(NSURLRequest *)request
                               completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    log_http_req(request, nil);
    NSString *urlStr = request.URL.absoluteString ?: @"";
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_http_resp(urlStr, resp, data);
        if (completionHandler) completionHandler(data, resp, err);
    };
    return [self nm_dataTaskWithRequest:request completionHandler:wrapped];
}

- (NSURLSessionDataTask *)nm_dataTaskWithURL:(NSURL *)url
                           completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURLRequest *req = [NSURLRequest requestWithURL:url];
    log_http_req(req, nil);
    NSString *urlStr = url.absoluteString ?: @"";
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_http_resp(urlStr, resp, data);
        if (completionHandler) completionHandler(data, resp, err);
    };
    return [self nm_dataTaskWithURL:url completionHandler:wrapped];
}

- (NSURLSessionUploadTask *)nm_uploadTaskWithRequest:(NSURLRequest *)request
                                            fromData:(NSData *)bodyData
                                   completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    log_http_req(request, bodyData);
    NSString *urlStr = request.URL.absoluteString ?: @"";
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_http_resp(urlStr, resp, data);
        if (completionHandler) completionHandler(data, resp, err);
    };
    return [self nm_uploadTaskWithRequest:request fromData:bodyData completionHandler:wrapped];
}
@end

// --- Floating Menu (UIKit) ---
@interface NetMonFloating : NSObject
@property (nonatomic, strong) UIButton *btn;
@end

@implementation NetMonFloating
+ (instancetype)shared {
    static NetMonFloating *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [[NetMonFloating alloc] init]; });
    return inst;
}

- (UIWindow *)activeWindow {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (scene.activationState == UISceneActivationStateForegroundActive &&
            [scene isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.isKeyWindow) return w;
            }
            return ((UIWindowScene *)scene).windows.firstObject;
        }
    }
    return UIApplication.sharedApplication.windows.firstObject;
}

- (void)install {
    if (self.btn) return;
    UIWindow *win = [self activeWindow];
    if (!win) return;

    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = CGRectMake(20, 120, 84, 32);
    b.layer.cornerRadius = 16;
    b.layer.borderWidth = 1.0;
    b.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.35].CGColor;
    b.backgroundColor = [UIColor colorWithRed:0.08 green:0.55 blue:0.25 alpha:0.88];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    [b setTitle:@"NET: ON" forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [b addTarget:self action:@selector(onTap) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [b addGestureRecognizer:pan];

    [win addSubview:b];
    self.btn = b;
}

- (void)onPan:(UIPanGestureRecognizer *)pan {
    UIView *v = pan.view;
    CGPoint delta = [pan translationInView:v.superview];
    v.center = CGPointMake(v.center.x + delta.x, v.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:v.superview];
}

- (void)refreshTitle {
    BOOL on = g_enabled.load(std::memory_order_relaxed);
    [self.btn setTitle:(on ? @"NET: ON" : @"NET: OFF") forState:UIControlStateNormal];
    self.btn.backgroundColor = on
        ? [UIColor colorWithRed:0.08 green:0.55 blue:0.25 alpha:0.88]
        : [UIColor colorWithRed:0.55 green:0.15 blue:0.15 alpha:0.88];
}

- (void)onTap {
    UIWindow *win = [self activeWindow];
    UIViewController *vc = win.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    if (!vc) return;

    NSString *stats = [NSString stringWithFormat:@"DNS: %llu | TCP: %llu | UDP: %llu | HTTP: %llu",
                       g_cnt_dns.load(), g_cnt_tcp.load(), g_cnt_udp.load(), g_cnt_http.load()];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"NetMon"
                                                                   message:stats
                                                            preferredStyle:UIAlertControllerStyleActionSheet];

    BOOL on = g_enabled.load(std::memory_order_relaxed);
    [alert addAction:[UIAlertAction actionWithTitle:(on ? @"Tạm dừng Log" : @"Bật Log")
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        g_enabled.store(!on, std::memory_order_relaxed);
        [self refreshTitle];
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Xuất netmon.jsonl"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        if (!g_log_path) return;
        NSURL *url = [NSURL fileURLWithPath:g_log_path];
        UIActivityViewController *share = [[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
        if (share.popoverPresentationController) {
            share.popoverPresentationController.sourceView = self.btn;
            share.popoverPresentationController.sourceRect = self.btn.bounds;
        }
        [vc presentViewController:share animated:YES completion:nil];
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Xóa Log"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        std::lock_guard<std::mutex> lock(g_mtx);
        if (g_log_file) { fclose(g_log_file); g_log_file = nullptr; }
        if (g_log_path) g_log_file = fopen(g_log_path.UTF8String, "w");
        g_cnt_dns = 0; g_cnt_tcp = 0; g_cnt_udp = 0; g_cnt_http = 0;
    }]];

    [alert addAction:[UIAlertAction actionWithTitle:@"Đóng" style:UIAlertActionStyleCancel handler:nil]];
    if (alert.popoverPresentationController) {
        alert.popoverPresentationController.sourceView = self.btn;
        alert.popoverPresentationController.sourceRect = self.btn.bounds;
    }
    [vc presentViewController:alert animated:YES completion:nil];
}
@end

// --- Entry Point ---
__attribute__((constructor))
static void netmon_init() {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        g_log_path = [docs stringByAppendingPathComponent:@"netmon.jsonl"];
        g_log_file = fopen(g_log_path.UTF8String, "a");

        struct rebinding rebindings[] = {
            {"getaddrinfo", (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo},
            {"connect", (void *)hook_connect, (void **)&orig_connect},
            {"close", (void *)hook_close, (void **)&orig_close},
            {"send", (void *)hook_send, (void **)&orig_send},
            {"sendto", (void *)hook_sendto, (void **)&orig_sendto},
            {"sendmsg", (void *)hook_sendmsg, (void **)&orig_sendmsg},
            {"recv", (void *)hook_recv, (void **)&orig_recv},
            {"recvfrom", (void *)hook_recvfrom, (void **)&orig_recvfrom},
            {"recvmsg", (void *)hook_recvmsg, (void **)&orig_recvmsg},
        };
        rebind_symbols(rebindings, sizeof(rebindings) / sizeof(rebindings[0]));

        Class cls = [NSURLSession class];
        method_exchangeImplementations(
            class_getInstanceMethod(cls, @selector(dataTaskWithRequest:completionHandler:)),
            class_getInstanceMethod(cls, @selector(nm_dataTaskWithRequest:completionHandler:)));
        method_exchangeImplementations(
            class_getInstanceMethod(cls, @selector(dataTaskWithURL:completionHandler:)),
            class_getInstanceMethod(cls, @selector(nm_dataTaskWithURL:completionHandler:)));
        method_exchangeImplementations(
            class_getInstanceMethod(cls, @selector(uploadTaskWithRequest:fromData:completionHandler:)),
            class_getInstanceMethod(cls, @selector(nm_uploadTaskWithRequest:fromData:completionHandler:)));

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                        object:nil
                                                         queue:[NSOperationQueue mainQueue]
                                                    usingBlock:^(NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [[NetMonFloating shared] install];
            });
        }];
    }
}
