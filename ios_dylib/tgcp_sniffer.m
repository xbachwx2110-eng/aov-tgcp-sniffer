/*
 * tgcp_sniffer.m — AoV (Liên Quân Mobile) Floating Spy Logger + Crash Catcher (.dylib)
 * Modeled after WxAppSpyLogger.m, tailored for Liên Quân Mobile (Unity/TGCP):
 * - Floating draggable "AOV" button over the game
 * - 3 Tabs: [1] Thao tác App (Touch/UI/File/Crash) | [2] TGCP / Socket | [3] HTTP / API
 * - Search, Tap-to-View-Detail, Copy, Export (.TXT via Share Sheet)
 * - Crash Logger (NSException + POSIX signals) -> Documents/TgcpSpyLogs/last_crash.txt
 * - Safe fishhook (only .app/ images + vm_protect on __DATA_CONST) + ObjC swizzling
 */

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <CommonCrypto/CommonCryptor.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <netinet/in.h>
#import <pthread.h>
#import <signal.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <unistd.h>

static NSString * const kAovSpyUpdatedNotification = @"AovSpyUpdatedNotification";
static const NSInteger kAovSpyBtnTag = 16411401;
static const NSUInteger kAovMaxEntries = 2500;

#pragma mark - Helpers

static NSString *AovNowString(void) {
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fmt = [[NSDateFormatter alloc] init];
        fmt.dateFormat = @"HH:mm:ss.SSS";
    });
    return [fmt stringFromDate:[NSDate date]];
}

static NSString *AovHexDump(const uint8_t *bytes, NSUInteger length, NSUInteger maxPreview) {
    if (!bytes || length == 0) return @"(trống)";
    NSUInteger previewLen = MIN(length, maxPreview);
    NSMutableString *out = [NSMutableString stringWithFormat:@"Length: %lu bytes\n", (unsigned long)length];
    for (NSUInteger i = 0; i < previewLen; i += 16) {
        [out appendFormat:@"%04lx: ", (unsigned long)i];
        NSMutableString *ascii = [NSMutableString string];
        for (NSUInteger j = 0; j < 16; j++) {
            if (i + j < previewLen) {
                uint8_t b = bytes[i + j];
                [out appendFormat:@"%02X ", b];
                [ascii appendFormat:@"%c", (b >= 32 && b < 127) ? b : '.'];
            } else {
                [out appendString:@"   "];
            }
        }
        [out appendFormat:@" |%@\n", ascii];
    }
    if (length > previewLen) {
        [out appendFormat:@"... (+%lu bytes)", (unsigned long)(length - previewLen)];
    }
    return [out copy];
}

static NSString *AovFormatData(NSData *data) {
    if (!data || data.length == 0) return @"(trống)";
    NSUInteger maxLen = 65536;
    NSData *slice = data.length > maxLen ? [data subdataWithRange:NSMakeRange(0, maxLen)] : data;
    NSError *err = nil;
    id obj = [NSJSONSerialization JSONObjectWithData:slice options:0 error:&err];
    if (!err && obj) {
        NSData *pretty = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted error:nil];
        if (pretty) {
            NSString *s = [[NSString alloc] initWithData:pretty encoding:NSUTF8StringEncoding];
            if (s) return s;
        }
    }
    NSString *utf8 = [[NSString alloc] initWithData:slice encoding:NSUTF8StringEncoding];
    if (utf8) return utf8;
    return AovHexDump((const uint8_t *)slice.bytes, slice.length, 512);
}

#pragma mark - Models & Store

@interface AovSpyEntry : NSObject
@property (nonatomic, copy) NSString *timestamp;
@property (nonatomic, copy) NSString *tag;      // TOUCH / UI / FILE / CRASH / CONN / SEND / RECV / HTTP
@property (nonatomic, copy) NSString *summary;
@property (nonatomic, copy) NSString *detailText;
@end

@implementation AovSpyEntry
@end

@interface AovSpyStore : NSObject
@property (nonatomic, strong) NSMutableArray<AovSpyEntry *> *actionEntries;
@property (nonatomic, strong) NSMutableArray<AovSpyEntry *> *socketEntries;
@property (nonatomic, strong) NSMutableArray<AovSpyEntry *> *httpEntries;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, copy) NSString *logFilePath;
+ (instancetype)shared;
- (void)addActionEntry:(AovSpyEntry *)entry;
- (void)addSocketEntry:(AovSpyEntry *)entry;
- (void)addHttpEntry:(AovSpyEntry *)entry;
- (NSArray<AovSpyEntry *> *)snapshotActions;
- (NSArray<AovSpyEntry *> *)snapshotSockets;
- (NSArray<AovSpyEntry *> *)snapshotHttp;
- (void)clearAll;
- (NSString *)exportAllText;
@end

@implementation AovSpyStore

+ (instancetype)shared {
    static AovSpyStore *s = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s = [[AovSpyStore alloc] init];
    });
    return s;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _actionEntries = [NSMutableArray array];
        _socketEntries = [NSMutableArray array];
        _httpEntries = [NSMutableArray array];
        _queue = dispatch_queue_create("com.aov.spy.store", DISPATCH_QUEUE_SERIAL);
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"/tmp";
        NSString *dir = [docs stringByAppendingPathComponent:@"TgcpSpyLogs"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        _logFilePath = [dir stringByAppendingPathComponent:@"tgcp_sniff.log"];
    }
    return self;
}

- (void)appendDiskLine:(NSString *)line {
    if (!self.logFilePath || !line) return;
    FILE *fp = fopen(self.logFilePath.UTF8String, "a");
    if (fp) {
        fprintf(fp, "%s\n", line.UTF8String);
        fclose(fp);
    }
}

- (void)notifyUpdated {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] postNotificationName:kAovSpyUpdatedNotification object:nil];
    });
}

- (void)addActionEntry:(AovSpyEntry *)entry {
    if (!entry) return;
    dispatch_async(self.queue, ^{
        [self.actionEntries insertObject:entry atIndex:0];
        if (self.actionEntries.count > kAovMaxEntries) [self.actionEntries removeLastObject];
        [self appendDiskLine:[NSString stringWithFormat:@"[%@] [%@] %@", entry.timestamp, entry.tag, entry.summary]];
        [self notifyUpdated];
    });
}

- (void)addSocketEntry:(AovSpyEntry *)entry {
    if (!entry) return;
    dispatch_async(self.queue, ^{
        [self.socketEntries insertObject:entry atIndex:0];
        if (self.socketEntries.count > kAovMaxEntries) [self.socketEntries removeLastObject];
        [self appendDiskLine:[NSString stringWithFormat:@"[%@] [%@] %@", entry.timestamp, entry.tag, entry.summary]];
        [self notifyUpdated];
    });
}

- (void)addHttpEntry:(AovSpyEntry *)entry {
    if (!entry) return;
    dispatch_async(self.queue, ^{
        [self.httpEntries insertObject:entry atIndex:0];
        if (self.httpEntries.count > kAovMaxEntries) [self.httpEntries removeLastObject];
        [self notifyUpdated];
    });
}

- (NSArray<AovSpyEntry *> *)snapshotActions {
    __block NSArray *copy = nil;
    dispatch_sync(self.queue, ^{ copy = [self.actionEntries copy]; });
    return copy ?: @[];
}

- (NSArray<AovSpyEntry *> *)snapshotSockets {
    __block NSArray *copy = nil;
    dispatch_sync(self.queue, ^{ copy = [self.socketEntries copy]; });
    return copy ?: @[];
}

- (NSArray<AovSpyEntry *> *)snapshotHttp {
    __block NSArray *copy = nil;
    dispatch_sync(self.queue, ^{ copy = [self.httpEntries copy]; });
    return copy ?: @[];
}

- (void)clearAll {
    dispatch_async(self.queue, ^{
        [self.actionEntries removeAllObjects];
        [self.socketEntries removeAllObjects];
        [self.httpEntries removeAllObjects];
        [self notifyUpdated];
    });
}

- (NSString *)exportAllText {
    NSMutableString *sb = [NSMutableString string];
    [sb appendString:@"=== THAO TÁC APP (TOUCH / UI / FILE / CRASH) ===\n"];
    for (AovSpyEntry *e in [self snapshotActions]) {
        [sb appendFormat:@"[%@] [%@] %@\n%@\n------------------------\n", e.timestamp, e.tag, e.summary, e.detailText ?: @""];
    }
    [sb appendString:@"\n=== TGCP / SOCKET LOGS ===\n"];
    for (AovSpyEntry *e in [self snapshotSockets]) {
        [sb appendFormat:@"[%@] [%@] %@\n%@\n------------------------\n", e.timestamp, e.tag, e.summary, e.detailText ?: @""];
    }
    [sb appendString:@"\n=== HTTP / API LOGS ===\n"];
    for (AovSpyEntry *e in [self snapshotHttp]) {
        [sb appendFormat:@"[%@] [%@] %@\n%@\n------------------------\n", e.timestamp, e.tag, e.summary, e.detailText ?: @""];
    }
    return [sb copy];
}

@end

#pragma mark - Detail & 3-Tab Main Viewer UI

@interface AovSpyDetailVC : UIViewController
@property (nonatomic, copy) NSString *titleText;
@property (nonatomic, copy) NSString *bodyText;
@end

@implementation AovSpyDetailVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.title = self.titleText ?: @"Chi tiết";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Copy" style:UIBarButtonItemStylePlain target:self action:@selector(onCopy)];
    UITextView *tv = [[UITextView alloc] initWithFrame:self.view.bounds];
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    tv.editable = NO;
    tv.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    tv.text = self.bodyText ?: @"";
    [self.view addSubview:tv];
}
- (void)onCopy {
    [UIPasteboard generalPasteboard].string = self.bodyText ?: @"";
}
@end

@interface AovSpyViewerVC : UIViewController <UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate>
@property (nonatomic, strong) UISegmentedControl *tabSegment;
@property (nonatomic, strong) UISearchBar *searchBar;
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) NSArray<AovSpyEntry *> *filteredActions;
@property (nonatomic, strong) NSArray<AovSpyEntry *> *filteredSockets;
@property (nonatomic, strong) NSArray<AovSpyEntry *> *filteredHttp;
@property (nonatomic, copy) NSString *searchQuery;
@end

@implementation AovSpyViewerVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.title = @"AoV Spy Logger";

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemClose target:self action:@selector(onClose)];
    UIBarButtonItem *exportBtn = [[UIBarButtonItem alloc]
        initWithTitle:@"Xuất" style:UIBarButtonItemStylePlain target:self action:@selector(onExport)];
    UIBarButtonItem *clearBtn = [[UIBarButtonItem alloc]
        initWithTitle:@"Xóa" style:UIBarButtonItemStylePlain target:self action:@selector(onClear)];
    self.navigationItem.rightBarButtonItems = @[exportBtn, clearBtn];

    self.tabSegment = [[UISegmentedControl alloc] initWithItems:@[@"Thao tác", @"TGCP", @"HTTP"]];
    self.tabSegment.selectedSegmentIndex = 0;
    self.tabSegment.translatesAutoresizingMaskIntoConstraints = NO;
    [self.tabSegment addTarget:self action:@selector(onTabChanged) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.tabSegment];

    self.searchBar = [[UISearchBar alloc] init];
    self.searchBar.placeholder = @"Tìm Touch, File, IP, Hex, URL...";
    self.searchBar.delegate = self;
    self.searchBar.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.searchBar];

    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.tableView];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.tabSegment.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [self.tabSegment.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:12],
        [self.tabSegment.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12],

        [self.searchBar.topAnchor constraintEqualToAnchor:self.tabSegment.bottomAnchor constant:6],
        [self.searchBar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.searchBar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [self.tableView.topAnchor constraintEqualToAnchor:self.searchBar.bottomAnchor],
        [self.tableView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.tableView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.tableView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];

    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(reloadData) name:kAovSpyUpdatedNotification object:nil];
    [self reloadData];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onClose { [self dismissViewControllerAnimated:YES completion:nil]; }
- (void)onClear { [[AovSpyStore shared] clearAll]; }
- (void)onTabChanged { [self.tableView reloadData]; }

- (void)onExport {
    NSString *txt = [[AovSpyStore shared] exportAllText];
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"/tmp";
    NSString *path = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"aov_spy_%ld.txt", (long)[[NSDate date] timeIntervalSince1970]]];
    [txt writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSURL *url = [NSURL fileURLWithPath:path];
    UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
    if (av.popoverPresentationController) {
        av.popoverPresentationController.barButtonItem = self.navigationItem.rightBarButtonItems.firstObject;
    }
    [self presentViewController:av animated:YES completion:nil];
}

- (void)searchBar:(UISearchBar *)searchBar textDidChange:(NSString *)searchText {
    self.searchQuery = searchText ?: @"";
    [self reloadData];
}
- (void)searchBarSearchButtonClicked:(UISearchBar *)searchBar { [searchBar resignFirstResponder]; }

- (NSArray<AovSpyEntry *> *)filterList:(NSArray<AovSpyEntry *> *)src query:(NSString *)q {
    if (q.length == 0) return src;
    NSMutableArray *out = [NSMutableArray array];
    for (AovSpyEntry *e in src) {
        NSString *blob = [NSString stringWithFormat:@"%@ %@ %@", e.tag, e.summary, e.detailText].lowercaseString;
        if ([blob containsString:q]) [out addObject:e];
    }
    return out;
}

- (void)reloadData {
    NSArray<AovSpyEntry *> *acts = [[AovSpyStore shared] snapshotActions];
    NSArray<AovSpyEntry *> *socks = [[AovSpyStore shared] snapshotSockets];
    NSArray<AovSpyEntry *> *https = [[AovSpyStore shared] snapshotHttp];

    [self.tabSegment setTitle:[NSString stringWithFormat:@"Thao tác (%lu)", (unsigned long)acts.count] forSegmentAtIndex:0];
    [self.tabSegment setTitle:[NSString stringWithFormat:@"TGCP (%lu)", (unsigned long)socks.count] forSegmentAtIndex:1];
    [self.tabSegment setTitle:[NSString stringWithFormat:@"HTTP (%lu)", (unsigned long)https.count] forSegmentAtIndex:2];

    NSString *q = self.searchQuery.lowercaseString;
    self.filteredActions = [self filterList:acts query:q];
    self.filteredSockets = [self filterList:socks query:q];
    self.filteredHttp = [self filterList:https query:q];
    [self.tableView reloadData];
}

- (NSArray<AovSpyEntry *> *)currentList {
    NSInteger idx = self.tabSegment.selectedSegmentIndex;
    if (idx == 0) return self.filteredActions;
    if (idx == 1) return self.filteredSockets;
    return self.filteredHttp;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return [self currentList].count;
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    return 66.0;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"AovCell"];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"AovCell"];
        cell.textLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:11];
        cell.detailTextLabel.numberOfLines = 2;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    }
    AovSpyEntry *e = [self currentList][indexPath.row];
    cell.textLabel.text = [NSString stringWithFormat:@"[%@] %@", e.tag, e.summary];
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ | %@", e.timestamp, e.detailText ?: @""];
    if ([e.tag isEqualToString:@"CRASH"]) {
        cell.textLabel.textColor = [UIColor systemRedColor];
    } else if ([e.tag isEqualToString:@"SEND"]) {
        cell.textLabel.textColor = [UIColor systemOrangeColor];
    } else if ([e.tag isEqualToString:@"RECV"]) {
        cell.textLabel.textColor = [UIColor systemGreenColor];
    } else if ([e.tag isEqualToString:@"TOUCH"] || [e.tag isEqualToString:@"UI"]) {
        cell.textLabel.textColor = [UIColor systemCyanColor];
    } else {
        cell.textLabel.textColor = [UIColor labelColor];
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    AovSpyEntry *e = [self currentList][indexPath.row];
    AovSpyDetailVC *dvc = [[AovSpyDetailVC alloc] init];
    dvc.titleText = [NSString stringWithFormat:@"[%@] %@", e.tag, e.timestamp];
    dvc.bodyText = [NSString stringWithFormat:@"%@\n\n%@", e.summary, e.detailText ?: @""];
    [self.navigationController pushViewController:dvc animated:YES];
}

@end

@interface AovSpyFloatingController : NSObject
@property (nonatomic, strong) UIButton *floatingBtn;
+ (instancetype)shared;
- (void)install;
@end

@implementation AovSpyFloatingController

+ (instancetype)shared {
    static AovSpyFloatingController *s = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ s = [[AovSpyFloatingController alloc] init]; });
    return s;
}

- (UIWindow *)activeKeyWindow {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow) return w;
            }
            if (ws.windows.firstObject) return ws.windows.firstObject;
        }
    }
    return nil;
}

- (void)install {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindow *win = [self activeKeyWindow];
        if (!win) {
            [self install];
            return;
        }
        if ([win viewWithTag:kAovSpyBtnTag]) return;

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
        btn.tag = kAovSpyBtnTag;
        btn.frame = CGRectMake(16, 90, 56, 36);
        btn.backgroundColor = [[UIColor systemOrangeColor] colorWithAlphaComponent:0.9];
        btn.layer.cornerRadius = 18;
        btn.layer.borderWidth = 1.5;
        btn.layer.borderColor = [UIColor whiteColor].CGColor;
        [btn setTitle:@"AOV" forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:13];
        [btn addTarget:self action:@selector(onTapBtn) forControlEvents:UIControlEventTouchUpInside];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanBtn:)];
        [btn addGestureRecognizer:pan];
        [win addSubview:btn];
        self.floatingBtn = btn;
    });
}

- (void)onPanBtn:(UIPanGestureRecognizer *)pan {
    UIView *v = pan.view;
    UIView *sup = v.superview;
    if (!v || !sup) return;
    CGPoint tr = [pan translationInView:sup];
    v.center = CGPointMake(v.center.x + tr.x, v.center.y + tr.y);
    [pan setTranslation:CGPointZero inView:sup];
}

- (void)onTapBtn {
    UIWindow *win = [self activeKeyWindow];
    UIViewController *top = win.rootViewController;
    while (top.presentedViewController) top = top.presentedViewController;
    if (!top) return;
    AovSpyViewerVC *vc = [[AovSpyViewerVC alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    [top presentViewController:nav animated:YES completion:nil];
}

@end

#pragma mark - Minimal Safe fishhook (for .app/ images + __DATA_CONST vm_protect)

struct rebinding { const char *name; void *replacement; void **replaced; };
struct rebindings_entry { struct rebinding *rebindings; size_t rebindings_nel; struct rebindings_entry *next; };
static struct rebindings_entry *_rebindings_head = NULL;

typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;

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
        for (struct rebindings_entry *cur = rebindings; cur; cur = cur->next) {
            for (size_t j = 0; j < cur->rebindings_nel; j++) {
                if (strlen(symbol_name) > 1 && strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
                    if (is_const_seg && make_writable(&indirect_symbol_bindings[i]) != 0) {
                        goto next_slot;
                    }
                    if (cur->rebindings[j].replaced != NULL &&
                        indirect_symbol_bindings[i] != cur->rebindings[j].replacement) {
                        *(cur->rebindings[j].replaced) = indirect_symbol_bindings[i];
                    }
                    indirect_symbol_bindings[i] = cur->rebindings[j].replacement;
                    goto next_slot;
                }
            }
        }
    next_slot:;
    }
}

static void rebind_symbols_for_image(struct rebindings_entry *rebindings,
                                     const struct mach_header *header,
                                     intptr_t slide) {
    Dl_info info;
    if (dladdr(header, &info) == 0 || !info.dli_fname) return;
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
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
            if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) linkedit_segment = cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)cur_seg_cmd;
        }
    }
    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    nlist_t *symtab = (nlist_t *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (segment_command_t *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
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

static void _rebind_cb(const struct mach_header *header, intptr_t slide) {
    rebind_symbols_for_image(_rebindings_head, header, slide);
}

static int safe_rebind_symbols(struct rebinding rebindings[], size_t nel) {
    struct rebindings_entry *e = malloc(sizeof(struct rebindings_entry));
    if (!e) return -1;
    e->rebindings = malloc(sizeof(struct rebinding) * nel);
    if (!e->rebindings) { free(e); return -1; }
    memcpy(e->rebindings, rebindings, sizeof(struct rebinding) * nel);
    e->rebindings_nel = nel;
    e->next = _rebindings_head;
    _rebindings_head = e;
    if (!e->next) {
        _dyld_register_func_for_add_image(_rebind_cb);
    } else {
        uint32_t c = _dyld_image_count();
        for (uint32_t i = 0; i < c; i++) {
            _rebind_cb(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return 0;
}

#pragma mark - App Action Hooks (Unity Touch, UI, File Write)

static void aov_swizzle(Class cls, SEL sel, IMP newImp, IMP *origOut) {
    if (!cls || !sel) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    if (origOut) *origOut = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static void (*orig_UIWindow_sendEvent)(id, SEL, UIEvent *) = NULL;
static void hook_UIWindow_sendEvent(id self, SEL _cmd, UIEvent *event) {
    if (event.type == UIEventTypeTouches) {
        for (UITouch *t in event.allTouches) {
            if (t.phase == UITouchPhaseBegan) {
                // Ignore taps on our own floating SPY button
                if (t.view && t.view.tag == kAovSpyBtnTag) break;
                CGPoint pt = [t locationInView:self];
                AovSpyEntry *e = [[AovSpyEntry alloc] init];
                e.timestamp = AovNowString();
                e.tag = @"TOUCH";
                e.summary = [NSString stringWithFormat:@"Chạm màn hình (%.0f, %.0f)", pt.x, pt.y];
                e.detailText = [NSString stringWithFormat:@"Tọa độ: x=%.1f, y=%.1f\nView: %@",
                                pt.x, pt.y, NSStringFromClass([t.view class]) ?: @"-"];
                [[AovSpyStore shared] addActionEntry:e];
                break;
            }
        }
    }
    if (orig_UIWindow_sendEvent) orig_UIWindow_sendEvent(self, _cmd, event);
}

static BOOL (*orig_UIApp_sendAction)(id, SEL, SEL, id, id, UIEvent *) = NULL;
static BOOL hook_UIApp_sendAction(id self, SEL _cmd, SEL action, id target, id sender, UIEvent *event) {
    if ([sender isKindOfClass:[UIView class]] && ((UIView *)sender).tag != kAovSpyBtnTag) {
        AovSpyEntry *e = [[AovSpyEntry alloc] init];
        e.timestamp = AovNowString();
        e.tag = @"UI";
        e.summary = [NSString stringWithFormat:@"%@ -> %@", NSStringFromClass([target class]) ?: @"-", NSStringFromSelector(action)];
        e.detailText = [NSString stringWithFormat:@"Sender: %@\nAction: %@", sender, NSStringFromSelector(action)];
        [[AovSpyStore shared] addActionEntry:e];
    }
    return orig_UIApp_sendAction ? orig_UIApp_sendAction(self, _cmd, action, target, sender, event) : NO;
}

static void (*orig_UIVC_viewDidAppear)(id, SEL, BOOL) = NULL;
static void hook_UIVC_viewDidAppear(id self, SEL _cmd, BOOL animated) {
    if (orig_UIVC_viewDidAppear) orig_UIVC_viewDidAppear(self, _cmd, animated);
    NSString *clsName = NSStringFromClass([self class]) ?: @"";
    if (![clsName hasPrefix:@"AovSpy"] && ![clsName hasPrefix:@"UIInputWindow"] && ![clsName hasPrefix:@"UICompatibility"]) {
        AovSpyEntry *e = [[AovSpyEntry alloc] init];
        e.timestamp = AovNowString();
        e.tag = @"UI";
        e.summary = [NSString stringWithFormat:@"Mở màn hình: %@", clsName];
        e.detailText = [NSString stringWithFormat:@"UIViewController: %@", self];
        [[AovSpyStore shared] addActionEntry:e];
    }
}

static BOOL (*orig_NSData_writeToFile)(id, SEL, NSString *, BOOL) = NULL;
static BOOL hook_NSData_writeToFile(id self, SEL _cmd, NSString *path, BOOL atomically) {
    BOOL ok = orig_NSData_writeToFile ? orig_NSData_writeToFile(self, _cmd, path, atomically) : NO;
    if (ok && path && ![path containsString:@"TgcpSpyLogs"] && ![path containsString:@"aov_spy_"]) {
        NSString *ext = path.pathExtension.lowercaseString;
        if ([ext isEqualToString:@"bytes"] || [ext isEqualToString:@"json"] || [ext isEqualToString:@"txt"] || [ext isEqualToString:@"bin"]) {
            NSData *d = (NSData *)self;
            AovSpyEntry *e = [[AovSpyEntry alloc] init];
            e.timestamp = AovNowString();
            e.tag = @"FILE";
            e.summary = [NSString stringWithFormat:@"Ghi %@ (%luB)", path.lastPathComponent, (unsigned long)d.length];
            e.detailText = [NSString stringWithFormat:@"Path: %@\n\n%@", path, AovFormatData(d)];
            [[AovSpyStore shared] addActionEntry:e];
        }
    }
    return ok;
}

#pragma mark - Socket & HTTP Hooks

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*orig_send)(int, const void *, size_t, int) = NULL;
static ssize_t (*orig_recv)(int, void *, size_t, int) = NULL;
static ssize_t (*orig_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*orig_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *) = NULL;
static uint8_t g_game_fds[4096] = {0};

static void record_sock_pkt(const char *tag, int fd, const void *buf, ssize_t len) {
    if (!buf || len <= 0) return;
    NSData *cp = [NSData dataWithBytes:buf length:MIN((size_t)len, (size_t)1024)];
    AovSpyEntry *e = [[AovSpyEntry alloc] init];
    e.timestamp = AovNowString();
    e.tag = [NSString stringWithUTF8String:tag];
    e.summary = [NSString stringWithFormat:@"fd=%d len=%zd", fd, len];
    e.detailText = AovHexDump((const uint8_t *)cp.bytes, cp.length, 512);
    [[AovSpyStore shared] addSocketEntry:e];
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET && fd >= 0 && fd < 4096) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint16_t port = ntohs(sin->sin_port);
        char ip[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        if (port != 80 && port != 443 && port != 53) {
            g_game_fds[fd] = 1;
            AovSpyEntry *e = [[AovSpyEntry alloc] init];
            e.timestamp = AovNowString();
            e.tag = @"CONN";
            e.summary = [NSString stringWithFormat:@"Sảnh AoV %s:%u (fd=%d)", ip, port, fd];
            e.detailText = e.summary;
            [[AovSpyStore shared] addSocketEntry:e];
        } else {
            g_game_fds[fd] = 0;
        }
    }
    return orig_connect ? orig_connect(fd, addr, addrlen) : -1;
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    if (fd >= 0 && fd < 4096 && g_game_fds[fd] && buf && len > 0) record_sock_pkt("SEND", fd, buf, (ssize_t)len);
    return orig_send ? orig_send(fd, buf, len, flags) : -1;
}

static ssize_t hook_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t ret = orig_recv ? orig_recv(fd, buf, len, flags) : -1;
    if (ret > 0 && fd >= 0 && fd < 4096 && g_game_fds[fd] && buf) record_sock_pkt("RECV", fd, buf, ret);
    return ret;
}

static ssize_t hook_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dest, socklen_t addrlen) {
    if (fd >= 0 && fd < 4096 && g_game_fds[fd] && buf && len > 0) record_sock_pkt("SEND", fd, buf, (ssize_t)len);
    return orig_sendto ? orig_sendto(fd, buf, len, flags, dest, addrlen) : -1;
}

static ssize_t hook_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src, socklen_t *addrlen) {
    ssize_t ret = orig_recvfrom ? orig_recvfrom(fd, buf, len, flags, src, addrlen) : -1;
    if (ret > 0 && fd >= 0 && fd < 4096 && g_game_fds[fd] && buf) record_sock_pkt("RECV", fd, buf, ret);
    return ret;
}

static CCCryptorStatus (*orig_CCCrypt)(
    CCOperation op, CCAlgorithm alg, CCOptions options,
    const void *key, size_t keyLength, const void *iv,
    const void *dataIn, size_t dataInLength,
    void *dataOut, size_t dataOutCapacity, size_t *dataOutMoved) = NULL;

static CCCryptorStatus hook_CCCrypt(
    CCOperation op, CCAlgorithm alg, CCOptions options,
    const void *key, size_t keyLength, const void *iv,
    const void *dataIn, size_t dataInLength,
    void *dataOut, size_t dataOutCapacity, size_t *dataOutMoved) {
    CCCryptorStatus st = orig_CCCrypt
        ? orig_CCCrypt(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutCapacity, dataOutMoved)
        : kCCUnimplemented;
    if (st == kCCSuccess && alg == kCCAlgorithmAES128) {
        const uint8_t *plain = (op == kCCEncrypt) ? (const uint8_t *)dataIn : (const uint8_t *)dataOut;
        size_t plen = (op == kCCEncrypt) ? dataInLength : (dataOutMoved ? *dataOutMoved : 0);
        if (plain && plen >= 4 && plen <= 65536) {
            AovSpyEntry *e = [[AovSpyEntry alloc] init];
            e.timestamp = AovNowString();
            e.tag = (op == kCCEncrypt) ? @"AES_ENC" : @"AES_DEC";
            e.summary = [NSString stringWithFormat:@"AES len=%zu", plen];
            e.detailText = AovHexDump(plain, plen, 512);
            [[AovSpyStore shared] addSocketEntry:e];
        }
    }
    return st;
}

static id (*orig_dataTaskReq)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)) = NULL;
static id hook_dataTaskReq(id self, SEL _cmd, NSURLRequest *req, void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    NSString *urlStr = req.URL.absoluteString ?: @"(nil)";
    NSString *method = req.HTTPMethod ?: @"GET";
    NSString *reqBody = AovFormatData(req.HTTPBody);
    if (!handler) return orig_dataTaskReq(self, _cmd, req, nil);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *rsp, NSError *err) {
        NSInteger code = [rsp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)rsp).statusCode : 0;
        AovSpyEntry *e = [[AovSpyEntry alloc] init];
        e.timestamp = AovNowString();
        e.tag = @"HTTP";
        e.summary = [NSString stringWithFormat:@"%@ [%ld] %@", method, (long)code, urlStr];
        e.detailText = [NSString stringWithFormat:@"Request:\n%@\n\nResponse:\n%@", reqBody, AovFormatData(data)];
        [[AovSpyStore shared] addHttpEntry:e];
        handler(data, rsp, err);
    };
    return orig_dataTaskReq(self, _cmd, req, wrap);
}

#pragma mark - Crash Logger

static char sAovCrashPath[1024] = {0};
static NSUncaughtExceptionHandler *sPrevExHandler = NULL;

static void AovSignalHandler(int sig) {
    if (sAovCrashPath[0]) {
        int fd = open(sAovCrashPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char hdr[64];
            int n = snprintf(hdr, sizeof(hdr), "=== FATAL SIGNAL %d ===\n", sig);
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

static void AovExHandler(NSException *ex) {
    if (sAovCrashPath[0]) {
        NSString *rep = [NSString stringWithFormat:@"=== NSException: %@ ===\nReason: %@\n%@",
                         ex.name, ex.reason, [ex.callStackSymbols componentsJoinedByString:@"\n"]];
        [rep writeToFile:[NSString stringWithUTF8String:sAovCrashPath] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    if (sPrevExHandler) sPrevExHandler(ex);
}

static void AovInstallCrashLogger(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"/tmp";
    NSString *dir = [docs stringByAppendingPathComponent:@"TgcpSpyLogs"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *crashPath = [dir stringByAppendingPathComponent:@"last_crash.txt"];
    strlcpy(sAovCrashPath, crashPath.UTF8String, sizeof(sAovCrashPath));

    if ([[NSFileManager defaultManager] fileExistsAtPath:crashPath]) {
        NSString *prev = [NSString stringWithContentsOfFile:crashPath encoding:NSUTF8StringEncoding error:nil];
        if (prev.length > 0) {
            AovSpyEntry *e = [[AovSpyEntry alloc] init];
            e.timestamp = AovNowString();
            e.tag = @"CRASH";
            e.summary = @"Phát hiện crash ở lần chạy trước (nhấn để xem)";
            e.detailText = prev;
            [[AovSpyStore shared] addActionEntry:e];
        }
        [[NSFileManager defaultManager] removeItemAtPath:crashPath error:nil];
    }

    sPrevExHandler = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(&AovExHandler);
    int sigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE};
    for (int i = 0; i < 6; i++) signal(sigs[i], AovSignalHandler);
}

#pragma mark - Constructor

__attribute__((constructor))
static void AovSnifferInit(void) {
    AovInstallCrashLogger();

    aov_swizzle([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:),
                (IMP)hook_dataTaskReq, (IMP *)&orig_dataTaskReq);
    aov_swizzle([UIWindow class], @selector(sendEvent:),
                (IMP)hook_UIWindow_sendEvent, (IMP *)&orig_UIWindow_sendEvent);
    aov_swizzle([UIApplication class], @selector(sendAction:to:from:forEvent:),
                (IMP)hook_UIApp_sendAction, (IMP *)&orig_UIApp_sendAction);
    aov_swizzle([UIViewController class], @selector(viewDidAppear:),
                (IMP)hook_UIVC_viewDidAppear, (IMP *)&orig_UIVC_viewDidAppear);
    aov_swizzle([NSData class], @selector(writeToFile:atomically:),
                (IMP)hook_NSData_writeToFile, (IMP *)&orig_NSData_writeToFile);

    struct rebinding rebinds[] = {
        {"connect", (void *)hook_connect, (void **)&orig_connect},
        {"send", (void *)hook_send, (void **)&orig_send},
        {"recv", (void *)hook_recv, (void **)&orig_recv},
        {"sendto", (void *)hook_sendto, (void **)&orig_sendto},
        {"recvfrom", (void *)hook_recvfrom, (void **)&orig_recvfrom},
        {"CCCrypt", (void *)hook_CCCrypt, (void **)&orig_CCCrypt},
    };
    safe_rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

    [[AovSpyFloatingController shared] install];
}
