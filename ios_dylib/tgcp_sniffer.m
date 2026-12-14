/*
 * tgcp_sniffer.m — Standalone Floating UI Spy Logger + Crash Catcher for AoV IPA
 * Modeled after WxAppSpyLogger.m:
 * - Floating draggable "SPY" button over the app
 * - 2 Tabs: [1] TGCP / Socket & Crash | [2] HTTP / API
 * - Search, Tap-to-View-Detail, Copy, Export (.TXT / Share Sheet)
 * - Crash Logger (NSException + POSIX signals) -> Documents/TgcpSpyLogs/last_crash.txt
 * - Safe fishhook (only .app/ images + vm_protect on __DATA_CONST) + NSURLSession swizzling
 */

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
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

static NSString * const kTgcpSpyUpdatedNotification = @"TgcpSpyUpdatedNotification";
static const NSInteger kTgcpSpyBtnTag = 16411401;
static const NSUInteger kTgcpMaxEntries = 2000;

#pragma mark - Helpers

static NSString *TgcpNowString(void) {
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fmt = [[NSDateFormatter alloc] init];
        fmt.dateFormat = @"HH:mm:ss.SSS";
    });
    return [fmt stringFromDate:[NSDate date]];
}

static NSString *TgcpHexDump(const uint8_t *bytes, NSUInteger length, NSUInteger maxPreview) {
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

static NSString *TgcpFormatData(NSData *data) {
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
    return TgcpHexDump((const uint8_t *)slice.bytes, slice.length, 512);
}

#pragma mark - Models & Store

@interface TgcpSpyEntry : NSObject
@property (nonatomic, copy) NSString *timestamp;
@property (nonatomic, copy) NSString *tag;      // SEND / RECV / CONN / CRASH / HTTP
@property (nonatomic, copy) NSString *summary;
@property (nonatomic, copy) NSString *detailText;
@end

@implementation TgcpSpyEntry
@end

@interface TgcpSpyStore : NSObject
@property (nonatomic, strong) NSMutableArray<TgcpSpyEntry *> *socketEntries;
@property (nonatomic, strong) NSMutableArray<TgcpSpyEntry *> *httpEntries;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, copy) NSString *logFilePath;
+ (instancetype)shared;
- (void)addSocketEntry:(TgcpSpyEntry *)entry;
- (void)addHttpEntry:(TgcpSpyEntry *)entry;
- (NSArray<TgcpSpyEntry *> *)snapshotSockets;
- (NSArray<TgcpSpyEntry *> *)snapshotHttp;
- (void)clearAll;
- (NSString *)exportAllText;
@end

@implementation TgcpSpyStore

+ (instancetype)shared {
    static TgcpSpyStore *s = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s = [[TgcpSpyStore alloc] init];
    });
    return s;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _socketEntries = [NSMutableArray array];
        _httpEntries = [NSMutableArray array];
        _queue = dispatch_queue_create("com.aov.tgcpspy.store", DISPATCH_QUEUE_SERIAL);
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
        [[NSNotificationCenter defaultCenter] postNotificationName:kTgcpSpyUpdatedNotification object:nil];
    });
}

- (void)addSocketEntry:(TgcpSpyEntry *)entry {
    if (!entry) return;
    dispatch_async(self.queue, ^{
        [self.socketEntries insertObject:entry atIndex:0];
        if (self.socketEntries.count > kTgcpMaxEntries) {
            [self.socketEntries removeLastObject];
        }
        [self appendDiskLine:[NSString stringWithFormat:@"[%@] [%@] %@", entry.timestamp, entry.tag, entry.summary]];
        [self notifyUpdated];
    });
}

- (void)addHttpEntry:(TgcpSpyEntry *)entry {
    if (!entry) return;
    dispatch_async(self.queue, ^{
        [self.httpEntries insertObject:entry atIndex:0];
        if (self.httpEntries.count > kTgcpMaxEntries) {
            [self.httpEntries removeLastObject];
        }
        [self notifyUpdated];
    });
}

- (NSArray<TgcpSpyEntry *> *)snapshotSockets {
    __block NSArray *copy = nil;
    dispatch_sync(self.queue, ^{
        copy = [self.socketEntries copy];
    });
    return copy ?: @[];
}

- (NSArray<TgcpSpyEntry *> *)snapshotHttp {
    __block NSArray *copy = nil;
    dispatch_sync(self.queue, ^{
        copy = [self.httpEntries copy];
    });
    return copy ?: @[];
}

- (void)clearAll {
    dispatch_async(self.queue, ^{
        [self.socketEntries removeAllObjects];
        [self.httpEntries removeAllObjects];
        [self notifyUpdated];
    });
}

- (NSString *)exportAllText {
    NSMutableString *sb = [NSMutableString string];
    [sb appendString:@"=== TGCP / SOCKET LOGS ===\n"];
    for (TgcpSpyEntry *e in [self snapshotSockets]) {
        [sb appendFormat:@"[%@] [%@] %@\n%@\n------------------------\n", e.timestamp, e.tag, e.summary, e.detailText ?: @""];
    }
    [sb appendString:@"\n=== HTTP / API LOGS ===\n"];
    for (TgcpSpyEntry *e in [self snapshotHttp]) {
        [sb appendFormat:@"[%@] [%@] %@\n%@\n------------------------\n", e.timestamp, e.tag, e.summary, e.detailText ?: @""];
    }
    return [sb copy];
}

@end

#pragma mark - Detail & Main Viewer UI (Modeled after WxAppSpyLogger)

@interface TgcpSpyDetailVC : UIViewController
@property (nonatomic, copy) NSString *titleText;
@property (nonatomic, copy) NSString *bodyText;
@end

@implementation TgcpSpyDetailVC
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

@interface TgcpSpyViewerVC : UIViewController <UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate>
@property (nonatomic, strong) UISegmentedControl *tabSegment;
@property (nonatomic, strong) UISearchBar *searchBar;
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) NSArray<TgcpSpyEntry *> *filteredSockets;
@property (nonatomic, strong) NSArray<TgcpSpyEntry *> *filteredHttp;
@property (nonatomic, copy) NSString *searchQuery;
@end

@implementation TgcpSpyViewerVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.title = @"TGCP Spy Logger";

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemClose target:self action:@selector(onClose)];
    UIBarButtonItem *exportBtn = [[UIBarButtonItem alloc]
        initWithTitle:@"Xuất" style:UIBarButtonItemStylePlain target:self action:@selector(onExport)];
    UIBarButtonItem *clearBtn = [[UIBarButtonItem alloc]
        initWithTitle:@"Xóa" style:UIBarButtonItemStylePlain target:self action:@selector(onClear)];
    self.navigationItem.rightBarButtonItems = @[exportBtn, clearBtn];

    self.tabSegment = [[UISegmentedControl alloc] initWithItems:@[@"TGCP / Socket", @"HTTP / API"]];
    self.tabSegment.selectedSegmentIndex = 0;
    self.tabSegment.translatesAutoresizingMaskIntoConstraints = NO;
    [self.tabSegment addTarget:self action:@selector(onTabChanged) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.tabSegment];

    self.searchBar = [[UISearchBar alloc] init];
    self.searchBar.placeholder = @"Tìm MsgID, IP, URL, Hex...";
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

    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(reloadData) name:kTgcpSpyUpdatedNotification object:nil];
    [self reloadData];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onClose { [self dismissViewControllerAnimated:YES completion:nil]; }
- (void)onClear { [[TgcpSpyStore shared] clearAll]; }
- (void)onTabChanged { [self.tableView reloadData]; }

- (void)onExport {
    NSString *txt = [[TgcpSpyStore shared] exportAllText];
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"/tmp";
    NSString *path = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"tgcp_export_%ld.txt", (long)[[NSDate date] timeIntervalSince1970]]];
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

- (void)reloadData {
    NSArray<TgcpSpyEntry *> *socks = [[TgcpSpyStore shared] snapshotSockets];
    NSArray<TgcpSpyEntry *> *https = [[TgcpSpyStore shared] snapshotHttp];
    [self.tabSegment setTitle:[NSString stringWithFormat:@"TGCP / Socket (%lu)", (unsigned long)socks.count] forSegmentAtIndex:0];
    [self.tabSegment setTitle:[NSString stringWithFormat:@"HTTP / API (%lu)", (unsigned long)https.count] forSegmentAtIndex:1];

    NSString *q = self.searchQuery.lowercaseString;
    if (q.length == 0) {
        self.filteredSockets = socks;
        self.filteredHttp = https;
    } else {
        NSMutableArray *fs = [NSMutableArray array];
        for (TgcpSpyEntry *e in socks) {
            NSString *blob = [NSString stringWithFormat:@"%@ %@ %@", e.tag, e.summary, e.detailText].lowercaseString;
            if ([blob containsString:q]) [fs addObject:e];
        }
        NSMutableArray *fh = [NSMutableArray array];
        for (TgcpSpyEntry *e in https) {
            NSString *blob = [NSString stringWithFormat:@"%@ %@ %@", e.tag, e.summary, e.detailText].lowercaseString;
            if ([blob containsString:q]) [fh addObject:e];
        }
        self.filteredSockets = fs;
        self.filteredHttp = fh;
    }
    [self.tableView reloadData];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (self.tabSegment.selectedSegmentIndex == 0) ? self.filteredSockets.count : self.filteredHttp.count;
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    return 66.0;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"TgcpCell"];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"TgcpCell"];
        cell.textLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:11];
        cell.detailTextLabel.numberOfLines = 2;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    }
    NSArray<TgcpSpyEntry *> *arr = (self.tabSegment.selectedSegmentIndex == 0) ? self.filteredSockets : self.filteredHttp;
    TgcpSpyEntry *e = arr[indexPath.row];
    cell.textLabel.text = [NSString stringWithFormat:@"[%@] %@", e.tag, e.summary];
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ | %@", e.timestamp, e.detailText ?: @""];
    if ([e.tag isEqualToString:@"CRASH"]) {
        cell.textLabel.textColor = [UIColor systemRedColor];
    } else if ([e.tag isEqualToString:@"SEND"]) {
        cell.textLabel.textColor = [UIColor systemOrangeColor];
    } else if ([e.tag isEqualToString:@"RECV"]) {
        cell.textLabel.textColor = [UIColor systemGreenColor];
    } else {
        cell.textLabel.textColor = [UIColor labelColor];
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSArray<TgcpSpyEntry *> *arr = (self.tabSegment.selectedSegmentIndex == 0) ? self.filteredSockets : self.filteredHttp;
    TgcpSpyEntry *e = arr[indexPath.row];
    TgcpSpyDetailVC *dvc = [[TgcpSpyDetailVC alloc] init];
    dvc.titleText = [NSString stringWithFormat:@"[%@] %@", e.tag, e.timestamp];
    dvc.bodyText = [NSString stringWithFormat:@"%@\n\n%@", e.summary, e.detailText ?: @""];
    [self.navigationController pushViewController:dvc animated:YES];
}

@end

@interface TgcpSpyFloatingController : NSObject
@property (nonatomic, strong) UIButton *floatingBtn;
+ (instancetype)shared;
- (void)install;
@end

@implementation TgcpSpyFloatingController

+ (instancetype)shared {
    static TgcpSpyFloatingController *s = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s = [[TgcpSpyFloatingController alloc] init];
    });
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
        if ([win viewWithTag:kTgcpSpyBtnTag]) return;

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
        btn.tag = kTgcpSpyBtnTag;
        btn.frame = CGRectMake(16, 120, 56, 36);
        btn.backgroundColor = [[UIColor systemBlueColor] colorWithAlphaComponent:0.85];
        btn.layer.cornerRadius = 18;
        btn.layer.borderWidth = 1.5;
        btn.layer.borderColor = [UIColor whiteColor].CGColor;
        [btn setTitle:@"SPY" forState:UIControlStateNormal];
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
    while (top.presentedViewController) {
        top = top.presentedViewController;
    }
    if (!top) return;
    TgcpSpyViewerVC *vc = [[TgcpSpyViewerVC alloc] init];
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

#pragma mark - Socket & HTTP Hooks

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*orig_send)(int, const void *, size_t, int) = NULL;
static ssize_t (*orig_recv)(int, void *, size_t, int) = NULL;
static uint8_t g_game_fds[4096] = {0};

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET && fd >= 0 && fd < 4096) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint16_t port = ntohs(sin->sin_port);
        char ip[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        if (port != 80 && port != 443 && port != 53) {
            g_game_fds[fd] = 1;
            TgcpSpyEntry *e = [[TgcpSpyEntry alloc] init];
            e.timestamp = TgcpNowString();
            e.tag = @"CONN";
            e.summary = [NSString stringWithFormat:@"%s:%u (fd=%d)", ip, port, fd];
            e.detailText = e.summary;
            [[TgcpSpyStore shared] addSocketEntry:e];
        } else {
            g_game_fds[fd] = 0;
        }
    }
    return orig_connect ? orig_connect(fd, addr, addrlen) : -1;
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    if (fd >= 0 && fd < 4096 && g_game_fds[fd] && buf && len > 0) {
        NSData *cp = [NSData dataWithBytes:buf length:MIN(len, (size_t)1024)];
        TgcpSpyEntry *e = [[TgcpSpyEntry alloc] init];
        e.timestamp = TgcpNowString();
        e.tag = @"SEND";
        e.summary = [NSString stringWithFormat:@"fd=%d len=%zu", fd, len];
        e.detailText = TgcpHexDump((const uint8_t *)cp.bytes, cp.length, 512);
        [[TgcpSpyStore shared] addSocketEntry:e];
    }
    return orig_send ? orig_send(fd, buf, len, flags) : -1;
}

static ssize_t hook_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t ret = orig_recv ? orig_recv(fd, buf, len, flags) : -1;
    if (ret > 0 && fd >= 0 && fd < 4096 && g_game_fds[fd] && buf) {
        NSData *cp = [NSData dataWithBytes:buf length:MIN((size_t)ret, (size_t)1024)];
        TgcpSpyEntry *e = [[TgcpSpyEntry alloc] init];
        e.timestamp = TgcpNowString();
        e.tag = @"RECV";
        e.summary = [NSString stringWithFormat:@"fd=%d len=%zd", fd, ret];
        e.detailText = TgcpHexDump((const uint8_t *)cp.bytes, cp.length, 512);
        [[TgcpSpyStore shared] addSocketEntry:e];
    }
    return ret;
}

// Safe NSURLSession ObjC Swizzle
static id (*orig_dataTaskReq)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)) = NULL;
static id hook_dataTaskReq(id self, SEL _cmd, NSURLRequest *req, void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    NSString *urlStr = req.URL.absoluteString ?: @"(nil)";
    NSString *method = req.HTTPMethod ?: @"GET";
    NSString *reqBody = TgcpFormatData(req.HTTPBody);
    if (!handler) {
        return orig_dataTaskReq(self, _cmd, req, nil);
    }
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *rsp, NSError *err) {
        NSInteger code = [rsp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)rsp).statusCode : 0;
        TgcpSpyEntry *e = [[TgcpSpyEntry alloc] init];
        e.timestamp = TgcpNowString();
        e.tag = @"HTTP";
        e.summary = [NSString stringWithFormat:@"%@ [%ld] %@", method, (long)code, urlStr];
        e.detailText = [NSString stringWithFormat:@"Request:\n%@\n\nResponse:\n%@", reqBody, TgcpFormatData(data)];
        [[TgcpSpyStore shared] addHttpEntry:e];
        handler(data, rsp, err);
    };
    return orig_dataTaskReq(self, _cmd, req, wrap);
}

#pragma mark - Crash Logger

static char sTgcpCrashPath[1024] = {0};
static NSUncaughtExceptionHandler *sPrevExHandler = NULL;

static void TgcpSignalHandler(int sig) {
    if (sTgcpCrashPath[0]) {
        int fd = open(sTgcpCrashPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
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

static void TgcpExHandler(NSException *ex) {
    if (sTgcpCrashPath[0]) {
        NSString *rep = [NSString stringWithFormat:@"=== NSException: %@ ===\nReason: %@\n%@",
                         ex.name, ex.reason, [ex.callStackSymbols componentsJoinedByString:@"\n"]];
        [rep writeToFile:[NSString stringWithUTF8String:sTgcpCrashPath] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    if (sPrevExHandler) sPrevExHandler(ex);
}

static void TgcpInstallCrashLogger(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"/tmp";
    NSString *dir = [docs stringByAppendingPathComponent:@"TgcpSpyLogs"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *crashPath = [dir stringByAppendingPathComponent:@"last_crash.txt"];
    strlcpy(sTgcpCrashPath, crashPath.UTF8String, sizeof(sTgcpCrashPath));

    if ([[NSFileManager defaultManager] fileExistsAtPath:crashPath]) {
        NSString *prev = [NSString stringWithContentsOfFile:crashPath encoding:NSUTF8StringEncoding error:nil];
        if (prev.length > 0) {
            TgcpSpyEntry *e = [[TgcpSpyEntry alloc] init];
            e.timestamp = TgcpNowString();
            e.tag = @"CRASH";
            e.summary = @"Phát hiện crash ở lần chạy trước (nhấn để xem)";
            e.detailText = prev;
            [[TgcpSpyStore shared] addSocketEntry:e];
        }
        [[NSFileManager defaultManager] removeItemAtPath:crashPath error:nil];
    }

    sPrevExHandler = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(&TgcpExHandler);
    int sigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE};
    for (int i = 0; i < 6; i++) signal(sigs[i], TgcpSignalHandler);
}

#pragma mark - Constructor

__attribute__((constructor))
static void TgcpSnifferInit(void) {
    TgcpInstallCrashLogger();

    Method m = class_getInstanceMethod([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:));
    if (m) {
        orig_dataTaskReq = (id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))method_getImplementation(m);
        method_setImplementation(m, (IMP)hook_dataTaskReq);
    }

    struct rebinding rebinds[] = {
        {"connect", (void *)hook_connect, (void **)&orig_connect},
        {"send", (void *)hook_send, (void **)&orig_send},
        {"recv", (void *)hook_recv, (void **)&orig_recv},
    };
    safe_rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

    [[TgcpSpyFloatingController shared] install];
}
