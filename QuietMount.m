#import <AppKit/AppKit.h>
#import <NetFS/NetFS.h>
#import <Network/Network.h>
#import <math.h>
#import <ServiceManagement/ServiceManagement.h>
#import <dispatch/dispatch.h>
#import <sys/mount.h>
#import <sys/file.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <signal.h>
#import <string.h>
#import <stdlib.h>
#import "QMShareListing.h"
#import "QMPolicy.h"
#import "QMUpdate.h"

static NSString *AppVersion(void) {
    return [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"0.4";
}
static NSString *AppTitle(void) { return [@"QuietMount " stringByAppendingString:AppVersion()]; }

static NSString *Trim(NSString *s) {
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

// Root SMB shares only. No credential material is accepted in configuration.
static NSURL *ShareURL(NSString *host, NSString *folder) {
    host = Trim(host); folder = Trim(folder);
    if (!QMValidHost(host) || !QMValidShareName(folder)) return nil;
    NSURLComponents *components = [[NSURLComponents alloc] init];
    components.scheme = @"smb";
    components.host = host;
    components.path = [@"/" stringByAppendingString:folder];
    return components.URL;
}

// Snapshot the cached local mount table. Never enumerate directories on an
// offline share or expose the userinfo portion of an SMB mount source.
static NSArray<NSDictionary *> *MountedShares(void) {
    NSMutableArray<NSDictionary *> *results = [NSMutableArray array];
    @synchronized (NSProcessInfo.processInfo) {
        struct statfs *mounts = NULL;
        int count = getmntinfo(&mounts, MNT_NOWAIT);
        for (int i=0; i<count; i++) {
            if (strcmp(mounts[i].f_fstypename, "smbfs")) continue;
            NSString *source = [NSString stringWithUTF8String:mounts[i].f_mntfromname];
            NSString *path = [NSString stringWithUTF8String:mounts[i].f_mntonname];
            if (![source hasPrefix:@"//"] || !path.length) continue;
            NSString *mountURL=[@"smb:" stringByAppendingString:source];
            NSURLComponents *parts = [NSURLComponents componentsWithString:mountURL];
            if(!parts) {
                // Older Foundation releases reject literal spaces in a URL.
                parts=[NSURLComponents componentsWithString:
                        [mountURL stringByReplacingOccurrencesOfString:@" " withString:@"%20"]];
            }
            NSString *host = parts.host;
            NSString *folder = parts.path;
            if (![folder hasPrefix:@"/"] || folder.length<2) continue;
            folder = [folder substringFromIndex:1];
            if (!ShareURL(host,folder) || (parts.port && parts.port.integerValue!=445)) continue;
            [results addObject:@{@"host":host, @"folder":folder, @"path":path,
                                 @"name":path.lastPathComponent ?: folder}];
        }
    }
    return results;
}

static NSString *CanonicalHost(NSString *host) {
    return [host hasSuffix:@"."] ? [host substringToIndex:host.length-1] : host;
}
static NSString *MountedPathInSnapshot(NSURL *target, NSArray<NSDictionary *> *snapshot) {
    if(!target.host.length || !target.path.length) return nil;
    for (NSDictionary *entry in snapshot) {
        if ([CanonicalHost(entry[@"host"]) caseInsensitiveCompare:CanonicalHost(target.host)]==NSOrderedSame &&
            [[@"/" stringByAppendingString:entry[@"folder"]] caseInsensitiveCompare:target.path]==NSOrderedSame)
            return entry[@"path"];
    }
    return nil;
}

static NSString *MountedPath(NSURL *target) {
    return MountedPathInSnapshot(target, MountedShares());
}

// A native, bounded TCP connectivity check. No netcat child process, repeated
// sleeps or password prompts. The serial mount worker waits, never the UI.
static BOOL SMBReachable(NSString *host) {
    nw_endpoint_t endpoint = nw_endpoint_create_host(host.UTF8String, "445");
    nw_parameters_t parameters = nw_parameters_create_secure_tcp(
        NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
    if (!endpoint || !parameters) return NO;
    nw_connection_t connection = nw_connection_create(endpoint, parameters);
    if (!connection) return NO;
    static dispatch_queue_t callbacks;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        callbacks = dispatch_queue_create("com.quietmount.probes", DISPATCH_QUEUE_SERIAL);
    });
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block BOOL reachable = NO;
    __block BOOL complete = NO;
    nw_connection_set_queue(connection, callbacks);
    nw_connection_set_state_changed_handler(connection, ^(nw_connection_state_t state, nw_error_t error) {
        (void)error;
        if (complete) return;
        if (state == nw_connection_state_ready || state == nw_connection_state_failed ||
            state == nw_connection_state_cancelled) {
            complete = YES;
            reachable = state == nw_connection_state_ready;
            dispatch_semaphore_signal(done);
        }
    });
    nw_connection_start(connection);
    long wait = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC));
    nw_connection_cancel(connection);
    return wait == 0 && reachable;
}

static int MountQuietly(NSURL *url) {
    NSDictionary *options = @{@"UIOption": @"NoUI"};
    CFArrayRef mounts = NULL;
    int status = NetFSMountURLSync((__bridge CFURLRef)url, NULL, NULL, NULL,
                                    (__bridge CFDictionaryRef)options, NULL, &mounts);
    if (mounts) CFRelease(mounts);
    return status;
}
static BOOL AuthError(int status) {
    return status == EACCES || status == EPERM || status == -128 ||
           status == -5999 || status == -5997 || status == -5045 ||
           status == -5046 || status == -6004 || status == -25293 || status == -25308;
}

@interface QMShare : NSObject
@property(nonatomic, copy) NSString *name;
@property(nonatomic, copy) NSString *host;
@property(nonatomic, copy) NSString *folder;
@property(nonatomic) BOOL automatic;
@property(nonatomic) NSInteger delay;
@property(nonatomic) NSInteger interval;
@property(nonatomic) NSInteger limit;
@property(nonatomic) NSInteger failures;
@property(nonatomic) NSInteger generation;
@property(nonatomic) QMState state;
@property(nonatomic) BOOL hold;
@property(nonatomic, copy) NSString *detail;
@property(nonatomic, copy) NSString *lastError;
@property(nonatomic) NSTimeInterval nextAttemptUptime;
@property(nonatomic) NSTimeInterval lastRecovery;
@property(nonatomic, readonly) NSURL *url;
- (NSDictionary *)record;
+ (instancetype)fromRecord:(NSDictionary *)record;
@end
@implementation QMShare
- (NSURL *)url { return ShareURL(self.host, self.folder); }
- (NSDictionary *)record {
    return @{@"name":self.name, @"host":self.host, @"folder":self.folder,
             @"automatic":@(self.automatic), @"delay":@(self.delay),
             @"interval":@(self.interval), @"limit":@(self.limit)};
}
+ (instancetype)fromRecord:(NSDictionary *)r {
    if (![r isKindOfClass:NSDictionary.class]) return nil;
    for (NSString *key in @[@"name",@"host",@"folder"])
        if (![r[key] isKindOfClass:NSString.class]) return nil;
    QMShare *s = [QMShare new];
    s.name = r[@"name"]; s.host = r[@"host"]; s.folder = r[@"folder"];
    if (!s.name.length || !s.url) return nil;
    s.automatic = [r[@"automatic"] boolValue];
    s.delay = MAX(0, MIN(300, [r[@"delay"] integerValue]));
    s.interval = MAX(5, MIN(300, [r[@"interval"] integerValue]));
    s.limit = MAX(1, MIN(10, [r[@"limit"] integerValue]));
    s.state = QMIdle;
    s.detail = @"Not connected";
    return s;
}
@end

static NSString *StateText(QMShare *s) {
    switch (s.state) {
        case QMIdle: return @"Disconnected";
        case QMWaiting: return s.failures ? [NSString stringWithFormat:@"Retry %ld/%ld", (long)(s.failures+1), (long)s.limit] : @"Waiting";
        case QMBusy: return @"Connecting";
        case QMConnected: return @"Mounted";
        case QMOffline: return @"Stopped";
        case QMAuth: return @"Sign-in needed";
        case QMPaused: return @"Paused";
        case QMDisconnecting: return @"Disconnecting";
    }
    return @"Disconnected";
}

static NSImage *DrawMenuIcon(BOOL active, BOOL paused) {
    // Hand-drawn 20x18 monochrome server and crescent, as a native template image.
    NSImage *image = [NSImage imageWithSize:NSMakeSize(20,18) flipped:NO drawingHandler:^BOOL(NSRect r) {
        (void)r;
        [NSColor.blackColor setStroke];
        [NSColor.blackColor setFill];
        NSBezierPath *drive = [NSBezierPath bezierPathWithRoundedRect:NSMakeRect(1.2,2.1,13.4,10.6) xRadius:2.3 yRadius:2.3];
        drive.lineWidth = 1.45;
        [drive stroke];
        NSBezierPath *seam = [NSBezierPath bezierPath];
        [seam moveToPoint:NSMakePoint(1.9,7.4)]; [seam lineToPoint:NSMakePoint(13.7,7.4)];
        seam.lineWidth=1.05; [seam stroke];
        for (NSInteger i=0;i<2;i++) {
            NSBezierPath *dot=[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(4.1,4.05+5.15*i,1.65,1.65)];
            if(active) [dot fill]; else {dot.lineWidth=0.75; [dot stroke];}
        }
        if (paused) {
            [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(15.5,10.2,1.3,6) xRadius:0.4 yRadius:0.4] fill];
            [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(18,10.2,1.3,6) xRadius:0.4 yRadius:0.4] fill];
        } else {
            NSBezierPath *moon=[NSBezierPath bezierPath];
            [moon moveToPoint:NSMakePoint(16.3,17.2)];
            [moon curveToPoint:NSMakePoint(19.6,10.4) controlPoint1:NSMakePoint(12.3,11.1) controlPoint2:NSMakePoint(16.9,8.9)];
            [moon curveToPoint:NSMakePoint(16.3,17.2) controlPoint1:NSMakePoint(15.3,12.5) controlPoint2:NSMakePoint(16.0,15.6)];
            [moon closePath]; [moon fill];
        }
        return YES;
    }];
    image.template=YES;
    return image;
}

static NSImage *MenuIcon(BOOL active, BOOL paused) {
    // AppKit calls this on the main thread. Keep the four original variants
    // rather than allocating a new drawing block after every state change.
    static NSArray<NSImage *> *icons;
    if (!icons) icons = @[DrawMenuIcon(NO, NO), DrawMenuIcon(YES, NO),
                          DrawMenuIcon(NO, YES), DrawMenuIcon(YES, YES)];
    return icons[(active ? 1 : 0) + (paused ? 2 : 0)];
}

static NSString *StateDetail(QMShare *share) {
    if (share.state == QMWaiting) {
        NSTimeInterval remaining = MAX(0, share.nextAttemptUptime - NSProcessInfo.processInfo.systemUptime);
        NSInteger seconds = (NSInteger)ceil(remaining);
        if (seconds == 0) return @"Attempt queued";
        return [NSString stringWithFormat:@"Next attempt in %ld seconds", (long)seconds];
    }
    return share.detail ?: StateText(share);
}

// A short-lived, on-demand Bonjour browser. It is never created at login,
// and its browser, resolver objects and timeout are all stopped on dismissal.
@interface QMServerBrowser : NSObject <NSNetServiceBrowserDelegate, NSNetServiceDelegate>
@property(nonatomic,strong) NSNetServiceBrowser *browser;
@property(nonatomic,strong) NSMutableArray<NSNetService *> *resolving;
@property(nonatomic,strong) NSMutableSet<NSString *> *hosts;
@property(nonatomic,strong) NSPopUpButton *list;
@property(nonatomic,strong) NSTextField *status;
@property(nonatomic,strong) NSButton *useButton;
@property(nonatomic,strong) NSTimer *timeout;
@property(nonatomic) BOOL active;
- (NSDictionary *)pick;
- (void)finish;
@end
@implementation QMServerBrowser
- (NSDictionary *)pick {
    self.resolving=[NSMutableArray array];
    self.hosts=[NSMutableSet set];
    self.list=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(0,33,420,28) pullsDown:NO];
    [self.list addItemWithTitle:@"Searching…"];
    self.list.enabled=NO;
    self.status=[NSTextField labelWithString:@"Looking for Bonjour SMB servers for up to 8 seconds."];
    self.status.frame=NSMakeRect(0,3,420,22);
    self.status.textColor=NSColor.secondaryLabelColor;
    self.status.font=[NSFont systemFontOfSize:11];
    NSView *view=[[NSView alloc] initWithFrame:NSMakeRect(0,0,420,70)];
    [view addSubview:self.list]; [view addSubview:self.status];
    NSAlert *alert=[NSAlert new];
    alert.messageText=@"Discover Network Servers";
    alert.informativeText=@"Choose a server advertising SMB on your local network. You'll enter its shared folder name next.";
    alert.accessoryView=view;
    self.useButton=[alert addButtonWithTitle:@"Use Server"];
    self.useButton.enabled=NO;
    [alert addButtonWithTitle:@"Cancel"];
    self.active=YES;
    self.browser=[NSNetServiceBrowser new];
    self.browser.delegate=self;
    [self.browser scheduleInRunLoop:NSRunLoop.mainRunLoop forMode:NSModalPanelRunLoopMode];
    self.timeout=[NSTimer timerWithTimeInterval:8 target:self selector:@selector(timedOut:) userInfo:nil repeats:NO];
    [NSRunLoop.mainRunLoop addTimer:self.timeout forMode:NSModalPanelRunLoopMode];
    [NSRunLoop.mainRunLoop addTimer:self.timeout forMode:NSRunLoopCommonModes];
    [self.browser searchForServicesOfType:@"_smb._tcp." inDomain:@"local."];
    NSModalResponse answer=[alert runModal];
    NSDictionary *chosen=answer==NSAlertFirstButtonReturn ? self.list.selectedItem.representedObject : nil;
    [self finish];
    return chosen;
}
- (void)netServiceBrowser:(NSNetServiceBrowser *)browser didFindService:(NSNetService *)service moreComing:(BOOL)moreComing {
    (void)browser;(void)moreComing;
    if(!self.active || self.resolving.count>=50 || [self.resolving containsObject:service]) return;
    [self.resolving addObject:service];
    service.delegate=self;
    [service scheduleInRunLoop:NSRunLoop.mainRunLoop forMode:NSModalPanelRunLoopMode];
    [service resolveWithTimeout:4];
}
- (void)netServiceDidResolveAddress:(NSNetService *)service {
    if(!self.active) return;
    NSString *host=CanonicalHost(service.hostName);
    if(service.port==445 && ShareURL(host,@"share") && ![self.hosts containsObject:host.lowercaseString]) {
        [self.hosts addObject:host.lowercaseString];
        if(self.hosts.count==1) [self.list removeAllItems];
        NSString *label=[NSString stringWithFormat:@"%@ — %@",service.name ?: host,host];
        [self.list addItemWithTitle:label];
        self.list.lastItem.representedObject=@{@"host":host,@"name":service.name ?: host};
        if(self.hosts.count==1) [self.list selectItemAtIndex:0];
        self.list.enabled=YES; self.useButton.enabled=YES;
        self.status.stringValue=[NSString stringWithFormat:@"%lu server(s) found. Still searching…",(unsigned long)self.hosts.count];
    }
    service.delegate=nil; [service stop];
}
- (void)netService:(NSNetService *)service didNotResolve:(NSDictionary<NSString *,NSNumber *> *)errorDict {
    (void)errorDict; service.delegate=nil; [service stop];
}
- (void)netServiceBrowser:(NSNetServiceBrowser *)browser didNotSearch:(NSDictionary<NSString *,NSNumber *> *)errorDict {
    (void)browser;(void)errorDict;
    [self finish];
    self.status.stringValue=@"Discovery unavailable. Check Local Network access or enter manually.";
}
- (void)timedOut:(NSTimer *)timer {
    (void)timer; [self finish];
    if(self.hosts.count) self.status.stringValue=[NSString stringWithFormat:@"%lu server(s) found.",(unsigned long)self.hosts.count];
    else {
        [self.list removeAllItems]; [self.list addItemWithTitle:@"No Bonjour SMB servers found"];
        self.status.stringValue=@"No results. Try a mounted share or enter the address manually.";
    }
}
- (void)finish {
    self.active=NO; [self.timeout invalidate]; self.timeout=nil;
    self.browser.delegate=nil; [self.browser stop];
    [self.browser removeFromRunLoop:NSRunLoop.mainRunLoop forMode:NSModalPanelRunLoopMode];
    self.browser=nil;
    for(NSNetService *service in self.resolving) {
        service.delegate=nil; [service stop];
        [service removeFromRunLoop:NSRunLoop.mainRunLoop forMode:NSModalPanelRunLoopMode];
    }
    [self.resolving removeAllObjects];
}
@end

// On-demand browser. Enumeration runs in a single, bounded smbutil process;
// it does not mount shares or write usernames/passwords to configuration.
@interface QMNetworkShareBrowser : NSObject <NSTableViewDataSource,NSTableViewDelegate,NSTextFieldDelegate>
@property(nonatomic,strong) NSTextField *hostField;
@property(nonatomic,strong) NSTextField *usernameField;
@property(nonatomic,strong) NSTextField *status;
@property(nonatomic,strong) NSButton *discoverButton;
@property(nonatomic,strong) NSButton *listButton;
@property(nonatomic,strong) NSButton *signInButton;
@property(nonatomic,strong) NSButton *useShareButton;
@property(nonatomic,strong) NSButton *useHostButton;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,copy) NSArray<NSDictionary *> *rows;
@property(nonatomic,copy) NSArray<NSString *> *remoteShares;
@property(nonatomic,strong) NSTask *task;
@property(nonatomic,strong) NSFileHandle *output;
@property(nonatomic,strong) NSTimer *deadline;
@property(nonatomic) BOOL active;
- (NSDictionary *)pickWithHost:(NSString *)host;
@end

// Unlinked private temporary file: no pipes to fill, no saved output or logs.
// Only a bounded amount is read after the utility exits.
static NSFileHandle *ListingOutput(void) {
    NSString *path=[NSTemporaryDirectory() stringByAppendingPathComponent:@"quietmount-listing.XXXXXX"];
    char *name=strdup(path.fileSystemRepresentation);
    if(!name) return nil;
    int fd=mkstemp(name);
    if(fd>=0 && unlink(name)!=0) {close(fd);fd=-1;}
    free(name);
    return fd<0 ? nil : [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
}

static BOOL SameHost(NSString *a,NSString *b) {
    return a.length && b.length &&
        [CanonicalHost(a) caseInsensitiveCompare:CanonicalHost(b)]==NSOrderedSame;
}

@implementation QMNetworkShareBrowser
- (void)updateButtons {
    BOOL valid=QMValidHost(Trim(self.hostField.stringValue));
    BOOL busy=self.task!=nil;
    NSInteger selected=self.table.selectedRow;
    self.hostField.enabled=!busy; self.usernameField.enabled=!busy;
    self.discoverButton.enabled=!busy; self.signInButton.enabled=valid && !busy;
    self.listButton.enabled=valid || busy;
    self.listButton.title=busy?@"Stop Listing":@"List Shares";
    self.useShareButton.enabled=!busy && selected>=0 && selected<(NSInteger)self.rows.count;
    self.useHostButton.enabled=valid && !busy;
}
- (void)reloadRows {
    NSString *host=Trim(self.hostField.stringValue);
    NSDictionary *selection=self.table.selectedRow>=0 && self.table.selectedRow<(NSInteger)self.rows.count ?
        self.rows[(NSUInteger)self.table.selectedRow] : nil;
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    NSMutableSet<NSString *> *mountedNames=[NSMutableSet set];
    // Local cached mount table only. Do not access directories on offline disks.
    for (NSDictionary *entry in MountedShares()) {
        if(host.length && !SameHost(host,entry[@"host"])) continue;
        NSString *folder=entry[@"folder"];
        if(host.length) [mountedNames addObject:folder.lowercaseString];
        [rows addObject:@{@"host":host.length?host:entry[@"host"],@"folder":folder,
                          @"name":folder,@"mounted":@YES,@"path":entry[@"path"]}];
    }
    if(QMValidHost(host)) {
        for(NSString *folder in self.remoteShares ?: @[]) {
            if([mountedNames containsObject:folder.lowercaseString] || !ShareURL(host,folder)) continue;
            [rows addObject:@{@"host":host,@"folder":folder,@"name":folder,@"mounted":@NO}];
        }
    }
    [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b) {
        BOOL ma=[a[@"mounted"] boolValue], mb=[b[@"mounted"] boolValue];
        if(ma!=mb) return ma?NSOrderedAscending:NSOrderedDescending;
        NSComparisonResult h=[a[@"host"] localizedCaseInsensitiveCompare:b[@"host"]];
        return h==NSOrderedSame ? [a[@"folder"] localizedStandardCompare:b[@"folder"]] : h;
    }];
    self.rows=rows;
    [self.table reloadData];
    NSInteger index=-1;
    if(selection) {
        for(NSUInteger i=0;i<self.rows.count;i++) {
            NSDictionary *r=self.rows[i];
            if(SameHost(r[@"host"],selection[@"host"]) &&
               [r[@"folder"] caseInsensitiveCompare:selection[@"folder"]]==NSOrderedSame) {
                index=(NSInteger)i;break;
            }
        }
    }
    if(index>=0) [self.table selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)index] byExtendingSelection:NO];
    else [self.table deselectAll:nil];
    [self updateButtons];
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView; return (NSInteger)self.rows.count;
}
- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    if(row<0 || row>=(NSInteger)self.rows.count) return nil;
    NSDictionary *entry=self.rows[(NSUInteger)row];
    NSTextField *cell=[tableView makeViewWithIdentifier:column.identifier owner:self];
    if(!cell) {
        cell=[NSTextField labelWithString:@""];
        cell.identifier=column.identifier;
        cell.lineBreakMode=NSLineBreakByTruncatingTail;
    }
    if([column.identifier isEqualToString:@"status"]) {
        BOOL mounted=[entry[@"mounted"] boolValue];
        cell.stringValue=mounted?@"Mounted":@"Not mounted";
        cell.textColor=mounted?NSColor.systemGreenColor:NSColor.secondaryLabelColor;
        cell.toolTip=mounted?entry[@"path"]:@"Available on server; not mounted under this address";
    } else {
        cell.stringValue=entry[column.identifier] ?: @"";
        cell.textColor=NSColor.labelColor; cell.toolTip=cell.stringValue;
    }
    return cell;
}
- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    (void)notification; [self updateButtons];
}
- (void)controlTextDidChange:(NSNotification *)notification {
    (void)notification;
    if(self.task) return;
    self.remoteShares=@[];
    self.status.stringValue=Trim(self.hostField.stringValue).length ?
        @"Click List Shares to query this server." : @"Currently mounted SMB shares are shown below.";
    [self reloadRows];
}
- (void)mountsChanged:(NSNotification *)notification {
    (void)notification;
    if(!NSThread.isMainThread) {
        [self performSelectorOnMainThread:@selector(mountsChanged:) withObject:nil waitUntilDone:NO
                                   modes:@[NSModalPanelRunLoopMode,NSDefaultRunLoopMode]];
        return;
    }
    if(self.active) [self reloadRows];
}
- (void)discover:(id)sender {
    (void)sender;
    QMServerBrowser *browser=[QMServerBrowser new];
    NSDictionary *chosen=[browser pick];
    if(!chosen || !self.active) return;
    NSString *previous=Trim(self.hostField.stringValue);
    if(previous.length && !SameHost(previous,chosen[@"host"])) self.usernameField.stringValue=@"";
    self.hostField.stringValue=chosen[@"host"];
    self.remoteShares=@[];
    [self reloadRows];
    [self listShares:nil];
}
- (void)signIn:(id)sender {
    (void)sender;
    NSString *host=Trim(self.hostField.stringValue);
    if(!QMValidHost(host)) return;
    NSURLComponents *parts=[NSURLComponents new];
    parts.scheme=@"smb";parts.host=host;
    if(parts.URL) {
        [NSWorkspace.sharedWorkspace openURL:parts.URL];
        self.status.stringValue=@"Sign in with Finder and save in Keychain, then return and click List Shares.";
    }
}
- (void)cancelListingWithStatus:(NSString *)message {
    NSTask *task=self.task;
    self.task=nil; self.output=nil;
    [self.deadline invalidate];self.deadline=nil;
    if(task.isRunning) {
        [task terminate];
        // A utility stalled in network I/O must not linger after cancellation.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
            if(task.isRunning) kill(task.processIdentifier,SIGKILL);
        });
    }
    if(message) self.status.stringValue=message;
    if(self.active) [self reloadRows];
}
- (void)listingTimedOut:(NSTimer *)timer {
    (void)timer;
    [self cancelListingWithStatus:@"Listing timed out. Check the server, network or sign-in and retry."];
}
- (void)taskFinished:(NSTask *)finished {
    if(!self.active || self.task!=finished) return;
    [self.deadline invalidate];self.deadline=nil;
    NSFileHandle *output=self.output;
    self.task=nil;self.output=nil;
    self.remoteShares=@[];
    if(finished.terminationReason!=NSTaskTerminationReasonExit || finished.terminationStatus!=0) {
        // Never show command output that might contain account or server details.
        self.status.stringValue=@"Cannot list shares. Sign in with Finder, check the address or try your SMB username.";
    } else {
        // Cap readback (one MiB) and reject incomplete/unknown-format output.
        NSError *error=nil;
        NSData *data=[output seekToOffset:0 error:&error] ? [output readDataUpToLength:1024*1024+1 error:&error] : nil;
        NSString *text=data && !error && data.length<=1024*1024 ?
            [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        BOOL recognized=NO;
        if(text) self.remoteShares=QMParseShareListing(text,&recognized);
        if(!recognized) self.status.stringValue=@"The server listing could not be read. Use a mounted drive or enter the share manually.";
        else if(!self.remoteShares.count) self.status.stringValue=@"No disk shares were returned for this session. Any local mounts remain listed.";
        else self.status.stringValue=[NSString stringWithFormat:@"%lu disk share(s) returned. Local mounts appear first.",(unsigned long)self.remoteShares.count];
    }
    [self reloadRows];
}
- (void)listShares:(id)sender {
    (void)sender;
    if(self.task) { [self cancelListingWithStatus:@"Listing stopped. Any local mounts remain listed."]; return; }
    NSString *host=Trim(self.hostField.stringValue);
    NSString *target=QMListingTarget(host,self.usernameField.stringValue);
    if(!target) {
        self.status.stringValue=@"Enter a hostname/IPv4 and an optional username or DOMAIN;username (no password).";
        return;
    }
    self.remoteShares=@[];
    NSFileHandle *output=ListingOutput();
    if(!output) {self.status.stringValue=@"Could not prepare the share listing.";[self reloadRows];return;}
    NSTask *task=[NSTask new];
    task.executableURL=[NSURL fileURLWithPath:@"/usr/bin/smbutil"];
    task.arguments=@[@"view",@"-N",target];
    NSMutableDictionary *environment=[NSProcessInfo.processInfo.environment mutableCopy];
    environment[@"LC_ALL"]=@"en_US.UTF-8";
    task.environment=environment;
    task.standardInput=NSFileHandle.fileHandleWithNullDevice;
    task.standardOutput=output;task.standardError=output;
    __weak QMNetworkShareBrowser *weakSelf=self;
    task.terminationHandler=^(NSTask *finished) {
        // AppKit's nested alert uses the modal run-loop mode. Deliver even
        // while the dialog is running, and discard completions after close.
        [weakSelf performSelectorOnMainThread:@selector(taskFinished:) withObject:finished waitUntilDone:NO
                                       modes:@[NSModalPanelRunLoopMode,NSDefaultRunLoopMode]];
    };
    self.task=task;self.output=output;
    if(![task launchAndReturnError:NULL]) {
        self.task=nil;self.output=nil;
        self.status.stringValue=@"Could not start macOS smbutil.";[self reloadRows];return;
    }
    self.status.stringValue=@"Listing shared folders… (up to 15 seconds; no password prompt)";
    self.deadline=[NSTimer timerWithTimeInterval:15 target:self selector:@selector(listingTimedOut:) userInfo:nil repeats:NO];
    [NSRunLoop.mainRunLoop addTimer:self.deadline forMode:NSModalPanelRunLoopMode];
    [NSRunLoop.mainRunLoop addTimer:self.deadline forMode:NSRunLoopCommonModes];
    [self reloadRows];
}
- (NSDictionary *)pickWithHost:(NSString *)host {
    self.active=YES;self.rows=@[];self.remoteShares=@[];
    NSView *view=[[NSView alloc] initWithFrame:NSMakeRect(0,0,560,350)];
    NSTextField *hostLabel=[NSTextField labelWithString:@"Server (hostname or IPv4)"];
    hostLabel.frame=NSMakeRect(0,327,405,18);[view addSubview:hostLabel];
    self.hostField=[NSTextField textFieldWithString:host ?: @""];
    self.hostField.placeholderString=@"server.local";self.hostField.delegate=self;
    self.hostField.frame=NSMakeRect(0,298,405,24);[view addSubview:self.hostField];
    self.discoverButton=[NSButton buttonWithTitle:@"Discover Servers…" target:self action:@selector(discover:)];
    self.discoverButton.frame=NSMakeRect(413,296,147,28);[view addSubview:self.discoverButton];

    NSTextField *userLabel=[NSTextField labelWithString:@"SMB username (optional, for browsing only)"];
    userLabel.frame=NSMakeRect(0,276,405,18);[view addSubview:userLabel];
    self.usernameField=[NSTextField textFieldWithString:@""];
    self.usernameField.placeholderString=@"Leave blank for the macOS default";self.usernameField.delegate=self;
    self.usernameField.frame=NSMakeRect(0,249,405,24);[view addSubview:self.usernameField];
    self.signInButton=[NSButton buttonWithTitle:@"Sign In with Finder…" target:self action:@selector(signIn:)];
    self.signInButton.frame=NSMakeRect(413,247,147,28);[view addSubview:self.signInButton];

    self.listButton=[NSButton buttonWithTitle:@"List Shares" target:self action:@selector(listShares:)];
    self.listButton.frame=NSMakeRect(0,208,132,28);[view addSubview:self.listButton];
    self.status=[NSTextField wrappingLabelWithString:host.length?@"Click List Shares to query this server.":@"Currently mounted SMB shares are shown below."];
    self.status.frame=NSMakeRect(144,198,416,40);
    self.status.textColor=NSColor.secondaryLabelColor;self.status.font=[NSFont systemFontOfSize:12];
    [view addSubview:self.status];

    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,560,190)];
    scroll.borderType=NSBezelBorder;scroll.hasVerticalScroller=YES;scroll.autohidesScrollers=YES;
    self.table=[[NSTableView alloc] initWithFrame:scroll.bounds];
    self.table.delegate=self;self.table.dataSource=self;
    self.table.usesAlternatingRowBackgroundColors=YES;self.table.rowHeight=23;
    self.table.allowsMultipleSelection=NO;self.table.allowsEmptySelection=YES;
    self.table.columnAutoresizingStyle=NSTableViewLastColumnOnlyAutoresizingStyle;
    NSArray<NSArray *> *columns=@[@[@"folder",@"Shared folder",@220],@[@"host",@"Server",@210],@[@"status",@"Status",@110]];
    for(NSArray *column in columns) {
        NSTableColumn *c=[[NSTableColumn alloc] initWithIdentifier:column[0]];
        c.title=column[1];c.width=[column[2] doubleValue];c.minWidth=80;
        [self.table addTableColumn:c];
    }
    scroll.documentView=self.table;[view addSubview:scroll];
    NSAlert *alert=[NSAlert new];
    alert.messageText=@"Browse Network Shares";
    alert.informativeText=@"Discover an SMB server or enter its address. Select a shared folder to fill in connection settings. No share is mounted by browsing.";
    alert.accessoryView=view;
    self.useShareButton=[alert addButtonWithTitle:@"Use Share"];
    self.useHostButton=[alert addButtonWithTitle:@"Use Server Only"];
    self.useHostButton.keyEquivalent=@"";
    NSButton *cancel=[alert addButtonWithTitle:@"Cancel"];
    cancel.keyEquivalent=@"\033";
    [self reloadRows];
    NSNotificationCenter *nc=NSWorkspace.sharedWorkspace.notificationCenter;
    [nc addObserver:self selector:@selector(mountsChanged:) name:NSWorkspaceDidMountNotification object:nil];
    [nc addObserver:self selector:@selector(mountsChanged:) name:NSWorkspaceDidUnmountNotification object:nil];
    NSModalResponse answer=[alert runModal];
    NSDictionary *chosen=nil;
    NSInteger index=self.table.selectedRow;
    if(answer==NSAlertFirstButtonReturn && !self.task && index>=0 && index<(NSInteger)self.rows.count)
        chosen=self.rows[(NSUInteger)index];
    else if(answer==NSAlertSecondButtonReturn && !self.task && QMValidHost(Trim(self.hostField.stringValue)))
        chosen=@{@"host":Trim(self.hostField.stringValue)};
    self.active=NO;[nc removeObserver:self];
    [self cancelListingWithStatus:nil];
    self.usernameField.stringValue=@"";
    self.table.delegate=nil;self.table.dataSource=nil;
    return chosen;
}
@end

@interface QMSharePicker : NSObject
@property(nonatomic,strong) NSTextField *nameField;
@property(nonatomic,strong) NSTextField *hostField;
@property(nonatomic,strong) NSTextField *folderField;
- (void)chooseMounted:(id)sender;
- (void)browseNetwork:(id)sender;
@end
@implementation QMSharePicker
- (void)chooseMounted:(id)sender {
    (void)sender;
    NSArray<NSDictionary *> *entries=MountedShares();
    NSAlert *alert=[NSAlert new];
    alert.messageText=@"Choose Mounted Network Drive";
    if(!entries.count) {
        alert.informativeText=@"No SMB network shares are currently mounted. Connect in Finder, then click Mounted Drives again, or use Browse Network Shares or manual entry.";
        [alert addButtonWithTitle:@"OK"]; [alert runModal]; return;
    }
    alert.informativeText=@"Select a connected SMB drive to fill in its server and share name.";
    NSPopUpButton *list=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(0,0,440,28) pullsDown:NO];
    for(NSDictionary *entry in entries) {
        NSString *title=[NSString stringWithFormat:@"%@ — %@/%@",entry[@"name"],entry[@"host"],entry[@"folder"]];
        [list addItemWithTitle:title];
        list.lastItem.representedObject=entry;
    }
    alert.accessoryView=list;
    [alert addButtonWithTitle:@"Use Drive"]; [alert addButtonWithTitle:@"Cancel"];
    if([alert runModal]!=NSAlertFirstButtonReturn) return;
    NSDictionary *chosen=list.selectedItem.representedObject;
    if(!chosen) return;
    self.hostField.stringValue=chosen[@"host"];
    self.folderField.stringValue=chosen[@"folder"];
    if(!Trim(self.nameField.stringValue).length) self.nameField.stringValue=chosen[@"name"];
}
- (void)browseNetwork:(id)sender {
    (void)sender;
    QMNetworkShareBrowser *browser=[QMNetworkShareBrowser new];
    NSDictionary *chosen=[browser pickWithHost:Trim(self.hostField.stringValue)];
    if(!chosen) return;
    NSString *host=chosen[@"host"], *folder=chosen[@"folder"];
    if(folder.length) {
        self.folderField.stringValue=folder;
        if(!Trim(self.nameField.stringValue).length) self.nameField.stringValue=folder;
    } else {
        if(!SameHost(self.hostField.stringValue,host)) self.folderField.stringValue=@"";
        if(!Trim(self.nameField.stringValue).length) self.nameField.stringValue=host;
    }
    self.hostField.stringValue=host;
}
@end

@interface QMController : NSObject <NSApplicationDelegate,NSMenuDelegate>
@property(nonatomic,strong) NSMutableArray<QMShare *> *shares;
@property(nonatomic,strong) NSStatusItem *item;
@property(nonatomic,strong) NSMenu *menu;
@property(nonatomic,strong) dispatch_queue_t worker;
@property(nonatomic) BOOL paused;
@property(nonatomic) BOOL menuOpen;
// Main-thread event monitoring. A single short-lived debounce timer is created
// only after a network change or wake, never as a repeating network poll.
@property(nonatomic,strong) nw_path_monitor_t pathMonitor;
@property(nonatomic) BOOL pathSeen;
@property(nonatomic,strong) NSTimer *recoveryTimer;
@property(nonatomic) NSUInteger networkEpoch;
// Worker-queue-only cache of the most recent TCP probe; it is intentionally
// tiny and short-lived. A network or manual retry invalidates its epoch.
@property(nonatomic,copy) NSString *probeHost;
@property(nonatomic) NSUInteger probeEpoch;
@property(nonatomic) NSTimeInterval probeTime;
@property(nonatomic) BOOL probeResult;
@property(nonatomic,strong) NSURLSession *updateSession;
@property(nonatomic,strong) NSTimer *updateTimer;
@property(nonatomic) BOOL updateManual;
@property(nonatomic,strong) QMRelease *availableUpdate;
@property(nonatomic,copy) NSString *updateStatus;
- (void)refresh;
- (void)rebuildMenu;
- (void)reconcile:(BOOL)autoReconnect;
- (void)start:(QMShare *)share delay:(NSInteger)delay;
- (void)beginUnmountedCycle:(QMShare *)share delay:(NSInteger)delay;
- (void)schedule:(QMShare *)share delay:(NSInteger)delay;
- (void)requestRecovery;
- (void)scheduleUpdateCheck;
- (void)checkForUpdatesManually:(BOOL)manual;
- (void)startPathMonitor;
- (BOOL)probeHost:(NSString *)host epoch:(NSUInteger)epoch;
- (void)showAvailableUpdate:(id)sender;
- (void)showUpdateMessage:(NSString *)message;
@end

static NSString * const QMAutoUpdateKey = @"AutomaticallyCheckForUpdates";
static NSString * const QMLastUpdateCheckKey = @"LastUpdateCheck";
static NSString * const QMAnnouncedVersionKey = @"LastAnnouncedUpdate";
static const NSTimeInterval QMUpdateInterval = 24 * 60 * 60;

@implementation QMController
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    self.worker=dispatch_queue_create("com.quietmount.mounts", DISPATCH_QUEUE_SERIAL);
    self.shares=[NSMutableArray array];
    for (NSDictionary *record in [NSUserDefaults.standardUserDefaults arrayForKey:@"Shares"] ?: @[]) {
        QMShare *s=[QMShare fromRecord:record];
        if (s) [self.shares addObject:s];
    }
    self.item=[NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
    self.menu=[[NSMenu alloc] initWithTitle:@"QuietMount"];
    self.menu.autoenablesItems=NO;
    self.menu.delegate=self;
    self.item.menu=self.menu;
    NSNotificationCenter *nc=NSWorkspace.sharedWorkspace.notificationCenter;
    [nc addObserver:self selector:@selector(volumeChanged:) name:NSWorkspaceDidMountNotification object:nil];
    [nc addObserver:self selector:@selector(volumeChanged:) name:NSWorkspaceDidUnmountNotification object:nil];
    [nc addObserver:self selector:@selector(didWake:) name:NSWorkspaceDidWakeNotification object:nil];
    NSArray<NSDictionary *> *snapshot = MountedShares();
    for (QMShare *s in self.shares) {
        if (MountedPathInSnapshot(s.url, snapshot)) {s.state=QMConnected; s.detail=@"Share is mounted";}
        else if(s.automatic) [self beginUnmountedCycle:s delay:s.delay];
    }
    [self refresh];
    [self rebuildMenu]; // An initial menu is needed before the first click.
    [self startPathMonitor];
    [self scheduleUpdateCheck];
}
- (void)applicationWillTerminate:(NSNotification *)note {
    (void)note;
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
    [self.recoveryTimer invalidate];
    [self.updateTimer invalidate];
    if (self.pathMonitor) nw_path_monitor_cancel(self.pathMonitor);
    [self.updateSession invalidateAndCancel];
}
- (void)startPathMonitor {
    self.pathMonitor = nw_path_monitor_create();
    if (!self.pathMonitor) return;
    __weak QMController *weakSelf = self;
    nw_path_monitor_set_queue(self.pathMonitor, dispatch_get_main_queue());
    nw_path_monitor_set_update_handler(self.pathMonitor, ^(nw_path_t path) {
        QMController *controller = weakSelf;
        if (!controller) return;
        BOOL hadPath = controller.pathSeen;
        controller.pathSeen = YES;
        controller.networkEpoch++;
        // The initial snapshot is not a network change. Recovery is not
        // gated on internet access: ordinary attempts and wake still work
        // on private LANs. Only a usable path event triggers a fresh cycle.
        if (hadPath && nw_path_get_status(path) == nw_path_status_satisfied) {
            [controller requestRecovery];
        }
    });
    nw_path_monitor_start(self.pathMonitor);
}
- (void)didWake:(NSNotification *)note {
    (void)note;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.networkEpoch++;
        [self requestRecovery];
        [self scheduleUpdateCheck];
    });
}
- (void)requestRecovery {
    [self.recoveryTimer invalidate];
    self.recoveryTimer = [NSTimer timerWithTimeInterval:2 target:self
                         selector:@selector(recoverAfterNetworkEvent:) userInfo:nil repeats:NO];
    self.recoveryTimer.tolerance = 0.5;
    [NSRunLoop.mainRunLoop addTimer:self.recoveryTimer forMode:NSRunLoopCommonModes];
}
- (void)recoverAfterNetworkEvent:(NSTimer *)timer {
    if (timer != self.recoveryTimer) return;
    self.recoveryTimer = nil;
    [self reconcile:YES];
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    for (QMShare *share in self.shares) {
        if (QMRecoveryAllowed(share.state, share.automatic, share.hold, self.paused, now, share.lastRecovery)) {
            share.lastRecovery = now;
            // Reconcile already established that this eligible share is
            // not mounted. A new cycle uses the user's normal delay/cap.
            [self beginUnmountedCycle:share delay:share.delay];
        }
    }
}
- (void)save {
    NSMutableArray *records=[NSMutableArray array];
    for(QMShare *s in self.shares) [records addObject:s.record];
    [NSUserDefaults.standardUserDefaults setObject:records forKey:@"Shares"];
}
- (void)alert:(NSString *)title detail:(NSString *)detail {
    NSAlert *a=[NSAlert new]; a.messageText=title; a.informativeText=detail ?: @"";
    [a addButtonWithTitle:@"OK"]; [NSApp activateIgnoringOtherApps:YES]; [a runModal];
}
- (NSMenuItem *)entry:(NSString *)title action:(SEL)action object:(id)object enabled:(BOOL)enabled {
    NSMenuItem *i=[[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
    i.target=self; i.representedObject=object; i.enabled=enabled; return i;
}
- (void)refresh {
    NSUInteger mounted=0;
    for(QMShare *s in self.shares) if(s.state==QMConnected) mounted++;
    NSImage *icon = MenuIcon(mounted > 0, self.paused);
    if (self.item.button.image != icon) self.item.button.image = icon;
    NSString *tooltip = [NSString stringWithFormat:@"QuietMount — %lu of %lu mounted%@",
        (unsigned long)mounted, (unsigned long)self.shares.count,
        self.updateSession ? @" • Checking for updates…" :
        (self.availableUpdate ? [NSString stringWithFormat:@" • Update %@ available", self.availableUpdate.version] : @"")];
    if (![self.item.button.toolTip isEqualToString:tooltip]) self.item.button.toolTip = tooltip;
    // The menu is refreshed lazily just before opening it, not on each
    // mount notification or retry. Never mutate a menu while it is tracking.
}
- (void)rebuildMenu {
    [self.menu removeAllItems];
    [self.menu addItem:[self entry:AppTitle() action:NULL object:nil enabled:NO]];
    NSUInteger mounted=0;
    for(QMShare *s in self.shares) if(s.state==QMConnected) mounted++;
    [self.menu addItem:[self entry:[NSString stringWithFormat:@"%lu of %lu shares mounted",(unsigned long)mounted,(unsigned long)self.shares.count] action:NULL object:nil enabled:NO]];
    [self.menu addItem:NSMenuItem.separatorItem];
    if (!self.shares.count) [self.menu addItem:[self entry:@"No network shares yet" action:NULL object:nil enabled:NO]];
    for(QMShare *s in self.shares) {
        NSMenuItem *row=[self entry:[NSString stringWithFormat:@"%@ — %@",s.name,StateText(s)] action:NULL object:nil enabled:YES];
        NSString *symbol = @"externaldrive";
        switch (s.state) {
            case QMConnected: symbol = @"checkmark.circle.fill"; break;
            case QMWaiting: symbol = @"clock"; break;
            case QMBusy: case QMDisconnecting: symbol = @"arrow.triangle.2.circlepath"; break;
            case QMOffline: case QMAuth: symbol = @"exclamationmark.circle"; break;
            case QMPaused: symbol = @"pause.circle"; break;
            default: break;
        }
        row.image=[NSImage imageWithSystemSymbolName:symbol accessibilityDescription:StateText(s)];
        NSMenu *sub=[[NSMenu alloc] initWithTitle:s.name]; sub.autoenablesItems=NO;
        [sub addItem:[self entry:s.url.absoluteString action:NULL object:nil enabled:NO]];
        [sub addItem:[self entry:StateDetail(s) action:NULL object:nil enabled:NO]];
        if (s.lastError.length && s.state != QMConnected)
            [sub addItem:[self entry:[@"Last error: " stringByAppendingString:s.lastError] action:NULL object:nil enabled:NO]];
        [sub addItem:NSMenuItem.separatorItem];
        BOOL free=s.state!=QMBusy && s.state!=QMDisconnecting;
        [sub addItem:[self entry:@"Connect Now" action:@selector(connectOne:) object:s enabled:free && !self.paused && s.state!=QMConnected]];
        [sub addItem:[self entry:@"Open in Finder" action:@selector(openMounted:) object:s enabled:s.state==QMConnected]];
        [sub addItem:[self entry:@"Disconnect" action:@selector(disconnect:) object:s enabled:s.state==QMConnected]];
        [sub addItem:[self entry:s.hold?@"Resume This Share":@"Pause This Share" action:@selector(toggleShare:) object:s enabled:free]];
        [sub addItem:NSMenuItem.separatorItem];
        [sub addItem:[self entry:@"Sign In Using Finder…" action:@selector(signIn:) object:s enabled:free]];
        [sub addItem:[self entry:@"Edit…" action:@selector(edit:) object:s enabled:free]];
        [sub addItem:[self entry:@"Remove…" action:@selector(remove:) object:s enabled:free]];
        row.submenu=sub; [self.menu addItem:row];
    }
    [self.menu addItem:NSMenuItem.separatorItem];
    [self.menu addItem:[self entry:@"Add Network Share…" action:@selector(add:) object:nil enabled:YES]];
    [self.menu addItem:[self entry:@"Connect All" action:@selector(connectAll:) object:nil enabled:self.shares.count && !self.paused]];
    [self.menu addItem:[self entry:self.paused?@"Resume Automatic Connections":@"Pause Automatic Connections" action:@selector(toggleAll:) object:nil enabled:YES]];
    [self.menu addItem:NSMenuItem.separatorItem];
    SMAppService *login=SMAppService.mainAppService;
    NSMenuItem *loginItem=[self entry:@"Launch at Login" action:@selector(toggleLogin:) object:nil enabled:YES];
    loginItem.state=login.status==SMAppServiceStatusEnabled ? NSControlStateValueOn : NSControlStateValueOff;
    [self.menu addItem:loginItem];
    [self.menu addItem:[self entry:self.updateSession ? @"Checking for Updates…" : (self.updateStatus.length ? @"Update Check Result…" : @"Check for Updates…")
        action:@selector(checkUpdates:) object:nil enabled:YES]];
    NSMenuItem *autoUpdate = [self entry:@"Automatically Check for Updates"
        action:@selector(toggleAutoUpdates:) object:nil enabled:YES];
    autoUpdate.state = [NSUserDefaults.standardUserDefaults boolForKey:QMAutoUpdateKey] ? NSControlStateValueOn : NSControlStateValueOff;
    [self.menu addItem:autoUpdate];
    if (self.availableUpdate) {
        [self.menu addItem:[self entry:[NSString stringWithFormat:@"Update %@ Available…", self.availableUpdate.version]
            action:@selector(showAvailableUpdate:) object:nil enabled:YES]];
    }
    [self.menu addItem:[self entry:@"About QuietMount" action:@selector(about:) object:nil enabled:YES]];
    NSMenuItem *quit=[self entry:@"Quit QuietMount" action:@selector(quit:) object:nil enabled:YES]; quit.keyEquivalent=@"q";
    [self.menu addItem:quit];
}
- (void)menuWillOpen:(NSMenu *)menu {
    if(menu!=self.menu) return;
    [self reconcile:YES];
    [self rebuildMenu]; self.menuOpen=YES;
}
- (void)menuDidClose:(NSMenu *)menu {
    if(menu!=self.menu) return;
    self.menuOpen=NO;
}
- (void)volumeChanged:(NSNotification *)note {
    (void)note;
    dispatch_async(dispatch_get_main_queue(), ^{[self reconcile:YES];});
}
- (void)reconcile:(BOOL)autoReconnect {
    NSArray<NSDictionary *> *snapshot = MountedShares();
    for(QMShare *s in self.shares) {
        if(s.state==QMBusy || s.state==QMDisconnecting) continue;
        NSString *path=MountedPathInSnapshot(s.url, snapshot);
        if(path) {
            if(s.state!=QMConnected) {s.generation++; s.failures=0; s.lastError=nil; s.state=QMConnected; s.detail=@"Share is mounted";}
        } else if(s.state==QMConnected) {
            s.state=QMIdle; s.detail=@"Share was disconnected";
            if(autoReconnect && s.automatic && !s.hold && !self.paused) [self beginUnmountedCycle:s delay:s.delay];
        }
    }
    [self refresh];
}
- (void)start:(QMShare *)s delay:(NSInteger)delay {
    if(self.paused || s.state==QMBusy || s.state==QMDisconnecting) return;
    if(MountedPath(s.url)) {
        s.generation++; s.hold=NO; s.failures=0; s.lastError=nil;
        s.state=QMConnected; s.detail=@"Share is mounted"; [self refresh]; return;
    }
    [self beginUnmountedCycle:s delay:delay];
}
- (void)beginUnmountedCycle:(QMShare *)s delay:(NSInteger)delay {
    if (self.paused || s.state==QMBusy || s.state==QMDisconnecting) return;
    s.hold=NO; s.failures=0; s.lastError=nil;
    [self schedule:s delay:delay];
}
- (void)schedule:(QMShare *)s delay:(NSInteger)delay {
    NSInteger generation=++s.generation;
    s.state=QMWaiting;
    s.nextAttemptUptime=NSProcessInfo.processInfo.systemUptime+delay;
    s.detail=@"Waiting to connect";
    [self refresh];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)delay*NSEC_PER_SEC),dispatch_get_main_queue(), ^{
        if(![self.shares containsObject:s] || s.generation!=generation || self.paused || s.hold) return;
        [self attempt:s];
    });
}
- (void)attempt:(QMShare *)s {
    if(self.paused || s.hold) return;
    if(MountedPath(s.url)) {s.state=QMConnected; s.detail=@"Share is mounted"; s.failures=0; s.lastError=nil; [self refresh]; return;}
    NSURL *url=s.url; NSInteger generation=++s.generation;
    s.state=QMBusy; s.detail=@"Checking SMB connectivity"; [self refresh];
    dispatch_async(self.worker, ^{
        @autoreleasepool {
            // A queued attempt must not start if the user paused while another
            // mount was running. All model access stays on the main queue.
            __block BOOL permitted=NO;
            __block NSUInteger epoch=0;
            dispatch_sync(dispatch_get_main_queue(), ^{
                permitted=[self.shares containsObject:s] && s.generation==generation && !self.paused && !s.hold;
                epoch=self.networkEpoch;
            });
            BOOL reachable=permitted && (MountedPath(url)!=nil || [self probeHost:url.host epoch:epoch]);
            dispatch_sync(dispatch_get_main_queue(), ^{
                permitted=permitted && [self.shares containsObject:s] && s.generation==generation && !self.paused && !s.hold;
            });
            int status=0;
            if(permitted && reachable && !MountedPath(url)) status=MountQuietly(url);
            dispatch_async(dispatch_get_main_queue(), ^{
                if(![self.shares containsObject:s] || s.generation!=generation) return;
                if(!permitted) {
                    if(MountedPath(url)) {s.state=QMConnected;s.detail=@"Share is mounted";s.lastError=nil;}
                    else {s.state=QMPaused;s.detail=@"Connection paused";}
                    [self refresh];return;
                }
                if(reachable && (status==0 || status==EEXIST)) {
                    s.state=QMConnected; s.failures=0; s.lastError=nil; s.detail=@"Share mounted or already connected";
                } else {
                    s.failures++;
                    s.lastError=reachable ? [NSString stringWithFormat:@"Mount error %d",status] : @"Server unavailable on SMB port 445";
                    s.detail=s.lastError;
                    NSLog(@"QuietMount: attempt %ld/%ld; %@",(long)s.failures,(long)s.limit,s.lastError);
                    if(reachable && AuthError(status)) {
                        s.state=QMAuth; s.detail=@"Sign in using Finder, save in Keychain, then Connect Now";
                    } else if(s.failures>=s.limit) {
                        s.state=QMOffline; s.detail=@"Retry limit reached; Connect Now to retry";
                    } else if(self.paused || s.hold) {
                        s.state=QMPaused;
                    } else {
                        [self schedule:s delay:s.interval]; return;
                    }
                }
                [self refresh];
            });
        }
    });
}
// Only the serial mount worker reads or writes this one-entry cache.
- (BOOL)probeHost:(NSString *)host epoch:(NSUInteger)epoch {
    NSString *key=CanonicalHost(host).lowercaseString;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if (self.probeEpoch==epoch && [self.probeHost isEqualToString:key] &&
        now-self.probeTime>=0 && now-self.probeTime<3.0) return self.probeResult;
    BOOL reachable=SMBReachable(host);
    self.probeHost=key; self.probeEpoch=epoch;
    self.probeTime=NSProcessInfo.processInfo.systemUptime;
    self.probeResult=reachable;
    return reachable;
}
- (void)connectOne:(NSMenuItem *)sender {
    self.networkEpoch++; [self start:sender.representedObject delay:0];
}
- (void)connectAll:(id)sender {
    (void)sender; self.networkEpoch++;
    NSArray<NSDictionary *> *snapshot=MountedShares();
    for(QMShare *s in self.shares) {
        if(s.state==QMConnected || s.state==QMBusy || s.state==QMDisconnecting || self.paused) continue;
        if(MountedPathInSnapshot(s.url,snapshot)) {
            s.generation++; s.hold=NO; s.failures=0; s.lastError=nil;
            s.state=QMConnected; s.detail=@"Share is mounted";
        } else [self beginUnmountedCycle:s delay:0];
    }
    [self refresh];
}
- (void)toggleAll:(id)sender {
    (void)sender; self.paused=!self.paused;
    for(QMShare *s in self.shares) {
        if(self.paused) {
            if(s.state==QMWaiting) {s.generation++;s.state=QMPaused;s.detail=@"Automatic connections paused";}
        } else if(s.automatic && !s.hold && s.state!=QMConnected && s.state!=QMBusy && s.state!=QMDisconnecting) [self start:s delay:s.delay];
    }
    [self refresh];
}
- (void)toggleShare:(NSMenuItem *)sender {
    QMShare *s=sender.representedObject; s.hold=!s.hold;
    if(s.hold) {
        s.generation++;
        if(s.state!=QMConnected) {s.state=QMPaused;s.detail=@"Paused until resumed";}
        else s.detail=@"Mounted; automatic reconnect paused";
    } else if(s.state!=QMConnected && !self.paused) [self start:s delay:s.delay];
    else if(s.state==QMConnected) s.detail=@"Share is mounted";
    [self refresh];
}
- (void)openMounted:(NSMenuItem *)sender {
    QMShare *s=sender.representedObject;
    NSString *path=MountedPath(s.url);
    if(path) [NSWorkspace.sharedWorkspace openURL:[NSURL fileURLWithPath:path]];
    else [self reconcile:NO];
}
- (void)signIn:(NSMenuItem *)sender {
    QMShare *s=sender.representedObject;
    // Only an explicit user action may ask Finder to connect interactively.
    [NSWorkspace.sharedWorkspace openURL:s.url];
}
- (void)disconnect:(NSMenuItem *)sender {
    QMShare *s=sender.representedObject;
    NSString *path=MountedPath(s.url);
    if(!path) {[self reconcile:NO];return;}
    s.hold=YES; s.generation++; s.state=QMDisconnecting; s.detail=@"Ejecting safely"; [self refresh];
    NSURL *url=[NSURL fileURLWithPath:path];
    dispatch_async(self.worker, ^{
        NSError *error=nil;
        BOOL ok=[NSWorkspace.sharedWorkspace unmountAndEjectDeviceAtURL:url error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            s.state=ok?QMPaused:QMConnected;
            s.detail=ok?@"Disconnected; Connect Now to reconnect":@"Could not eject; close any files using this share";
            if(!ok) [self alert:@"Could not disconnect" detail:error.localizedDescription ?: s.detail];
            [self refresh];
        });
    });
}

// Native dialog for creating or editing a share. Values persist without credentials.
- (NSTextField *)field:(NSString *)value placeholder:(NSString *)placeholder {
    NSTextField *f=[NSTextField textFieldWithString:value ?: @""];
    f.placeholderString=placeholder; f.translatesAutoresizingMaskIntoConstraints=NO;
    [f.widthAnchor constraintEqualToConstant:250].active=YES; return f;
}
- (void)editDialog:(QMShare *)existing {
    NSTextField *name=[self field:existing.name placeholder:@"My NAS"];
    NSTextField *host=[self field:existing.host placeholder:@"server.local or 192.168.1.20"];
    NSTextField *folder=[self field:existing.folder placeholder:@"Documents"];
    NSTextField *delay=[self field:[NSString stringWithFormat:@"%ld",(long)(existing?existing.delay:15)] placeholder:@"15"];
    NSTextField *interval=[self field:[NSString stringWithFormat:@"%ld",(long)(existing?existing.interval:30)] placeholder:@"30"];
    NSTextField *limit=[self field:[NSString stringWithFormat:@"%ld",(long)(existing?existing.limit:3)] placeholder:@"3"];
    NSButton *automatic=[NSButton checkboxWithTitle:@"Connect automatically at launch" target:nil action:NULL];
    automatic.state=(!existing || existing.automatic)?NSControlStateValueOn:NSControlStateValueOff;
    __attribute__((objc_precise_lifetime)) QMSharePicker *picker=[QMSharePicker new];
    picker.nameField=name; picker.hostField=host; picker.folderField=folder;
    NSButton *mounted=[NSButton buttonWithTitle:@"Mounted Drives…" target:picker action:@selector(chooseMounted:)];
    NSButton *discover=[NSButton buttonWithTitle:@"Browse Network Shares…" target:picker action:@selector(browseNetwork:)];
    NSStackView *browse=[NSStackView stackViewWithViews:@[mounted,discover]];
    browse.orientation=NSUserInterfaceLayoutOrientationHorizontal; browse.spacing=8;
    NSArray *labels=@[@"Display name",@"Server (hostname / IPv4)",@"Share name",@"Startup delay (seconds)",@"Retry interval (seconds)",@"Maximum attempts"];
    NSArray *fields=@[name,host,folder,delay,interval,limit];
    NSMutableArray *rows=[NSMutableArray array];
    for(NSUInteger i=0;i<labels.count;i++) {
        NSTextField *label=[NSTextField labelWithString:labels[i]];
        [rows addObject:@[label,fields[i]]];
    }
    NSGridView *grid=[NSGridView gridViewWithViews:rows]; grid.columnSpacing=12;grid.rowSpacing=8;
    [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
    [grid columnAtIndex:1].xPlacement=NSGridCellPlacementFill;
    NSStackView *stack=[NSStackView stackViewWithViews:@[browse,grid,automatic]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading; stack.spacing=13;
    NSView *accessory=[[NSView alloc] initWithFrame:NSMakeRect(0,0,480,285)];
    stack.translatesAutoresizingMaskIntoConstraints=NO; [accessory addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[[stack.topAnchor constraintEqualToAnchor:accessory.topAnchor],
      [stack.leadingAnchor constraintEqualToAnchor:accessory.leadingAnchor],
      [stack.trailingAnchor constraintLessThanOrEqualToAnchor:accessory.trailingAnchor],
      [stack.bottomAnchor constraintLessThanOrEqualToAnchor:accessory.bottomAnchor]]];
    NSAlert *a=[NSAlert new]; a.messageText=existing?@"Edit Network Share":@"Add Network Share";
    a.informativeText=@"Choose a mounted drive, browse servers and shared folders, or enter an address manually. Passwords are handled by macOS Keychain.";
    a.accessoryView=accessory; [a addButtonWithTitle:@"Save"]; [a addButtonWithTitle:@"Cancel"];
    [NSApp activateIgnoringOtherApps:YES];
    for(;;) {
        if([a runModal]!=NSAlertFirstButtonReturn) return;
        NSURL *url=ShareURL(host.stringValue,folder.stringValue);
        NSString *title=Trim(name.stringValue);
        NSInteger d=delay.integerValue, r=interval.integerValue, l=limit.integerValue;
        NSCharacterSet *nonDigit=NSCharacterSet.decimalDigitCharacterSet.invertedSet;
        BOOL numbers=YES;
        for(NSTextField *f in @[delay,interval,limit])
            if(!f.stringValue.length || [f.stringValue rangeOfCharacterFromSet:nonDigit].location!=NSNotFound) numbers=NO;
        if(!title.length || !url || !numbers || d<0 || d>300 || r<5 || r>300 || l<1 || l>10) {
            [self alert:@"Check the share details" detail:@"Enter a display name, hostname or IPv4 address, one share name, delay 0–300, retry interval 5–300, and attempts 1–10. Do not include smb:// or a password."];
            continue;
        }
        BOOL duplicate=NO;
        for(QMShare *other in self.shares) if(other!=existing && [other.url.absoluteString caseInsensitiveCompare:url.absoluteString]==NSOrderedSame) duplicate=YES;
        if(duplicate) {[self alert:@"Already configured" detail:@"This network share is already in QuietMount."];continue;}
        if(existing && (existing.state==QMBusy || existing.state==QMDisconnecting)) {
            [self alert:@"Connection in progress" detail:@"Wait for the current operation to finish, then save again."]; continue;
        }
        QMShare *s=existing ?: [QMShare new];
        s.generation++; s.name=title; s.host=Trim(host.stringValue); s.folder=Trim(folder.stringValue);
        s.delay=d;s.interval=r;s.limit=l;s.automatic=automatic.state==NSControlStateValueOn;
        s.failures=0;s.hold=NO;s.state=QMIdle;s.detail=@"Not connected";s.lastError=nil;s.lastRecovery=0;
        if(!existing) [self.shares addObject:s];
        [self save];
        if(MountedPath(s.url)) {s.state=QMConnected;s.detail=@"Share is mounted";}
        else if(s.automatic && !self.paused) [self start:s delay:s.delay];
        [self refresh]; return;
    }
}
- (void)add:(id)sender {(void)sender; [self editDialog:nil];}
- (void)edit:(NSMenuItem *)sender {[self editDialog:sender.representedObject];}
- (void)remove:(NSMenuItem *)sender {
    QMShare *s=sender.representedObject;
    NSAlert *a=[NSAlert new]; a.messageText=[NSString stringWithFormat:@"Remove %@?",s.name];
    a.informativeText=@"Only the saved configuration is removed. Any mounted volume remains connected.";
    [a addButtonWithTitle:@"Remove"];[a addButtonWithTitle:@"Cancel"];
    [NSApp activateIgnoringOtherApps:YES];
    if([a runModal]==NSAlertFirstButtonReturn) {s.generation++;[self.shares removeObject:s];[self save];[self refresh];}
}
- (void)toggleLogin:(id)sender {
    (void)sender;
    SMAppService *service=SMAppService.mainAppService;
    NSError *error=nil;
    BOOL ok=service.status==SMAppServiceStatusEnabled ? [service unregisterAndReturnError:&error] : [service registerAndReturnError:&error];
    if(!ok) [self alert:@"Login item not changed" detail:error.localizedDescription ?: @"Use System Settings → General → Login Items & Extensions."];
    else if(service.status==SMAppServiceStatusRequiresApproval) [self alert:@"Login approval required" detail:@"Approve QuietMount in System Settings → General → Login Items & Extensions."];
    [self refresh];
}
// No network request is made at launch unless the user has opted in. Store
// the last attempt (including failures), not a repeating polling interval.
// The one-shot timer is tolerant of sleep and is recalculated after wake.
- (void)scheduleUpdateCheck {
    [self.updateTimer invalidate];
    self.updateTimer=nil;
    if (![NSUserDefaults.standardUserDefaults boolForKey:QMAutoUpdateKey] || self.updateSession) return;
    id previous=[NSUserDefaults.standardUserDefaults objectForKey:QMLastUpdateCheckKey];
    NSTimeInterval elapsed=[previous isKindOfClass:NSDate.class] ? -[previous timeIntervalSinceNow] : QMUpdateInterval;
    if (elapsed<0 || elapsed>=QMUpdateInterval) {
        [self checkForUpdatesManually:NO];
        return;
    }
    self.updateTimer=[NSTimer timerWithTimeInterval:QMUpdateInterval-elapsed target:self
        selector:@selector(updateTimerFired:) userInfo:nil repeats:NO];
    self.updateTimer.tolerance=60;
    [NSRunLoop.mainRunLoop addTimer:self.updateTimer forMode:NSRunLoopCommonModes];
}
- (void)updateTimerFired:(NSTimer *)timer {
    if (timer!=self.updateTimer) return;
    self.updateTimer=nil;
    [self scheduleUpdateCheck];
}
- (void)toggleAutoUpdates:(id)sender {
    (void)sender;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    BOOL enabled=![defaults boolForKey:QMAutoUpdateKey];
    [defaults setBool:enabled forKey:QMAutoUpdateKey];
    if (!enabled && self.updateSession && !self.updateManual) {
        NSURLSession *session=self.updateSession;
        self.updateSession=nil;
        [session invalidateAndCancel];
    }
    [self scheduleUpdateCheck];
    [self refresh];
}
- (void)checkUpdates:(id)sender {
    (void)sender;
    if (self.updateStatus.length) {
        NSString *message=self.updateStatus;
        self.updateStatus=nil;
        [self alert:@"Software Update" detail:message];
        return;
    }
    [self checkForUpdatesManually:YES];
}
- (void)checkForUpdatesManually:(BOOL)manual {
    if (self.updateSession) {
        // A manual check can reuse the in-flight automatic request and get
        // an explicit result. Only one request is ever active.
        self.updateManual |= manual;
        return;
    }
    if (!manual && ![NSUserDefaults.standardUserDefaults boolForKey:QMAutoUpdateKey]) return;
    self.updateManual=manual;
    self.updateStatus=nil;
    [self.updateTimer invalidate];
    self.updateTimer=nil;
    [NSUserDefaults.standardUserDefaults setObject:NSDate.date forKey:QMLastUpdateCheckKey];
    NSURLSessionConfiguration *configuration=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.timeoutIntervalForRequest=10;
    configuration.timeoutIntervalForResource=15;
    configuration.waitsForConnectivity=NO;
    configuration.HTTPCookieStorage=nil;
    configuration.URLCredentialStorage=nil;
    configuration.URLCache=nil;
    configuration.requestCachePolicy=NSURLRequestReloadIgnoringLocalCacheData;
    NSURLSession *session=[NSURLSession sessionWithConfiguration:configuration];
    self.updateSession=session;
    NSURL *api=[NSURL URLWithString:@"https://api.github.com/repos/jerm8832/QuietMount/releases/latest"];
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:api];
    [request setValue:@"application/vnd.github+json" forHTTPHeaderField:@"Accept"];
    [request setValue:@"QuietMount" forHTTPHeaderField:@"User-Agent"];
    NSString *current=AppVersion();
    __weak QMController *weakSelf=self;
    [[session dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *http=[response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)response : nil;
        BOOL validResponse=!error && http.statusCode==200 &&
            [http.URL.scheme isEqualToString:@"https"] && [http.URL.host isEqualToString:@"api.github.com"] &&
            [http.URL.path isEqualToString:api.path];
        QMRelease *release=validResponse ? QMParseLatestRelease(data,current) : nil;
        [session finishTasksAndInvalidate];
        dispatch_async(dispatch_get_main_queue(), ^{
            QMController *controller=weakSelf;
            if (!controller || controller.updateSession!=session) return;
            BOOL wasManual=controller.updateManual;
            controller.updateSession=nil;
            controller.updateManual=NO;
            [controller scheduleUpdateCheck];
            if (!release) {
                if (wasManual) [controller showUpdateMessage:@"Could not check for updates. Check your internet connection or try again later. No changes have been made."];
                [controller refresh];
                return;
            }
            controller.availableUpdate=release.newer ? release : nil;
            [controller refresh];
            if (release.newer) {
                if (wasManual || [NSUserDefaults.standardUserDefaults boolForKey:QMAutoUpdateKey]) {
                    NSString *announced=[NSUserDefaults.standardUserDefaults stringForKey:QMAnnouncedVersionKey];
                    // No unexpected modal window over an open menu or editor.
                    // The update remains visible in the menu and tooltip.
                    if (!controller.menuOpen && !NSApp.modalWindow &&
                        (wasManual || ![announced isEqualToString:release.version])) {
                        [controller showAvailableUpdate:nil];
                    }
                }
            } else if (wasManual) {
                [controller showUpdateMessage:[NSString stringWithFormat:@"You are up to date.\n\nInstalled version: %@\nLatest published version: %@", current, release.version]];
            }
        });
    }] resume];
    [self refresh];
}
- (void)showUpdateMessage:(NSString *)message {
    if (self.menuOpen || NSApp.modalWindow) self.updateStatus=message;
    else [self alert:@"Software Update" detail:message];
}
- (void)showAvailableUpdate:(id)sender {
    (void)sender;
    QMRelease *release=self.availableUpdate;
    if (!release) return;
    [NSUserDefaults.standardUserDefaults setObject:release.version forKey:QMAnnouncedVersionKey];
    NSAlert *alert=[NSAlert new];
    alert.messageText=[NSString stringWithFormat:@"QuietMount %@ is available",release.version];
    NSString *notes=release.notes.length ? [@"\n\nWhat's new:\n" stringByAppendingString:release.notes] : @"";
    NSString *assetNote=release.downloadURL ? @"" : @"\n\nAn Apple Silicon download was not listed. You can review the release on GitHub.";
    alert.informativeText=[NSString stringWithFormat:@"You have version %@.%@%@\n\nQuietMount will not install an update automatically.", AppVersion(), notes, assetNote];
    [alert addButtonWithTitle:release.downloadURL ? @"Download Update" : @"View Release"];
    [alert addButtonWithTitle:@"Later"];
    [NSApp activateIgnoringOtherApps:YES];
    if ([alert runModal]==NSAlertFirstButtonReturn)
        [NSWorkspace.sharedWorkspace openURL:release.downloadURL ?: release.releaseURL];
}
- (void)about:(id)sender {
    (void)sender;
    [self alert:AppTitle() detail:@"Your network drives. Connected quietly.\n\nNative macOS menu bar utility • SMB only\nOn-demand network share browsing, quiet connection attempts, configurable retry limits, and no telemetry."];
}
- (void)quit:(id)sender {(void)sender; [NSApp terminate:nil];}
@end

static int InstanceLock(void) {
    NSString *root=NSSearchPathForDirectoriesInDomains(NSCachesDirectory,NSUserDomainMask,YES).firstObject;
    NSString *directory=[root stringByAppendingPathComponent:@"com.quietmount.prototype"];
    if(![NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:NULL]) return -1;
    NSString *path=[directory stringByAppendingPathComponent:@"monitor.lock"];
    int fd=open(path.fileSystemRepresentation,O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0) return -1;
    if(flock(fd,LOCK_EX|LOCK_NB)!=0) {close(fd);return -1;}
    return fd;
}
int main(void) {
    @autoreleasepool {
        int lock=InstanceLock(); if(lock<0) return 0;
        NSApplication *app=NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        __attribute__((objc_precise_lifetime)) QMController *controller=[QMController new];
        app.delegate=controller;
        [app run];
        close(lock);
    }
    return 0;
}
