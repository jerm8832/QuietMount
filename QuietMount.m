#import <AppKit/AppKit.h>
#import <NetFS/NetFS.h>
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
static NSString *MountedPath(NSURL *target) {
    if(!target.host.length || !target.path.length) return nil;
    for (NSDictionary *entry in MountedShares()) {
        if ([CanonicalHost(entry[@"host"]) caseInsensitiveCompare:CanonicalHost(target.host)]==NSOrderedSame &&
            [[@"/" stringByAppendingString:entry[@"folder"]] caseInsensitiveCompare:target.path]==NSOrderedSame)
            return entry[@"path"];
    }
    return nil;
}

// Proven QuietNAS probe; runs on a worker queue and has a bounded duration.
static BOOL SMBReachable(NSString *host) {
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/nc"];
    task.arguments = @[@"-z", @"-G", @"3", @"-w", @"3", host, @"445"];
    task.standardInput = NSFileHandle.fileHandleWithNullDevice;
    task.standardOutput = NSFileHandle.fileHandleWithNullDevice;
    task.standardError = NSFileHandle.fileHandleWithNullDevice;
    if (![task launchAndReturnError:NULL]) return NO;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 6;
    while (task.isRunning && NSProcessInfo.processInfo.systemUptime < deadline)
        [NSThread sleepForTimeInterval:0.1];
    if (task.isRunning) {
        [task terminate];
        for (int i = 0; i < 5 && task.isRunning; i++) [NSThread sleepForTimeInterval:0.1];
        if (task.isRunning) kill(task.processIdentifier, SIGKILL);
        [task waitUntilExit];
        return NO;
    }
    return task.terminationReason == NSTaskTerminationReasonExit && task.terminationStatus == 0;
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

typedef NS_ENUM(NSInteger, QMState) {
    QMIdle, QMWaiting, QMBusy, QMConnected, QMOffline, QMAuth, QMPaused, QMDisconnecting
};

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

static NSImage *MenuIcon(BOOL active, BOOL paused) {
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
@end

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
    [nc addObserver:self selector:@selector(volumeChanged:) name:NSWorkspaceDidWakeNotification object:nil];
    for (QMShare *s in self.shares) {
        if (MountedPath(s.url)) {s.state=QMConnected; s.detail=@"Share is mounted";}
        else if(s.automatic) [self start:s delay:s.delay];
    }
    [self refresh];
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
    self.item.button.image=MenuIcon(mounted>0,self.paused);
    self.item.button.toolTip=[NSString stringWithFormat:@"QuietMount — %lu of %lu mounted",(unsigned long)mounted,(unsigned long)self.shares.count];
    if (!self.menuOpen) [self rebuildMenu];
}
- (void)rebuildMenu {
    [self.menu removeAllItems];
    [self.menu addItem:[self entry:@"QuietMount 0.3" action:NULL object:nil enabled:NO]];
    NSUInteger mounted=0;
    for(QMShare *s in self.shares) if(s.state==QMConnected) mounted++;
    [self.menu addItem:[self entry:[NSString stringWithFormat:@"%lu of %lu shares mounted",(unsigned long)mounted,(unsigned long)self.shares.count] action:NULL object:nil enabled:NO]];
    [self.menu addItem:NSMenuItem.separatorItem];
    if (!self.shares.count) [self.menu addItem:[self entry:@"No network shares yet" action:NULL object:nil enabled:NO]];
    for(QMShare *s in self.shares) {
        NSMenuItem *row=[self entry:[NSString stringWithFormat:@"%@ — %@",s.name,StateText(s)] action:NULL object:nil enabled:YES];
        row.image=[NSImage imageWithSystemSymbolName:s.state==QMConnected?@"checkmark.circle.fill":@"externaldrive" accessibilityDescription:StateText(s)];
        NSMenu *sub=[[NSMenu alloc] initWithTitle:s.name]; sub.autoenablesItems=NO;
        [sub addItem:[self entry:s.url.absoluteString action:NULL object:nil enabled:NO]];
        [sub addItem:[self entry:s.detail ?: StateText(s) action:NULL object:nil enabled:NO]];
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
    [self.menu addItem:[self entry:@"About QuietMount" action:@selector(about:) object:nil enabled:YES]];
    NSMenuItem *quit=[self entry:@"Quit QuietMount" action:@selector(quit:) object:nil enabled:YES]; quit.keyEquivalent=@"q";
    [self.menu addItem:quit];
}
- (void)menuWillOpen:(NSMenu *)menu {
    if(menu!=self.menu) return;
    [self reconcile:YES]; self.menuOpen=YES;
}
- (void)menuDidClose:(NSMenu *)menu {
    if(menu!=self.menu) return;
    self.menuOpen=NO;
    dispatch_async(dispatch_get_main_queue(), ^{ [self refresh]; });
}
- (void)volumeChanged:(NSNotification *)note {
    (void)note;
    dispatch_async(dispatch_get_main_queue(), ^{[self reconcile:YES];});
}
- (void)reconcile:(BOOL)autoReconnect {
    for(QMShare *s in self.shares) {
        if(s.state==QMBusy || s.state==QMDisconnecting) continue;
        NSString *path=MountedPath(s.url);
        if(path) {
            if(s.state!=QMConnected) {s.generation++; s.failures=0; s.state=QMConnected; s.detail=@"Share is mounted";}
        } else if(s.state==QMConnected) {
            s.state=QMIdle; s.detail=@"Share was disconnected";
            if(autoReconnect && s.automatic && !s.hold && !self.paused) [self start:s delay:s.delay];
        }
    }
    [self refresh];
}
- (void)start:(QMShare *)s delay:(NSInteger)delay {
    if(self.paused || s.state==QMBusy || s.state==QMDisconnecting) return;
    s.generation++;
    s.hold=NO; s.failures=0;
    if(MountedPath(s.url)) {s.state=QMConnected; s.detail=@"Share is mounted"; [self refresh]; return;}
    [self schedule:s delay:delay];
}
- (void)schedule:(QMShare *)s delay:(NSInteger)delay {
    NSInteger generation=++s.generation;
    s.state=QMWaiting; s.detail=[NSString stringWithFormat:@"Next attempt in %ld seconds",(long)delay];
    [self refresh];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)delay*NSEC_PER_SEC),dispatch_get_main_queue(), ^{
        if(![self.shares containsObject:s] || s.generation!=generation || self.paused || s.hold) return;
        [self attempt:s];
    });
}
- (void)attempt:(QMShare *)s {
    if(self.paused || s.hold) return;
    if(MountedPath(s.url)) {s.state=QMConnected; s.detail=@"Share is mounted"; s.failures=0; [self refresh]; return;}
    NSURL *url=s.url; NSInteger generation=++s.generation;
    s.state=QMBusy; s.detail=@"Checking SMB connectivity"; [self refresh];
    dispatch_async(self.worker, ^{
        @autoreleasepool {
            // A queued attempt must not start if the user paused while another
            // mount was running. All model access stays on the main queue.
            __block BOOL permitted=NO;
            dispatch_sync(dispatch_get_main_queue(), ^{
                permitted=[self.shares containsObject:s] && s.generation==generation && !self.paused && !s.hold;
            });
            BOOL reachable=permitted && (MountedPath(url)!=nil || SMBReachable(url.host));
            dispatch_sync(dispatch_get_main_queue(), ^{
                permitted=permitted && [self.shares containsObject:s] && s.generation==generation && !self.paused && !s.hold;
            });
            int status=0;
            if(permitted && reachable && !MountedPath(url)) status=MountQuietly(url);
            dispatch_async(dispatch_get_main_queue(), ^{
                if(![self.shares containsObject:s] || s.generation!=generation) return;
                if(!permitted) {
                    if(MountedPath(url)) {s.state=QMConnected;s.detail=@"Share is mounted";}
                    else {s.state=QMPaused;s.detail=@"Connection paused";}
                    [self refresh];return;
                }
                if(reachable && (status==0 || status==EEXIST)) {
                    s.state=QMConnected; s.failures=0; s.detail=@"Share mounted or already connected";
                } else {
                    s.failures++;
                    s.detail=reachable ? [NSString stringWithFormat:@"Mount error %d",status] : @"Server unavailable on SMB port 445";
                    NSLog(@"QuietMount: attempt %ld/%ld; %@",(long)s.failures,(long)s.limit,s.detail);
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
- (void)connectOne:(NSMenuItem *)sender { [self start:sender.representedObject delay:0]; }
- (void)connectAll:(id)sender {
    (void)sender; for(QMShare *s in self.shares) if(s.state!=QMConnected) [self start:s delay:0];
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
        s.failures=0;s.hold=NO;s.state=QMIdle;s.detail=@"Not connected";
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
- (void)about:(id)sender {
    (void)sender;
    [self alert:@"QuietMount 0.3" detail:@"Your network drives. Connected quietly.\n\nNative macOS menu bar utility • SMB only\nOn-demand network share browsing, quiet connection attempts, configurable retry limits, and no telemetry."];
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
