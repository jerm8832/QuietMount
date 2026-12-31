#import <Foundation/Foundation.h>
#import <stdio.h>
#import <stdlib.h>
#import "../QMShareListing.h"

static void Check(BOOL condition, NSString *message) {
    if(!condition) {fprintf(stderr,"FAIL: %s\n",message.UTF8String);exit(EXIT_FAILURE);}
}
static NSString *TableRow(NSString *name,NSString *kind,NSString *comment) {
    // Same byte-padding shape as smbutil. Use an extra space when the name
    // extends beyond the usual column width.
    NSUInteger len=[name lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    NSUInteger padding=len<48 ? 48-len : 1;
    NSString *spaces=[@"" stringByPaddingToLength:padding withString:@" " startingAtIndex:0];
    return [NSString stringWithFormat:@"%@%@%@    %@\n",name,spaces,kind,comment];
}

int main(void) {
    @autoreleasepool {
        NSString *longName=@"A very long folder name exceeding the usual share table column width";
        NSMutableString *sample=[NSMutableString stringWithString:TableRow(@"Share",@"Type",@"Comments")];
        [sample appendString:@"-------------------------------\n"];
        [sample appendString:TableRow(@"Documents",@"Disk",@"Shared documents")];
        [sample appendString:TableRow(@"Time Machine Backups",@"Disk",@"")];
        [sample appendString:TableRow(@"Media  Disk Archive",@"Disk",@"Keep the two spaces")];
        [sample appendString:TableRow(@"Café 日本語",@"Disk",@"")];
        [sample appendString:TableRow(@"IPC$",@"Pipe",@"IPC Service")];
        [sample appendString:TableRow(@"Printer queue",@"Printer",@"Disk    not a share")];
        [sample appendString:TableRow(@"documents",@"Disk",@"Duplicate")];
        [sample appendString:TableRow(@"bad/path",@"Disk",@"Invalid nested path")];
        [sample appendString:TableRow(@"ADMIN$",@"Disk",@"Hidden disk share")];
        [sample appendString:TableRow(longName,@"Disk",@"Long root share")];
        [sample appendString:@"10 shares listed\nBogus  Disk    not a row\n"];
        BOOL recognized=NO;
        NSArray *parsed=QMParseShareListing(sample,&recognized);
        Check(recognized,@"Recognizes smbutil header");
        Check([parsed isEqualToArray:@[@"Documents",@"Time Machine Backups",@"Media  Disk Archive",
                                       @"Café 日本語",@"ADMIN$",longName]],@"Disk-only table, spaces, UTF-8, hidden shares, deduplication and long names");

        parsed=QMParseShareListing(@"Share\tType\tComments\r\n---\r\nMedia Library\tDisk\t\r\nC$\tDisk\tData\r\nPrinter\tPrinter\tDisk\r\n",&recognized);
        Check(recognized && [parsed isEqualToArray:@[@"Media Library",@"C$"]],@"Tab-delimited and CRLF table");
        parsed=QMParseShareListing(@"Share    Type    Comments\n---\nIPC$     Pipe    service\n",&recognized);
        Check(recognized && !parsed.count,@"Recognized table without disk shares");
        parsed=QMParseShareListing(@"smbutil: authentication error\n",&recognized);
        Check(!recognized && !parsed.count,@"Rejects output with no table");

        Check([QMListingTarget(@"nas.example",@"") isEqualToString:@"//nas.example"],@"Default account");
        Check([QMListingTarget(@"nas.example",@"test-user") isEqualToString:@"//test-user@nas.example"],@"Temporary username");
        Check([QMListingTarget(@"nas.example",@"DOMAIN;Test User") isEqualToString:@"//DOMAIN;Test%20User@nas.example"],@"Domain and encoded username");
        Check(!QMListingTarget(@"https://nas.example",@"test"),@"Rejects schemes");
        Check(!QMListingTarget(@"nas.example/path",@"test"),@"Rejects paths");
        Check(!QMListingTarget(@"nas.example",@"test:password"),@"Rejects passwords");
        Check(!QMListingTarget(@"nas.example",@"test@otherhost"),@"Rejects host injection");
        Check(!QMListingTarget(@"nas.example",@"test%3Apassword"),@"Rejects encoded password syntax");
        Check(!QMListingTarget(@"-N",@""),@"Rejects options");
        Check(!QMListingTarget(@"nas.example",@"DOMAIN;"),@"Rejects empty account");
        Check(QMValidShareName(@"Shared Folder") && !QMValidShareName(@"../other") && !QMValidShareName(@"a\nb"),@"Root-share validation");
        puts("Share listing tests passed.");
    }
    return EXIT_SUCCESS;
}
