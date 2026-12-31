#import "QMShareListing.h"

static NSString *Strip(NSString *s) {
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

BOOL QMValidHost(NSString *host) {
    if (!host.length || host.length>253 || [host hasPrefix:@"-"] || [host hasPrefix:@"."]) return NO;
    NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"];
    return [host rangeOfCharacterFromSet:allowed.invertedSet].location==NSNotFound;
}

BOOL QMValidShareName(NSString *name) {
    return name.length && ![name containsString:@"/"] && ![name containsString:@"\\"] &&
        ![name isEqualToString:@"."] && ![name isEqualToString:@".."] &&
        [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}

NSString *QMListingTarget(NSString *host, NSString *username) {
    host=Strip(host); username=Strip(username);
    if (!QMValidHost(host)) return nil;
    if (!username.length) return [@"//" stringByAppendingString:host];

    // Optional, temporary username. Percent-encode individual components, not
    // the domain delimiter. Reject password and URL syntax outright.
    if (username.length>255) return nil;
    NSArray<NSString *> *parts=[username componentsSeparatedByString:@";"];
    if (parts.count>2) return nil;
    NSMutableCharacterSet *allowed=[NSCharacterSet.alphanumericCharacterSet mutableCopy];
    [allowed addCharactersInString:@"._-~ "];
    NSCharacterSet *unreserved=[NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"];
    NSMutableArray<NSString *> *encoded=[NSMutableArray array];
    for (NSString *part in parts) {
        if (!Strip(part).length || [part rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound)
            return nil;
        NSString *value=[part stringByAddingPercentEncodingWithAllowedCharacters:unreserved];
        if (!value) return nil;
        [encoded addObject:value];
    }
    return [NSString stringWithFormat:@"//%@@%@",[encoded componentsJoinedByString:@";"],host];
}

static NSString *MatchGroup(NSString *line, NSTextCheckingResult *match, NSUInteger index) {
    NSRange range=[match rangeAtIndex:index];
    return range.location==NSNotFound ? @"" : [line substringWithRange:range];
}

NSArray<NSString *> *QMParseShareListing(NSString *output, BOOL *recognized) {
    if (recognized) *recognized=NO;
    NSMutableArray<NSString *> *shares=[NSMutableArray array];
    NSMutableSet<NSString *> *seen=[NSMutableSet set];
    NSRegularExpression *header=[NSRegularExpression regularExpressionWithPattern:
        @"^[ \\t]*Share[ \\t]+(Type)[ \\t]+Comments?[ \\t]*$" options:NSRegularExpressionCaseInsensitive error:NULL];
    NSRegularExpression *kind=[NSRegularExpression regularExpressionWithPattern:
        @"^(Disk|Printer|Pipe|Comm|Device|Unknown)(?:[ \\t]|$)" options:NSRegularExpressionCaseInsensitive error:NULL];
    // Fallback for names that extend past the fixed-width column and for tabs.
    // Recognize non-disk types too so their comments cannot masquerade as disks.
    NSRegularExpression *row=[NSRegularExpression regularExpressionWithPattern:
        @"^(.+?)(?: {2,}|\\t+)(Disk|Printer|Pipe|Comm|Device|Unknown)(?:[ \\t]+.*)?$"
        options:NSRegularExpressionCaseInsensitive error:NULL];
    NSRegularExpression *overflow=[NSRegularExpression regularExpressionWithPattern:
        @"[ \t]+(Disk|Printer|Pipe|Comm|Device|Unknown)(?:[ \t]|$)"
        options:NSRegularExpressionCaseInsensitive error:NULL];
    NSRegularExpression *summary=[NSRegularExpression regularExpressionWithPattern:
        @"^[ \\t]*[0-9]+[ \\t]+shares?[ \\t]+listed" options:NSRegularExpressionCaseInsensitive error:NULL];

    BOOL inTable=NO, tabHeader=NO;
    NSUInteger typeByteOffset=0;
    for (NSString *line in [output componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSRange whole=NSMakeRange(0,line.length);
        if (!inTable) {
            NSTextCheckingResult *m=[header firstMatchInString:line options:0 range:whole];
            if (m) {
                inTable=YES;
                tabHeader=[line containsString:@"\t"];
                if (recognized) *recognized=YES;
                typeByteOffset=[[line substringToIndex:[m rangeAtIndex:1].location] lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
            }
            continue;
        }
        if ([summary firstMatchInString:line options:0 range:whole]) break;
        NSString *name=nil, *type=nil;

        // smbutil pads its table with spaces. Use the header's byte offset,
        // not UTF-16 indices: non-ASCII names may occupy multiple UTF-8 bytes.
        NSData *bytes=[line dataUsingEncoding:NSUTF8StringEncoding];
        if (!tabHeader && typeByteOffset>0 && bytes.length>typeByteOffset) {
            const unsigned char *p=bytes.bytes;
            if (p[typeByteOffset-1]==' ' || p[typeByteOffset-1]=='\t') {
                NSString *left=[[NSString alloc] initWithBytes:p length:typeByteOffset encoding:NSUTF8StringEncoding];
                NSString *right=[[NSString alloc] initWithBytes:p+typeByteOffset length:bytes.length-typeByteOffset encoding:NSUTF8StringEncoding];
                if (left && right) {
                    NSTextCheckingResult *m=[kind firstMatchInString:right options:0 range:NSMakeRange(0,right.length)];
                    if (m) {name=Strip(left);type=MatchGroup(right,m,1);}
                }
            }
        }
        if (!type && !tabHeader && typeByteOffset>0 && bytes.length>typeByteOffset) {
            for (NSTextCheckingResult *m in [overflow matchesInString:line options:0 range:whole]) {
                NSUInteger start=[m rangeAtIndex:1].location;
                if ([[line substringToIndex:start] lengthOfBytesUsingEncoding:NSUTF8StringEncoding] < typeByteOffset)
                    continue;
                // Accept overflow only when the name itself reaches the
                // expected type column; don't mistake later comment words.
                NSString *candidate=Strip([line substringToIndex:[m rangeAtIndex:0].location]);
                if ([candidate lengthOfBytesUsingEncoding:NSUTF8StringEncoding] < typeByteOffset) break;
                name=candidate;type=MatchGroup(line,m,1);break;
            }
        }
        if (!type) {
            NSTextCheckingResult *m=[row firstMatchInString:line options:0 range:whole];
            if (m) {name=Strip(MatchGroup(line,m,1));type=MatchGroup(line,m,2);}
        }
        if (!type || [type caseInsensitiveCompare:@"Disk"]!=NSOrderedSame || !QMValidShareName(name)) continue;
        NSString *key=name.lowercaseString;
        if ([seen containsObject:key]) continue;
        [seen addObject:key]; [shares addObject:name];
    }
    return shares;
}
