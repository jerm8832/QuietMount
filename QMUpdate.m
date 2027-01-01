#import "QMUpdate.h"
#import "QMPolicy.h"

@interface QMRelease ()
@property(nonatomic, readwrite, copy) NSString *version;
@property(nonatomic, readwrite, copy) NSString *notes;
@property(nonatomic, readwrite, strong) NSURL *releaseURL;
@property(nonatomic, readwrite, nullable, strong) NSURL *downloadURL;
@property(nonatomic, readwrite) BOOL newer;
@end
@implementation QMRelease
@end

QMRelease *QMParseLatestRelease(NSData *data, NSString *currentVersion) {
    if (!data.length || data.length > 1024 * 1024) return nil;
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![json isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *release = json;
    if (![release[@"draft"] isKindOfClass:NSNumber.class] ||
        ![release[@"prerelease"] isKindOfClass:NSNumber.class] ||
        [release[@"draft"] boolValue] || [release[@"prerelease"] boolValue]) return nil;
    NSString *tag = release[@"tag_name"];
    if (![tag isKindOfClass:NSString.class] || !tag.length || tag.length > 30 ||
        [tag rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"v0123456789."] invertedSet]].location != NSNotFound) return nil;
    int comparison = 0;
    if (!QMCompareVersions(tag.UTF8String, currentVersion.UTF8String, &comparison)) return nil;
    NSString *version = [tag hasPrefix:@"v"] ? [tag substringFromIndex:1] : tag;
    NSString *base = @"https://github.com/jerm8832/QuietMount/releases";
    QMRelease *result = [QMRelease new];
    result.version = version;
    result.newer = comparison > 0;
    result.releaseURL = [NSURL URLWithString:[NSString stringWithFormat:@"%@/tag/%@", base, tag]];
    NSString *body = [release[@"body"] isKindOfClass:NSString.class] ? release[@"body"] : @"";
    if (body.length > 600) {
        NSRange range = [body rangeOfComposedCharacterSequencesForRange:NSMakeRange(0, 600)];
        body = [[body substringWithRange:range] stringByAppendingString:@"…"];
    }
    result.notes = body;
    NSString *name = [NSString stringWithFormat:@"QuietMount-%@-arm64.zip", version];
    NSString *expected = [NSString stringWithFormat:@"%@/download/%@/%@", base, tag, name];
    id assets = release[@"assets"];
    if ([assets isKindOfClass:NSArray.class]) {
        for (id asset in assets) {
            if (![asset isKindOfClass:NSDictionary.class]) continue;
            if ([name isEqual:asset[@"name"]] && [expected isEqual:asset[@"browser_download_url"]]) {
                result.downloadURL = [NSURL URLWithString:expected];
                break;
            }
        }
    }
    return result;
}
