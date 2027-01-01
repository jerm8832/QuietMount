#import <Foundation/Foundation.h>
#import "../QMUpdate.h"
#include <assert.h>
#include <stdio.h>

static NSData *JSON(NSDictionary *object) {
    return [NSJSONSerialization dataWithJSONObject:object options:0 error:NULL];
}
int main(void) {
    @autoreleasepool {
        NSString *url = @"https://github.com/jerm8832/QuietMount/releases/download/v0.10/QuietMount-0.10-arm64.zip";
        NSMutableDictionary *release = [@{@"tag_name":@"v0.10", @"draft":@NO,
            @"prerelease":@NO, @"body":@"Notes", @"assets":@[
                @{@"name":@"QuietMount-0.10-arm64.zip", @"browser_download_url":url}]} mutableCopy];
        QMRelease *info = QMParseLatestRelease(JSON(release), @"0.4");
        assert(info && info.newer && [info.version isEqual:@"0.10"]);
        assert([info.downloadURL.absoluteString isEqual:url]);
        assert([info.notes isEqual:@"Notes"]);
        info = QMParseLatestRelease(JSON(release), @"0.10");
        assert(info && !info.newer);
        info = QMParseLatestRelease(JSON(release), @"0.11");
        assert(info && !info.newer);
        release[@"assets"] = @[@{@"name":@"QuietMount-0.10-arm64.zip",
                                  @"browser_download_url":@"https://example.invalid/update.zip"}];
        info = QMParseLatestRelease(JSON(release), @"0.4");
        assert(info && info.newer && !info.downloadURL);
        assert([info.releaseURL.absoluteString isEqual:@"https://github.com/jerm8832/QuietMount/releases/tag/v0.10"]);
        release[@"assets"] = @[];
        assert(QMParseLatestRelease(JSON(release), @"0.4").downloadURL == nil);
        release[@"prerelease"] = @YES;
        assert(!QMParseLatestRelease(JSON(release), @"0.4"));
        release[@"prerelease"] = @NO;
        release[@"draft"] = @YES;
        assert(!QMParseLatestRelease(JSON(release), @"0.4"));
        release[@"draft"] = @NO;
        release[@"tag_name"] = @"v0.5-beta";
        assert(!QMParseLatestRelease(JSON(release), @"0.4"));
        release[@"tag_name"] = @"v1.0/path";
        assert(!QMParseLatestRelease(JSON(release), @"0.4"));
        assert(!QMParseLatestRelease([@"invalid JSON" dataUsingEncoding:NSUTF8StringEncoding], @"0.4"));
        puts("GitHub release parser tests passed.");
    }
    return 0;
}
