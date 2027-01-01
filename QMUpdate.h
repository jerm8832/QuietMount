#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface QMRelease : NSObject
@property(nonatomic, readonly, copy) NSString *version;
@property(nonatomic, readonly, copy) NSString *notes;
@property(nonatomic, readonly, strong) NSURL *releaseURL;
@property(nonatomic, readonly, nullable, strong) NSURL *downloadURL;
@property(nonatomic, readonly) BOOL newer;
@end

// Offline parser for GitHub's latest stable release response. An exact asset
// name and URL are required for an Apple Silicon direct download. The release
// page is a safe fallback if there is no corresponding binary.
QMRelease * _Nullable QMParseLatestRelease(NSData *data, NSString *currentVersion);

NS_ASSUME_NONNULL_END
