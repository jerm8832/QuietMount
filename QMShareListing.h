#import <Foundation/Foundation.h>

// Shared validation for saved shares and the transient SMB browser.
BOOL QMValidHost(NSString *host);
BOOL QMValidShareName(NSString *name);

// Returns //host or //user@host (also accepts DOMAIN;user).
// Never accepts passwords, paths, ports or arbitrary command-line options.
NSString *QMListingTarget(NSString *host, NSString *username);

// Parses the English-language table printed by macOS smbutil view -N.
// Only Disk rows are returned, including root shares with spaces.
NSArray<NSString *> *QMParseShareListing(NSString *output, BOOL *recognized);
