#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#import <dlfcn.h>

static char kOrigAsCopyKey;
static char kProxyKey;
static char kBypassChooserKey;
static char kOriginalPickerKey;
static char kIsExportPickerKey;
static char kIsOpenPickerKey;
static char kIsFolderModeKey;
static char kOpenHiddenBrowserAfterPickKey;
static char kOpenGitHubUploaderAfterPickKey;
static char kBannerHelperKey;
static char kInternalAlertKey;
static char kOrigPresentationDelegateBoxKey;
static char kChooserScheduledKey;

static BOOL gUPInsideFactory = NO;
static BOOL gUPEnableHiddenFileHooks = NO;

static const NSInteger kUPBannerTag = 0x55503431;
static NSString *const kUPBannerOffsetXKey = @"UPBannerOffsetX_v41";
static NSString *const kUPBannerOffsetBottomKey = @"UPBannerOffsetBottom_v41";
static NSString *const kUPGitHubLastRepoKey = @"UPGitHubLastRepo_v40";
static NSString *const kUPGitHubLastBranchKey = @"UPGitHubLastBranch_v40";
static NSString *const kUPGitHubLastSubpathKey = @"UPGitHubLastSubpath_v40";
static NSString *const kUPGitHubKeychainService = @"com.custom.unrestrictedpicker.github";
static NSString *const kUPGitHubKeychainAccount = @"pat_token";
static NSString *const kUPGitHubActivityType = @"com.custom.unrestrictedpicker.github.upload";

static const unsigned long long kUPMaxTempCacheBytes = 500ULL * 1024ULL * 1024ULL;
static const unsigned long long kUPMaxStageBytes = 250ULL * 1024ULL * 1024ULL;
static const unsigned long long kUPGitHubMaxFileBytes = 25ULL * 1024ULL * 1024ULL;

// MARK: - Core Utility Boxes

@interface UPWeakBox : NSObject
@property (nonatomic, weak) id value;
@end

@implementation UPWeakBox
@end

@interface UPCancelToken : NSObject
@property (atomic, assign) BOOL cancelled;
- (void)setActiveTask:(NSURLSessionTask *)task;
- (void)cancel;
@end

@interface UPCancelToken ()
@property (nonatomic, strong) NSURLSessionTask *currentTask;
@end

@implementation UPCancelToken

- (void)setActiveTask:(NSURLSessionTask *)task {
    if (self.cancelled) {
        [task cancel];
        return;
    }
    @synchronized (self) {
        self.currentTask = task;
    }
}

- (void)cancel {
    self.cancelled = YES;
    NSURLSessionTask *taskToCancel = nil;
    @synchronized (self) {
        taskToCancel = self.currentTask;
        self.currentTask = nil;
    }
    [taskToCancel cancel];
}

@end

static BOOL UPBundleIsAppExtension(void) {
    return [[NSBundle mainBundle].bundlePath hasSuffix:@".appex"];
}

static UIApplication *UPSharedApplication(void) {
    if (UPBundleIsAppExtension()) {
        return nil;
    }
    return [UIApplication sharedApplication];
}

static BOOL UPSleepCancellable(NSTimeInterval seconds, UPCancelToken *cancelToken) {
    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + seconds;
    while (CFAbsoluteTimeGetCurrent() < deadline) {
        if (cancelToken.cancelled) return NO;
        NSTimeInterval rem = deadline - CFAbsoluteTimeGetCurrent();
        [NSThread sleepForTimeInterval:MIN(0.2, MAX(0.01, rem))];
    }
    return !cancelToken.cancelled;
}

// MARK: - Diagnostics Logging

static void UPLog(NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSLog(@"[UnrestrictedPicker] %@", msg);

    static dispatch_queue_t logQueue = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logQueue = dispatch_queue_create("com.custom.unrestrictedpicker.log", DISPATCH_QUEUE_SERIAL);
    });

    NSString *bundleID = [NSBundle mainBundle].bundleIdentifier ?: @"unknown";
    NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@\n", [NSDate date], bundleID, msg];
    dispatch_async(logQueue, ^{
        NSString *logPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"UnrestrictedPicker.log"];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSDictionary *attrs = [fm attributesOfItemAtPath:logPath error:nil];
        unsigned long long size = [attrs[NSFileSize] unsignedLongLongValue];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) return;
        if (![fm fileExistsAtPath:logPath] || size > 131072ULL) {
            [data writeToFile:logPath atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
            if (fh) {
                [fh seekToEndOfFile];
                [fh writeData:data];
                [fh closeFile];
            }
        }
    });
}

// MARK: - Dotfile & Junk Classification

static BOOL UPIsSystemJunkName(NSString *name) {
    if (name.length == 0) return YES;
    if ([name isEqualToString:@".DS_Store"] ||
        [name isEqualToString:@"__MACOSX"] ||
        [name isEqualToString:@".Trash"] ||
        [name isEqualToString:@".Trashes"] ||
        [name isEqualToString:@".Spotlight-V100"] ||
        [name isEqualToString:@".fseventsd"] ||
        [name isEqualToString:@".DocumentRevisions-V100"] ||
        [name isEqualToString:@".TemporaryItems"] ||
        [name isEqualToString:@".MobileBackups"] ||
        [name isEqualToString:@".PKInstallSandboxManager"] ||
        [name isEqualToString:@".PKInstallSandboxManager-SystemSoftware"] ||
        [name isEqualToString:@"Icon\r"] ||
        [name hasPrefix:@"._"]) {
        return YES;
    }
    return NO;
}

static BOOL UPIsHiddenDotName(NSString *name) {
    if (name.length <= 1) return NO;
    if ([name isEqualToString:@".."]) return NO;
    return [name hasPrefix:@"."];
}

// MARK: - UTTypes & Callback Controller

static NSArray<UTType *> *UPFileOnlyUTTypes(void) {
    return @[UTTypeItem, UTTypeData, UTTypeContent];
}

static NSArray<UTType *> *UPFolderOnlyUTTypes(void) {
    return @[UTTypeFolder];
}

static UIDocumentPickerViewController *UPCallbackController(UIDocumentPickerViewController *controller) {
    UIDocumentPickerViewController *orig = objc_getAssociatedObject(controller, &kOriginalPickerKey);
    return orig ?: controller;
}

// MARK: - Unified Security Scopes & RAII Scope Guard

static NSMutableArray<NSArray<NSURL *> *> *UPActiveScopeBatches(void) {
    static NSMutableArray<NSArray<NSURL *> *> *batches = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        batches = [NSMutableArray array];
    });
    return batches;
}

static NSArray<NSURL *> *UPStartSecurityScopes(NSArray<NSURL *> *urls) {
    NSMutableArray<NSURL *> *started = [NSMutableArray array];
    for (NSURL *url in urls) {
        if ([url startAccessingSecurityScopedResource]) {
            [started addObject:url];
        }
    }
    return started;
}

static void UPStopSecurityScopes(NSArray<NSURL *> *started) {
    for (NSURL *url in started) {
        [url stopAccessingSecurityScopedResource];
    }
}

static void UPStoreRetainedScopeBatch(NSArray<NSURL *> *started) {
    if (started.count == 0) return;
    NSMutableArray<NSArray<NSURL *> *> *batches = UPActiveScopeBatches();
    @synchronized (batches) {
        [batches addObject:[started copy]];
        while (batches.count > 12) {
            UPStopSecurityScopes(batches.firstObject);
            [batches removeObjectAtIndex:0];
        }
    }
}

// ARC-managed guard: stops security scopes and cleans temp staging ONLY when the last owner (UI + background worker) finishes.
@interface UPScopeGuard : NSObject
@property (nonatomic, strong) NSMutableArray<NSURL *> *scopes;
@property (nonatomic, strong) NSMutableArray<NSURL *> *tempDirs;
- (instancetype)initWithStartedScopes:(NSArray<NSURL *> *)startedScopes;
- (void)addStartedScope:(NSURL *)url;
- (void)addTempDirToClean:(NSURL *)dirURL;
@end

@implementation UPScopeGuard

- (instancetype)initWithStartedScopes:(NSArray<NSURL *> *)startedScopes {
    self = [super init];
    if (self) {
        _scopes = [NSMutableArray arrayWithArray:(startedScopes ?: @[])];
        _tempDirs = [NSMutableArray array];
    }
    return self;
}

- (void)addStartedScope:(NSURL *)url {
    if (!url) return;
    @synchronized (self) {
        [self.scopes addObject:url];
    }
}

- (void)addTempDirToClean:(NSURL *)dirURL {
    if (!dirURL) return;
    @synchronized (self) {
        [self.tempDirs addObject:dirURL];
    }
}

- (void)dealloc {
    NSArray<NSURL *> *toStop = nil;
    NSArray<NSURL *> *toRemove = nil;
    @synchronized (self) {
        toStop = [self.scopes copy];
        toRemove = [self.tempDirs copy];
        [self.scopes removeAllObjects];
        [self.tempDirs removeAllObjects];
    }
    UPStopSecurityScopes(toStop);
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSURL *dir in toRemove) {
        [fm removeItemAtURL:dir error:nil];
    }
}

@end

// MARK: - URL & Temp Storage Helpers

static NSString *UPNormalizedPath(NSURL *url) {
    if (!url) return @"";
    NSString *resolved = url.URLByResolvingSymlinksInPath.standardizedURL.path;
    if (resolved.length == 0) {
        resolved = url.standardizedURL.path ?: url.path ?: @"";
    }
    while (resolved.length > 1 && [resolved hasSuffix:@"/"]) {
        resolved = [resolved substringToIndex:resolved.length - 1];
    }
    return resolved;
}

static BOOL UPURLMatches(NSURL *a, NSURL *b) {
    if (a == b) return YES;
    if (!a || !b) return NO;
    return [UPNormalizedPath(a) isEqualToString:UPNormalizedPath(b)];
}

static NSString *UPRelativePath(NSURL *rootURL, NSURL *itemURL) {
    NSString *rootPath = UPNormalizedPath(rootURL);
    NSString *itemPath = UPNormalizedPath(itemURL);
    if (rootPath.length == 0 || itemPath.length == 0) return nil;
    NSString *prefix = [rootPath isEqualToString:@"/"] ? @"/" : [rootPath stringByAppendingString:@"/"];
    if ([itemPath hasPrefix:prefix]) {
        return [itemPath substringFromIndex:prefix.length];
    }
    return nil;
}

static BOOL UPRelativePathContainsJunk(NSString *relPath, BOOL skipGitDir) {
    if (relPath.length == 0) return YES;
    for (NSString *comp in [relPath pathComponents]) {
        if ([comp isEqualToString:@"/"]) continue;
        if (UPIsSystemJunkName(comp)) return YES;
        if (skipGitDir && [comp isEqualToString:@".git"]) return YES;
    }
    return NO;
}

static NSString *UPBaseTempPath(void) {
    return [NSTemporaryDirectory() stringByAppendingPathComponent:@"UnrestrictedPicker"];
}

static unsigned long long UPDirectoryTreeSizeFast(NSString *path) {
    unsigned long long total = 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSURL *> *en =
        [fm enumeratorAtURL:[NSURL fileURLWithPath:path isDirectory:YES]
 includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLFileSizeKey]
                    options:0
               errorHandler:^BOOL(NSURL *url, NSError *error) { return YES; }];
    for (NSURL *u in en) {
        NSNumber *isDir = nil;
        NSNumber *sz = nil;
        [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if (isDir.boolValue) continue;
        [u getResourceValue:&sz forKey:NSURLFileSizeKey error:nil];
        if (sz) total += sz.unsignedLongLongValue;
    }
    return total;
}

static void UPCleanOldTempBatches(void) {
    NSString *base = UPBaseTempPath();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:base error:nil];
    if (items.count == 0) return;

    NSDate *cutoff = [NSDate dateWithTimeIntervalSinceNow:-86400];
    NSMutableArray<NSDictionary *> *remaining = [NSMutableArray array];
    unsigned long long totalBytes = 0;

    for (NSString *name in items) {
        NSString *full = [base stringByAppendingPathComponent:name];
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
        NSDate *mod = attrs[NSFileModificationDate] ?: [NSDate distantPast];
        if ([mod compare:cutoff] == NSOrderedAscending) {
            [fm removeItemAtPath:full error:nil];
            continue;
        }
        unsigned long long sz = UPDirectoryTreeSizeFast(full);
        totalBytes += sz;
        [remaining addObject:@{@"path": full, @"date": mod, @"size": @(sz)}];
    }

    if (totalBytes > kUPMaxTempCacheBytes) {
        [remaining sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            return [a[@"date"] compare:b[@"date"]];
        }];
        for (NSDictionary *entry in remaining) {
            if (totalBytes <= kUPMaxTempCacheBytes) break;
            [fm removeItemAtPath:entry[@"path"] error:nil];
            totalBytes -= [entry[@"size"] unsignedLongLongValue];
        }
    }
}

static NSURL *UPMakeBatchDirectory(NSError **outError) {
    NSString *batch = [UPBaseTempPath() stringByAppendingPathComponent:[NSUUID UUID].UUIDString];
    NSURL *dirURL = [NSURL fileURLWithPath:batch isDirectory:YES];
    BOOL ok = [[NSFileManager defaultManager] createDirectoryAtURL:dirURL
                                       withIntermediateDirectories:YES
                                                        attributes:nil
                                                             error:outError];
    return ok ? dirURL : nil;
}

static BOOL UPURLIsRealDirectory(NSURL *url) {
    NSNumber *isDir = nil;
    [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
    if (isDir != nil) {
        return isDir.boolValue;
    }
    BOOL fallbackDir = NO;
    if (url.path.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:url.path isDirectory:&fallbackDir]) {
        return fallbackDir;
    }
    return NO;
}

static BOOL UPFileHasValidZipHeader(NSURL *url) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingFromURL:url error:nil];
    if (!fh) return NO;
    NSData *header = [fh readDataOfLength:4];
    [fh closeFile];
    if (header.length < 4) return NO;
    const uint8_t *b = (const uint8_t *)header.bytes;
    return (b[0] == 0x50 && b[1] == 0x4B &&
            ((b[2] == 0x03 && b[3] == 0x04) || (b[2] == 0x05 && b[3] == 0x06)));
}

static NSError *UPCancelledError(void) {
    return [NSError errorWithDomain:@"UnrestrictedPicker"
                               code:-99
                           userInfo:@{NSLocalizedDescriptionKey: @"تم إلغاء العملية."}];
}

static long long UPQuickFolderSizeBytes(NSURL *folderURL, UPCancelToken *token) {
    CFAbsoluteTime start = CFAbsoluteTimeGetCurrent();
    unsigned long long total = 0;
    NSUInteger count = 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSURL *> *en =
        [fm enumeratorAtURL:folderURL
 includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLFileSizeKey, NSURLUbiquitousItemDownloadingStatusKey]
                    options:0
               errorHandler:^BOOL(NSURL *url, NSError *error) { return YES; }];
    for (NSURL *u in en) {
        if (token.cancelled) return -2;
        if (++count > 2000 || (CFAbsoluteTimeGetCurrent() - start) > 1.5) {
            return -1;
        }
        NSString *status = nil;
        [u getResourceValue:&status forKey:NSURLUbiquitousItemDownloadingStatusKey error:nil];
        if ([status isEqualToString:NSURLUbiquitousItemDownloadingStatusNotDownloaded]) {
            return -1;
        }
        NSNumber *isDir = nil;
        NSNumber *size = nil;
        [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if (isDir.boolValue) continue;
        [u getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
        if (size) total += size.unsignedLongLongValue;
    }
    return (long long)total;
}

static NSURL *UPCopyFileSafely(NSURL *sourceURL, NSURL *batchDir, NSUInteger index, UPCancelToken *token, NSError **outError) {
    if (token.cancelled) {
        if (outError) *outError = UPCancelledError();
        return nil;
    }
    __block NSURL *resultURL = nil;
    __block NSError *innerError = nil;
    NSError *coordError = nil;

    NSString *slotPath = [batchDir.path stringByAppendingPathComponent:[NSString stringWithFormat:@"%lu", (unsigned long)index]];
    NSURL *slotDir = [NSURL fileURLWithPath:slotPath isDirectory:YES];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtURL:slotDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *name = sourceURL.lastPathComponent.length > 0 ? sourceURL.lastPathComponent : @"file";
    NSURL *destURL = [slotDir URLByAppendingPathComponent:name];

    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
    [coordinator coordinateReadingItemAtURL:sourceURL
                                    options:0
                                      error:&coordError
                                 byAccessor:^(NSURL *newURL) {
        if (token.cancelled) {
            innerError = UPCancelledError();
            return;
        }
        NSNumber *isDir = nil;
        NSNumber *srcSize = nil;
        [newURL getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        [newURL getResourceValue:&srcSize forKey:NSURLFileSizeKey error:nil];

        NSNumber *freeCap = nil;
        [batchDir getResourceValue:&freeCap forKey:NSURLVolumeAvailableCapacityForImportantUsageKey error:nil];
        if (!isDir.boolValue && srcSize && freeCap &&
            freeCap.unsignedLongLongValue < (srcSize.unsignedLongLongValue + 100ULL * 1024ULL * 1024ULL)) {
            innerError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                             code:-3
                                         userInfo:@{NSLocalizedDescriptionKey: @"المساحة المتاحة غير كافية لنسخ هذا الملف بأمان."}];
            return;
        }

        [fm removeItemAtURL:destURL error:nil];
        NSError *copyError = nil;
        if ([fm copyItemAtURL:newURL toURL:destURL error:&copyError]) {
            if (!isDir.boolValue && srcSize) {
                NSDictionary *destAttrs = [fm attributesOfItemAtPath:destURL.path error:nil];
                NSNumber *destSize = destAttrs[NSFileSize];
                if (!destSize || destSize.unsignedLongLongValue != srcSize.unsignedLongLongValue) {
                    [fm removeItemAtURL:destURL error:nil];
                    innerError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                     code:-4
                                                 userInfo:@{NSLocalizedDescriptionKey: @"حجم النسخة لم يطابق الملف الأصلي، تم الإلغاء لحماية سلامة الملف."}];
                    return;
                }
            }
            resultURL = destURL;
        } else {
            innerError = copyError;
        }
    }];

    if (!resultURL && outError) {
        *outError = innerError ?: coordError ?: [NSError errorWithDomain:@"UnrestrictedPicker"
                                                                    code:-1
                                                                userInfo:@{NSLocalizedDescriptionKey: @"تعذّر نسخ الملف."}];
    }
    return resultURL;
}

static NSURL *UPStageCleanFolder(NSURL *folderURL, NSURL *stageContainer, NSString *folderName, UPCancelToken *token) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSURL *stageFolder = [stageContainer URLByAppendingPathComponent:folderName isDirectory:YES];
    NSError *err = nil;
    if (![fm createDirectoryAtURL:stageFolder withIntermediateDirectories:YES attributes:nil error:&err]) {
        return nil;
    }

    NSDirectoryEnumerator<NSURL *> *en =
        [fm enumeratorAtURL:folderURL
 includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsPackageKey, NSURLIsSymbolicLinkKey]
                    options:0
               errorHandler:^BOOL(NSURL *url, NSError *error) { return YES; }];

    for (NSURL *u in en) {
        if (token.cancelled) {
            [fm removeItemAtURL:stageContainer error:nil];
            return nil;
        }
        NSString *rel = UPRelativePath(folderURL, u);
        if (!rel || UPRelativePathContainsJunk(rel, NO)) {
            NSNumber *isDir = nil;
            [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
            if (isDir.boolValue) [en skipDescendants];
            continue;
        }
        NSNumber *isSym = nil;
        [u getResourceValue:&isSym forKey:NSURLIsSymbolicLinkKey error:nil];
        if (isSym.boolValue) continue;

        NSNumber *isDir = nil;
        NSNumber *isPkg = nil;
        [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        [u getResourceValue:&isPkg forKey:NSURLIsPackageKey error:nil];

        NSURL *dest = [stageFolder URLByAppendingPathComponent:rel];
        if (isDir.boolValue && !isPkg.boolValue) {
            if (![fm createDirectoryAtURL:dest withIntermediateDirectories:YES attributes:nil error:nil]) {
                [fm removeItemAtURL:stageContainer error:nil];
                return nil;
            }
        } else {
            if (isDir.boolValue && isPkg.boolValue) {
                [en skipDescendants];
            }
            [fm createDirectoryAtURL:[dest URLByDeletingLastPathComponent]
         withIntermediateDirectories:YES
                          attributes:nil
                               error:nil];
            if (![fm copyItemAtURL:u toURL:dest error:nil]) {
                [fm removeItemAtURL:stageContainer error:nil];
                return nil;
            }
        }
    }
    return stageFolder;
}

static NSURL *UPZipFolderToTemp(NSURL *folderURL, NSURL *batchDir, NSUInteger index, UPCancelToken *token, NSError **outError) {
    long long folderBytes = UPQuickFolderSizeBytes(folderURL, token);
    if (folderBytes == -2 || token.cancelled) {
        if (outError) *outError = UPCancelledError();
        return nil;
    }

    NSNumber *freeCap = nil;
    [batchDir getResourceValue:&freeCap forKey:NSURLVolumeAvailableCapacityForImportantUsageKey error:nil];
    BOOL canStage = NO;
    if (freeCap) {
        unsigned long long minDirect = (folderBytes >= 0)
            ? ((unsigned long long)folderBytes + 100ULL * 1024ULL * 1024ULL)
            : (200ULL * 1024ULL * 1024ULL);
        if (freeCap.unsignedLongLongValue < minDirect) {
            if (outError) {
                *outError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                code:-6
                                            userInfo:@{NSLocalizedDescriptionKey: @"المساحة المتاحة غير كافية لضغط هذا المجلد بأمان."}];
            }
            return nil;
        }
        if (folderBytes >= 0 && (unsigned long long)folderBytes <= kUPMaxStageBytes) {
            unsigned long long minStage = ((unsigned long long)folderBytes * 2ULL) + (100ULL * 1024ULL * 1024ULL);
            canStage = (freeCap.unsignedLongLongValue >= minStage);
        }
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *folderName = folderURL.lastPathComponent.length > 0 ? folderURL.lastPathComponent : @"Folder";
    NSURL *stageContainer = nil;
    NSURL *targetToZip = folderURL;

    if (canStage) {
        NSString *stagePath = [batchDir.path stringByAppendingPathComponent:[NSString stringWithFormat:@"stage%lu", (unsigned long)index]];
        stageContainer = [NSURL fileURLWithPath:stagePath isDirectory:YES];
        NSURL *staged = UPStageCleanFolder(folderURL, stageContainer, folderName, token);
        if (token.cancelled) {
            if (outError) *outError = UPCancelledError();
            return nil;
        }
        if (staged) {
            targetToZip = staged;
        } else {
            [fm removeItemAtURL:stageContainer error:nil];
            stageContainer = nil;
        }
    }

    __block NSURL *zippedURL = nil;
    __block NSError *innerError = nil;
    NSError *coordError = nil;

    NSString *slotPath = [batchDir.path stringByAppendingPathComponent:[NSString stringWithFormat:@"%lu", (unsigned long)index]];
    NSURL *slotDir = [NSURL fileURLWithPath:slotPath isDirectory:YES];
    [fm createDirectoryAtURL:slotDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *zipName = [NSString stringWithFormat:@"%@.zip", folderName];
    NSURL *destURL = [slotDir URLByAppendingPathComponent:zipName];

    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
    [coordinator coordinateReadingItemAtURL:targetToZip
                                    options:NSFileCoordinatorReadingForUploading
                                      error:&coordError
                                 byAccessor:^(NSURL *newURL) {
        if (token.cancelled) {
            innerError = UPCancelledError();
            return;
        }
        [fm removeItemAtURL:destURL error:nil];
        NSError *copyError = nil;
        if ([fm copyItemAtURL:newURL toURL:destURL error:&copyError]) {
            NSDictionary *attrs = [fm attributesOfItemAtPath:destURL.path error:nil];
            NSNumber *size = attrs[NSFileSize];
            if (size && size.unsignedLongLongValue > 0 && UPFileHasValidZipHeader(destURL)) {
                zippedURL = destURL;
            } else {
                [fm removeItemAtURL:destURL error:nil];
                innerError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                 code:-2
                                             userInfo:@{NSLocalizedDescriptionKey: @"ملف الـ ZIP الناتج فارغ أو تالف، تم إلغاء الرفع لحماية الملفات."}];
            }
        } else {
            innerError = copyError;
        }
    }];

    if (stageContainer) {
        [fm removeItemAtURL:stageContainer error:nil];
    }

    if (!zippedURL && outError) {
        *outError = innerError ?: coordError ?: [NSError errorWithDomain:@"UnrestrictedPicker"
                                                                    code:-1
                                                                userInfo:@{NSLocalizedDescriptionKey: @"تعذّر ضغط المجلد (تأكد من وجود مساحة حرة كافية)."}];
    }
    return zippedURL;
}

static NSArray<NSURL *> *UPCollectFilesInFolder(NSURL *folderURL, BOOL skipGitDir, UPCancelToken *token) {
    NSMutableArray<NSURL *> *files = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSURL *> *en =
        [fm enumeratorAtURL:folderURL
 includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsPackageKey]
                    options:0
               errorHandler:^BOOL(NSURL *url, NSError *error) { return YES; }];

    for (NSURL *u in en) {
        if (token.cancelled) break;
        NSString *rel = UPRelativePath(folderURL, u);
        if (!rel || UPRelativePathContainsJunk(rel, skipGitDir)) {
            NSNumber *isDir = nil;
            [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
            if (isDir.boolValue) [en skipDescendants];
            continue;
        }
        NSNumber *isDir = nil;
        NSNumber *isPkg = nil;
        [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        [u getResourceValue:&isPkg forKey:NSURLIsPackageKey error:nil];
        if (isDir.boolValue && !isPkg.boolValue) {
            continue;
        }
        if (isDir.boolValue && isPkg.boolValue) {
            [en skipDescendants];
        }
        [files addObject:u];
    }
    return files;
}

// MARK: - Safe Presentation & Loading Helpers

static void UPStyleInternalAlert(UIAlertController *alert) {
    objc_setAssociatedObject(alert, &kInternalAlertKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void UPPresentOnHostWhenReady(UIViewController *host,
                                     UIViewController *vcToPresent,
                                     BOOL animated,
                                     void (^completion)(void),
                                     void (^onFallback)(void),
                                     int attemptsLeft) {
    if (!vcToPresent || attemptsLeft <= 0) {
        UPLog(@"UPPresentOnHostWhenReady exhausted/nil; invoking fallback");
        if (onFallback) onFallback();
        return;
    }

    UIViewController *resolved = host;
    while (resolved && resolved.isBeingDismissed) {
        resolved = resolved.presentingViewController;
    }

    if (!resolved || !resolved.viewIfLoaded || !resolved.viewIfLoaded.window) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.08 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentOnHostWhenReady(host, vcToPresent, animated, completion, onFallback, attemptsLeft - 1);
        });
        return;
    }

    if (resolved.presentedViewController) {
        UIViewController *current = resolved.presentedViewController;
        if (current.isBeingDismissed && current.transitionCoordinator) {
            [current.transitionCoordinator animateAlongsideTransition:nil
                                                           completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UPPresentOnHostWhenReady(resolved, vcToPresent, animated, completion, onFallback, attemptsLeft - 1);
                });
            }];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.08 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentOnHostWhenReady(resolved, vcToPresent, animated, completion, onFallback, attemptsLeft - 1);
        });
        return;
    }

    [resolved presentViewController:vcToPresent animated:animated completion:completion];
}

static UIViewController *UPFindHostViewController(UIDocumentPickerViewController *controller,
                                                  UIViewController *savedPresenter) {
    UIViewController *vc = (controller ? controller.presentingViewController : nil) ?: savedPresenter;
    while (vc && vc.isBeingDismissed) {
        vc = vc.presentingViewController;
    }
    if (!vc) {
        UIApplication *app = UPSharedApplication();
        for (UIScene *scene in app.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive &&
                [scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *ws = (UIWindowScene *)scene;
                UIWindow *win = nil;
                for (UIWindow *w in ws.windows) {
                    if (w.isKeyWindow) { win = w; break; }
                }
                if (!win) win = ws.windows.firstObject;
                vc = win.rootViewController;
                break;
            }
        }
    }
    while (vc.presentedViewController &&
           !vc.presentedViewController.isBeingDismissed &&
           vc.presentedViewController != controller) {
        vc = vc.presentedViewController;
    }
    return vc;
}

static void UPPresentWhenReady(UIDocumentPickerViewController *controller,
                               UIViewController *savedPresenter,
                               UIAlertController *alert,
                               void (^onPresented)(void),
                               void (^onFallback)(void),
                               int attemptsLeft) {
    if (attemptsLeft <= 0) {
        if (onFallback) onFallback();
        return;
    }
    UPStyleInternalAlert(alert);
    UIViewController *host = UPFindHostViewController(controller, savedPresenter);
    if (!host || !host.viewIfLoaded || !host.viewIfLoaded.window) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentWhenReady(controller, savedPresenter, alert, onPresented, onFallback, attemptsLeft - 1);
        });
        return;
    }

    if (controller && controller.isBeingDismissed) {
        id<UIViewControllerTransitionCoordinator> tc = controller.transitionCoordinator ?: host.transitionCoordinator;
        if (tc) {
            [tc animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UPPresentWhenReady(controller, savedPresenter, alert, onPresented, onFallback, attemptsLeft - 1);
                });
            }];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentWhenReady(controller, savedPresenter, alert, onPresented, onFallback, attemptsLeft - 1);
        });
        return;
    }

    if (controller && host.presentedViewController == controller) {
        if (attemptsLeft > 12) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UPPresentWhenReady(controller, savedPresenter, alert, onPresented, onFallback, attemptsLeft - 1);
            });
            return;
        }
        host = controller;
        while (host.presentedViewController && !host.presentedViewController.isBeingDismissed) {
            host = host.presentedViewController;
        }
    }

    if (host.presentedViewController) {
        if (host.presentedViewController.isBeingDismissed) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UPPresentWhenReady(controller, savedPresenter, alert, onPresented, onFallback, attemptsLeft - 1);
            });
            return;
        }
        if (onFallback) onFallback();
        return;
    }

    [host presentViewController:alert animated:YES completion:onPresented];
}

static void UPCallDelegateCancelDirect(id<UIDocumentPickerDelegate> delegate,
                                       UIDocumentPickerViewController *cbController) {
    if (!delegate) return;
    if ([delegate respondsToSelector:@selector(documentPickerWasCancelled:)]) {
        [delegate documentPickerWasCancelled:cbController];
    }
}

static void UPCallDelegateURLsDirect(id<UIDocumentPickerDelegate> delegate,
                                     UIDocumentPickerViewController *cbController,
                                     NSArray<NSURL *> *urls) {
    if (!delegate) return;
    if (urls.count == 0) {
        UPCallDelegateCancelDirect(delegate, cbController);
        return;
    }
    UPLog(@"Delivering %lu URL(s), first=%@", (unsigned long)urls.count, urls.firstObject.lastPathComponent ?: @"(nil)");
    if ([delegate respondsToSelector:@selector(documentPicker:didPickDocumentsAtURLs:)]) {
        [delegate documentPicker:cbController didPickDocumentsAtURLs:urls];
    } else if ([delegate respondsToSelector:@selector(documentPicker:didPickDocumentAtURL:)]) {
        [delegate documentPicker:cbController didPickDocumentAtURL:urls.firstObject];
    }
}

static void UPDeliverCancel(id<UIDocumentPickerDelegate> delegate,
                            UIDocumentPickerViewController *controller) {
    if (!delegate) return;
    UIDocumentPickerViewController *cbController = UPCallbackController(controller);
    void (^notify)(void) = ^{
        UPCallDelegateCancelDirect(delegate, cbController);
    };
    if (cbController != controller && controller.presentingViewController && !controller.isBeingDismissed) {
        [controller dismissViewControllerAnimated:YES completion:notify];
    } else {
        notify();
    }
}

static void UPDeliverURLs(id<UIDocumentPickerDelegate> delegate,
                          UIDocumentPickerViewController *controller,
                          NSArray<NSURL *> *urls) {
    if (!delegate) return;
    if (urls.count == 0) {
        UPDeliverCancel(delegate, controller);
        return;
    }
    UIDocumentPickerViewController *cbController = UPCallbackController(controller);
    void (^deliver)(void) = ^{
        UPCallDelegateURLsDirect(delegate, cbController, urls);
    };
    if (cbController != controller && controller.presentingViewController && !controller.isBeingDismissed) {
        [controller dismissViewControllerAnimated:YES completion:deliver];
    } else {
        deliver();
    }
}

static void UPShowErrorAlertOnVC(UIViewController *presenterVC,
                                 NSString *message,
                                 void (^afterDismiss)(void)) {
    UPLog(@"Error shown: %@", message);
    UIAlertController *errAlert =
        [UIAlertController alertControllerWithTitle:@"تعذّر إتمام العملية"
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(errAlert);
    [errAlert addAction:[UIAlertAction actionWithTitle:@"حسناً"
                                                 style:UIAlertActionStyleDefault
                                               handler:^(UIAlertAction *action) {
        if (afterDismiss) afterDismiss();
    }]];
    UPPresentOnHostWhenReady(presenterVC, errAlert, YES, nil, afterDismiss, 15);
}

static void UPShowErrorAndCancel(UIDocumentPickerViewController *controller,
                                 UIViewController *savedPresenter,
                                 id<UIDocumentPickerDelegate> real,
                                 NSString *message) {
    UIViewController *host = UPFindHostViewController(controller, savedPresenter);
    UPShowErrorAlertOnVC(host, message, ^{
        UPDeliverCancel(real, controller);
    });
}

static void UPRunWithLoadingCore(UIAlertController *loading,
                                 UPCancelToken *token,
                                 void (^presentBlock)(void (^onReady)(BOOL presented)),
                                 NSArray<NSURL *> *(^workBlock)(UPCancelToken *tok, NSError **outError),
                                 void (^doneBlock)(NSArray<NSURL *> *results, NSError *error, BOOL cancelled)) {
    __block UIBackgroundTaskIdentifier bgTask = UIBackgroundTaskInvalid;
    void (^endBgTask)(void) = ^{
        UIApplication *app = UPSharedApplication();
        if (app && bgTask != UIBackgroundTaskInvalid) {
            UIBackgroundTaskIdentifier toEnd = bgTask;
            bgTask = UIBackgroundTaskInvalid;
            [app endBackgroundTask:toEnd];
        }
    };

    presentBlock(^(BOOL presented) {
        UIApplication *app = UPSharedApplication();
        if (app) {
            bgTask = [app beginBackgroundTaskWithName:@"UnrestrictedPickerWork"
                                    expirationHandler:^{
                [token cancel];
                dispatch_async(dispatch_get_main_queue(), endBgTask);
            }];
        }

        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSError *err = nil;
            NSArray<NSURL *> *out = workBlock(token, &err);
            BOOL wasCancelled = token.cancelled || (err && err.code == -99);
            dispatch_async(dispatch_get_main_queue(), ^{
                endBgTask();
                if (presented && loading.presentingViewController && !loading.isBeingDismissed) {
                    [loading dismissViewControllerAnimated:YES completion:^{
                        doneBlock(out, err, wasCancelled);
                    }];
                } else if (loading.isBeingDismissed && loading.transitionCoordinator) {
                    [loading.transitionCoordinator animateAlongsideTransition:nil
                                                                   completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                        doneBlock(out, err, wasCancelled);
                    }];
                } else {
                    doneBlock(out, err, wasCancelled);
                }
            });
        });
    });
}

static UIAlertController *UPMakeLoadingAlert(NSString *message, UPCancelToken *token) {
    UIAlertController *loading = [UIAlertController alertControllerWithTitle:nil
                                                                     message:message
                                                              preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(loading);
    [loading addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                                style:UIAlertActionStyleCancel
                                              handler:^(UIAlertAction *action) {
        [token cancel];
    }]];
    return loading;
}

static void UPRunWithLoading(UIDocumentPickerViewController *controller,
                             UIViewController *savedPresenter,
                             NSString *message,
                             NSArray<NSURL *> *(^workBlock)(UPCancelToken *token, NSError **outError),
                             void (^doneBlock)(NSArray<NSURL *> *results, NSError *error, BOOL cancelled)) {
    UPCancelToken *token = [[UPCancelToken alloc] init];
    UIAlertController *loading = UPMakeLoadingAlert(message, token);
    UPRunWithLoadingCore(loading, token, ^(void (^onReady)(BOOL)) {
        UPPresentWhenReady(controller, savedPresenter, loading, ^{
            onReady(YES);
        }, ^{
            onReady(NO);
        }, 15);
    }, workBlock, doneBlock);
}

static void UPRunWithLoadingOnVC(UIViewController *presenterVC,
                                 NSString *message,
                                 NSArray<NSURL *> *(^workBlock)(UPCancelToken *token, NSError **outError),
                                 void (^doneBlock)(NSArray<NSURL *> *results, NSError *error, BOOL cancelled)) {
    UPCancelToken *token = [[UPCancelToken alloc] init];
    UIAlertController *loading = UPMakeLoadingAlert(message, token);
    UPRunWithLoadingCore(loading, token, ^(void (^onReady)(BOOL)) {
        UPPresentOnHostWhenReady(presenterVC, loading, YES, ^{
            onReady(YES);
        }, ^{
            onReady(NO);
        }, 10);
    }, workBlock, doneBlock);
}

static void UPPresentNavAttempt(UIDocumentPickerViewController *pickerController,
                                UIViewController *savedPresenter,
                                UINavigationController *nav,
                                void (^onFallback)(void),
                                int attemptsLeft) {
    if (attemptsLeft <= 0) {
        if (onFallback) onFallback();
        return;
    }
    UIViewController *host = UPFindHostViewController(pickerController, savedPresenter);
    if (!host || !host.viewIfLoaded || !host.viewIfLoaded.window ||
        (pickerController && pickerController.isBeingDismissed) ||
        (pickerController && host.presentedViewController == pickerController)) {
        id<UIViewControllerTransitionCoordinator> tc =
            (pickerController ? pickerController.transitionCoordinator : nil) ?: host.transitionCoordinator;
        if (tc) {
            [tc animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UPPresentNavAttempt(pickerController, savedPresenter, nav, onFallback, attemptsLeft - 1);
                });
            }];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentNavAttempt(pickerController, savedPresenter, nav, onFallback, attemptsLeft - 1);
        });
        return;
    }
    if (host.presentedViewController) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentNavAttempt(pickerController, savedPresenter, nav, onFallback, attemptsLeft - 1);
        });
        return;
    }
    [host presentViewController:nav animated:YES completion:nil];
}

// MARK: - Direct GitHub Files & Folders Uploader (Git Data API + Keychain + SHA-1 Integrity)

static NSString *UPGitBlobSHA1Hex(NSData *data) {
    if (!data) return nil;
    NSString *header = [NSString stringWithFormat:@"blob %lu", (unsigned long)data.length];
    NSData *headerData = [header dataUsingEncoding:NSUTF8StringEncoding];
    if (!headerData) return nil;

    CC_SHA1_CTX ctx;
    CC_SHA1_Init(&ctx);
    CC_SHA1_Update(&ctx, headerData.bytes, (CC_LONG)headerData.length);
    unsigned char zero = 0;
    CC_SHA1_Update(&ctx, &zero, 1);

    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger remaining = data.length;
    NSUInteger offset = 0;
    while (remaining > 0) {
        CC_LONG chunk = (CC_LONG)MIN(remaining, (NSUInteger)INT32_MAX);
        CC_SHA1_Update(&ctx, bytes + offset, chunk);
        offset += chunk;
        remaining -= chunk;
    }

    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1_Final(digest, &ctx);

    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA1_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA1_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *UPGitHubLoadToken(void) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kUPGitHubKeychainService,
        (__bridge id)kSecAttrAccount: kUPGitHubKeychainAccount,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecSuccess && result != NULL) {
        NSData *data = (__bridge_transfer NSData *)result;
        return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    }
    if (result != NULL) {
        CFRelease(result);
    }
    return nil;
}

static void UPGitHubDeleteToken(void) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kUPGitHubKeychainService,
        (__bridge id)kSecAttrAccount: kUPGitHubKeychainAccount,
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
}

static BOOL UPGitHubSaveToken(NSString *token) {
    if (token.length == 0) return NO;
    NSData *data = [token dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return NO;
    UPGitHubDeleteToken();
    NSDictionary *attrs = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kUPGitHubKeychainService,
        (__bridge id)kSecAttrAccount: kUPGitHubKeychainAccount,
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attrs, NULL);
    if (status != errSecSuccess) {
        UPLog(@"Keychain save failed OSStatus=%d", (int)status);
        return NO;
    }
    return YES;
}

static NSString *UPGitHubTrimSlashes(NSString *str) {
    if (!str) return @"";
    NSString *trimmed = [str stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while ([trimmed hasPrefix:@"/"]) {
        trimmed = [trimmed substringFromIndex:1];
    }
    while ([trimmed hasSuffix:@"/"]) {
        trimmed = [trimmed substringToIndex:trimmed.length - 1];
    }
    return trimmed;
}

static BOOL UPGitHubParseRepoInput(NSString *raw, NSString **outOwner, NSString **outRepo, NSString **outBranch) {
    NSString *s = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 0) return NO;
    if ([s containsString:@"github.com/"]) {
        NSRange range = [s rangeOfString:@"github.com/"];
        s = [s substringFromIndex:NSMaxRange(range)];
    }
    NSRange queryRange = [s rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"?#"]];
    if (queryRange.location != NSNotFound) {
        s = [s substringToIndex:queryRange.location];
    }
    s = UPGitHubTrimSlashes(s);

    NSArray<NSString *> *parts = [s componentsSeparatedByString:@"/"];
    NSMutableArray<NSString *> *clean = [NSMutableArray array];
    for (NSString *p in parts) {
        if (p.length > 0) [clean addObject:p];
    }
    if (clean.count < 2) return NO;

    NSString *owner = clean[0];
    NSString *repo = clean[1];
    if ([repo hasSuffix:@".git"] && repo.length > 4) {
        repo = [repo substringToIndex:repo.length - 4];
    }
    if (owner.length == 0 || repo.length == 0) return NO;

    if (outOwner) *outOwner = owner;
    if (outRepo) *outRepo = repo;
    if (outBranch && clean.count >= 4 && [clean[2] isEqualToString:@"tree"]) {
        // Preserve multi-segment branch names such as feature/ios16
        NSArray<NSString *> *branchParts = [clean subarrayWithRange:NSMakeRange(3, clean.count - 3)];
        *outBranch = [branchParts componentsJoinedByString:@"/"];
    }
    return YES;
}

static NSString *UPGitHubEncodePathSegments(NSString *path) {
    static NSCharacterSet *segmentAllowed = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSMutableCharacterSet *set = [[NSCharacterSet URLPathAllowedCharacterSet] mutableCopy];
        [set removeCharactersInString:@"/?#%"];
        segmentAllowed = [set copy];
    });
    NSArray<NSString *> *parts = [path componentsSeparatedByString:@"/"];
    NSMutableArray<NSString *> *encoded = [NSMutableArray arrayWithCapacity:parts.count];
    for (NSString *p in parts) {
        if (p.length == 0) continue;
        NSString *enc = [p stringByAddingPercentEncodingWithAllowedCharacters:segmentAllowed] ?: p;
        [encoded addObject:enc];
    }
    return [encoded componentsJoinedByString:@"/"];
}

@interface UPGitHubFileItem : NSObject
@property (nonatomic, strong) NSURL *fileURL;
@property (nonatomic, copy) NSString *relativePath;
@property (nonatomic, assign) unsigned long long fileSize;
@property (nonatomic, assign) BOOL isExecutable;
@property (nonatomic, assign) BOOL isHiddenDot;
@end

@implementation UPGitHubFileItem
@end

static BOOL UPGitHubAppendSingleFile(NSURL *fileURL,
                                     NSString *relPath,
                                     NSString *cleanPrefix,
                                     NSMutableDictionary<NSString *, UPGitHubFileItem *> *byPath,
                                     unsigned long long *ioTotalBytes,
                                     NSUInteger *ioSkipped,
                                     NSUInteger *ioHiddenCount,
                                     NSString **outOversizedFile) {
    if (!fileURL || relPath.length == 0) return YES;
    NSString *nfcRel = [UPGitHubTrimSlashes(relPath) precomposedStringWithCanonicalMapping];
    if (nfcRel.length == 0 || UPRelativePathContainsJunk(nfcRel, YES)) {
        if (ioSkipped) (*ioSkipped)++;
        return YES;
    }

    NSNumber *isSym = nil;
    [fileURL getResourceValue:&isSym forKey:NSURLIsSymbolicLinkKey error:nil];
    if (isSym.boolValue) {
        if (ioSkipped) (*ioSkipped)++;
        return YES;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = [fm attributesOfItemAtPath:fileURL.path error:nil];
    NSNumber *sz = nil;
    [fileURL getResourceValue:&sz forKey:NSURLFileSizeKey error:nil];
    unsigned long long fileBytes = sz ? sz.unsignedLongLongValue : [attrs[NSFileSize] unsignedLongLongValue];
    if (fileBytes > kUPGitHubMaxFileBytes) {
        if (outOversizedFile) {
            *outOversizedFile = [NSString stringWithFormat:@"%@ (%@)",
                nfcRel, [NSByteCountFormatter stringFromByteCount:(long long)fileBytes countStyle:NSByteCountFormatterCountStyleFile]];
        }
        return NO;
    }

    BOOL hasHiddenComponent = NO;
    for (NSString *comp in [nfcRel pathComponents]) {
        if (UPIsHiddenDotName(comp)) {
            hasHiddenComponent = YES;
            break;
        }
    }

    NSString *finalRel = cleanPrefix.length > 0
        ? [NSString stringWithFormat:@"%@/%@", cleanPrefix, nfcRel]
        : nfcRel;

    UPGitHubFileItem *existing = byPath[finalRel];
    if (existing) {
        if (ioTotalBytes && *ioTotalBytes >= existing.fileSize) {
            *ioTotalBytes -= existing.fileSize;
        }
        if (existing.isHiddenDot && ioHiddenCount && *ioHiddenCount > 0) {
            (*ioHiddenCount)--;
        }
    }

    NSUInteger perms = [attrs[NSFilePosixPermissions] unsignedIntegerValue];
    UPGitHubFileItem *item = [[UPGitHubFileItem alloc] init];
    item.fileURL = fileURL;
    item.relativePath = finalRel;
    item.fileSize = fileBytes;
    item.isExecutable = ((perms & 0111) != 0);
    item.isHiddenDot = hasHiddenComponent;

    byPath[finalRel] = item;
    if (ioTotalBytes) *ioTotalBytes += fileBytes;
    if (hasHiddenComponent && ioHiddenCount) (*ioHiddenCount)++;
    return YES;
}

static NSArray<UPGitHubFileItem *> *UPGitHubScanItems(NSArray<NSURL *> *inputURLs,
                                                      NSURL *commonBaseURL,
                                                      NSString *subPathPrefix,
                                                      UPCancelToken *token,
                                                      unsigned long long *outTotalBytes,
                                                      NSUInteger *outSkippedJunk,
                                                      NSUInteger *outHiddenCount,
                                                      NSString **outOversizedFile) {
    NSMutableDictionary<NSString *, UPGitHubFileItem *> *byPath = [NSMutableDictionary dictionary];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *cleanPrefix = [UPGitHubTrimSlashes(subPathPrefix) precomposedStringWithCanonicalMapping];
    unsigned long long totalBytes = 0;
    NSUInteger skipped = 0;
    NSUInteger hiddenCount = 0;

    BOOL singleFolderMode = (inputURLs.count == 1 && UPURLIsRealDirectory(inputURLs.firstObject));

    for (NSURL *inputURL in inputURLs) {
        if (token.cancelled) break;
        if (UPURLIsRealDirectory(inputURL)) {
            NSString *folderPrefix = singleFolderMode ? @"" : (inputURL.lastPathComponent ?: @"Folder");
            // options:0 guarantees hidden dotfiles & folders (.github/workflows/main.yml, .gitignore, etc.) are included.
            NSDirectoryEnumerator<NSURL *> *en =
                [fm enumeratorAtURL:inputURL
         includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsSymbolicLinkKey, NSURLFileSizeKey]
                            options:0
                       errorHandler:^BOOL(NSURL *url, NSError *error) {
                           UPLog(@"GitHub scan skipped %@: %@", url.path, error);
                           return YES;
                       }];

            for (NSURL *u in en) {
                if (token.cancelled) break;
                NSString *rel = UPRelativePath(inputURL, u);
                if (!rel || UPRelativePathContainsJunk(rel, YES)) {
                    NSNumber *isDir = nil;
                    [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
                    if (isDir.boolValue) [en skipDescendants];
                    skipped++;
                    continue;
                }
                NSNumber *isSym = nil;
                [u getResourceValue:&isSym forKey:NSURLIsSymbolicLinkKey error:nil];
                if (isSym.boolValue) {
                    skipped++;
                    continue;
                }
                NSNumber *isDir = nil;
                [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
                if (isDir.boolValue) {
                    continue;
                }
                NSString *combinedRel = folderPrefix.length > 0
                    ? [NSString stringWithFormat:@"%@/%@", folderPrefix, rel]
                    : rel;
                if (!UPGitHubAppendSingleFile(u, combinedRel, cleanPrefix, byPath, &totalBytes, &skipped, &hiddenCount, outOversizedFile)) {
                    return nil;
                }
            }
        } else {
            NSString *rel = nil;
            if (commonBaseURL) {
                rel = UPRelativePath(commonBaseURL, inputURL);
            }
            if (rel.length == 0) {
                rel = inputURL.lastPathComponent ?: @"file";
            }
            if (!UPGitHubAppendSingleFile(inputURL, rel, cleanPrefix, byPath, &totalBytes, &skipped, &hiddenCount, outOversizedFile)) {
                return nil;
            }
        }
    }

    NSMutableArray<UPGitHubFileItem *> *items = [NSMutableArray arrayWithArray:byPath.allValues];
    [items sortUsingComparator:^NSComparisonResult(UPGitHubFileItem *a, UPGitHubFileItem *b) {
        return [a.relativePath compare:b.relativePath];
    }];

    if (outTotalBytes) *outTotalBytes = totalBytes;
    if (outSkippedJunk) *outSkippedJunk = skipped;
    if (outHiddenCount) *outHiddenCount = hiddenCount;
    return items;
}

static NSData *UPReadFileDataSafely(NSURL *fileURL, NSError **outError) {
    __block NSData *data = nil;
    __block NSError *readErr = nil;
    NSError *coordErr = nil;

    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
    [coordinator coordinateReadingItemAtURL:fileURL
                                    options:0
                                      error:&coordErr
                                 byAccessor:^(NSURL *newURL) {
        NSError *err = nil;
        NSData *loaded = [NSData dataWithContentsOfURL:newURL options:NSDataReadingUncached error:&err];
        if (!loaded) {
            readErr = err;
            return;
        }
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:newURL.path error:nil];
        NSNumber *expectedSize = attrs[NSFileSize];
        if (expectedSize && loaded.length != expectedSize.unsignedLongLongValue) {
            readErr = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                          code:-29
                                      userInfo:@{NSLocalizedDescriptionKey: @"تعارض حجم الملف أثناء القراءة (قد يكون قيد التعديل أو غير مكتمل التنزيل)."}];
            return;
        }
        data = loaded;
    }];

    if (!data && !readErr) {
        NSError *directErr = nil;
        NSData *loaded = [NSData dataWithContentsOfURL:fileURL options:NSDataReadingUncached error:&directErr];
        if (loaded) {
            NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:fileURL.path error:nil];
            NSNumber *expectedSize = attrs[NSFileSize];
            if (!expectedSize || loaded.length == expectedSize.unsignedLongLongValue) {
                data = loaded;
            } else {
                directErr = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                code:-29
                                            userInfo:@{NSLocalizedDescriptionKey: @"تعارض حجم الملف أثناء القراءة المباشرة."}];
            }
        }
        if (!data && outError) {
            *outError = coordErr ?: directErr;
        }
    } else if (!data && outError) {
        *outError = readErr ?: coordErr;
    }
    return data;
}

static NSError *UPGitHubMakeAPIError(NSInteger httpStatus, NSDictionary *jsonBody, NSString *fallbackText) {
    NSString *ghMsg = [jsonBody isKindOfClass:[NSDictionary class]] && [jsonBody[@"message"] isKindOfClass:[NSString class]]
        ? jsonBody[@"message"]
        : (fallbackText.length > 0 ? fallbackText : @"خطأ غير متوقع من خادم GitHub.");
    NSMutableString *msg = [NSMutableString stringWithFormat:@"HTTP %ld: %@", (long)httpStatus, ghMsg];
    NSString *lower = ghMsg.lowercaseString;
    if ([lower containsString:@"workflow"]) {
        [msg appendString:@"\n\nتنبيه: توجد ملفات .github/workflows — فعّل صلاحية Workflows: Read and write (أو workflow في Classic Token)."];
    } else if (httpStatus == 401) {
        [msg appendString:@"\n\nتأكد من صحة الـ Token وأنه غير منتهي الصلاحية."];
    } else if (httpStatus == 403) {
        [msg appendString:@"\n\nتأكد من صلاحيات التوكن (Contents: Read and write و Workflows: Read and write) أو حد الطلبات."];
    } else if (httpStatus == 404) {
        [msg appendString:@"\n\nتحقق من اسم المستودع (owner/repo) واسم الفرع (مثل main) وصلاحية وصول التوكن للمستودع."];
    }
    return [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                               code:httpStatus
                           userInfo:@{NSLocalizedDescriptionKey: msg}];
}

static NSDictionary *UPGitHubRequestJSON(NSURLSession *session,
                                         NSString *method,
                                         NSString *endpointPath,
                                         NSString *token,
                                         NSDictionary *jsonBody,
                                         UPCancelToken *cancelToken,
                                         NSInteger *outHTTPStatus,
                                         NSError **outError) {
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"https://api.github.com%@", endpointPath]];
    if (!url) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                            code:-10
                                        userInfo:@{NSLocalizedDescriptionKey: @"رابط API غير صالح."}];
        }
        return nil;
    }

    NSData *bodyData = nil;
    if (jsonBody) {
        NSError *serErr = nil;
        bodyData = [NSJSONSerialization dataWithJSONObject:jsonBody options:0 error:&serErr];
        if (!bodyData) {
            if (outError) *outError = serErr;
            return nil;
        }
    }

    const int maxAttempts = 5;
    for (int attempt = 1; attempt <= maxAttempts; attempt++) {
        if (cancelToken.cancelled) {
            if (outError) *outError = UPCancelledError();
            return nil;
        }

        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
        req.HTTPMethod = method;
        req.timeoutInterval = 60.0;
        [req setValue:[NSString stringWithFormat:@"Bearer %@", token] forHTTPHeaderField:@"Authorization"];
        [req setValue:@"application/vnd.github+json" forHTTPHeaderField:@"Accept"];
        [req setValue:@"2022-11-28" forHTTPHeaderField:@"X-GitHub-Api-Version"];
        [req setValue:@"UnrestrictedPicker/4.1.1" forHTTPHeaderField:@"User-Agent"];
        if (bodyData) {
            [req setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
            req.HTTPBody = bodyData;
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSData *respData = nil;
        __block NSHTTPURLResponse *httpResp = nil;
        __block NSError *netErr = nil;

        NSURLSessionDataTask *task = [session dataTaskWithRequest:req
                                                completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            respData = data;
            if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                httpResp = (NSHTTPURLResponse *)response;
            }
            netErr = error;
            dispatch_semaphore_signal(sem);
        }];
        [cancelToken setActiveTask:task];
        [task resume];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        [cancelToken setActiveTask:nil];

        if (cancelToken.cancelled || (netErr && netErr.code == NSURLErrorCancelled)) {
            if (outError) *outError = UPCancelledError();
            return nil;
        }

        NSInteger status = httpResp ? httpResp.statusCode : 0;
        if (outHTTPStatus) *outHTTPStatus = status;

        id parsed = nil;
        if (respData.length > 0) {
            parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
        }
        NSDictionary *dict = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
        NSString *errMsgLower = ([dict[@"message"] isKindOfClass:[NSString class]] ? [dict[@"message"] lowercaseString] : @"");

        NSString *retryAfterStr = httpResp ? [httpResp valueForHTTPHeaderField:@"Retry-After"] : nil;
        NSString *rateRemStr = httpResp ? [httpResp valueForHTTPHeaderField:@"x-ratelimit-remaining"] : nil;
        NSString *rateResetStr = httpResp ? [httpResp valueForHTTPHeaderField:@"x-ratelimit-reset"] : nil;

        BOOL isRateLimit403 = (status == 403 && (retryAfterStr.length > 0 ||
                                                 [rateRemStr isEqualToString:@"0"] ||
                                                 [errMsgLower containsString:@"rate limit"] ||
                                                 [errMsgLower containsString:@"secondary rate"] ||
                                                 [errMsgLower containsString:@"abuse"]));
        BOOL transientStatus = (status == 429 || status == 502 || status == 503 || status == 504 || isRateLimit403);
        BOOL transientNet = (netErr && (netErr.code == NSURLErrorTimedOut || netErr.code == NSURLErrorNetworkConnectionLost));

        if ((transientStatus || transientNet) && attempt < maxAttempts) {
            NSTimeInterval delay = (NSTimeInterval)(attempt * 2.5);
            if (retryAfterStr.length > 0) {
                double headerDelay = [retryAfterStr doubleValue];
                if (headerDelay > 0.0) {
                    delay = MIN(headerDelay, 30.0);
                }
            } else if (rateResetStr.length > 0 && [rateRemStr isEqualToString:@"0"]) {
                double resetEpoch = [rateResetStr doubleValue];
                double waitSec = resetEpoch - [[NSDate date] timeIntervalSince1970] + 1.0;
                if (waitSec > 0.0 && waitSec <= 30.0) {
                    delay = waitSec;
                }
            }
            UPLog(@"GitHub API retry %d/%d after HTTP %ld / err=%@ (wait %.1fs)",
                  attempt, maxAttempts, (long)status, netErr.localizedDescription ?: @"none", delay);
            if (!UPSleepCancellable(delay, cancelToken)) {
                if (outError) *outError = UPCancelledError();
                return nil;
            }
            continue;
        }

        if (netErr) {
            if (outError) *outError = netErr;
            return nil;
        }

        if (status >= 200 && status < 300) {
            return dict ?: @{};
        }

        NSString *rawStr = respData.length > 0
            ? [[NSString alloc] initWithData:respData encoding:NSUTF8StringEncoding]
            : nil;
        if (outError) *outError = UPGitHubMakeAPIError(status, dict, rawStr);
        return nil;
    }
    return nil;
}

static NSString *UPGitHubUploadItemsAtomic(NSArray<NSURL *> *inputURLs,
                                           NSURL *commonBaseURL,
                                           NSString *owner,
                                           NSString *repo,
                                           NSString *branch,
                                           NSString *subPath,
                                           NSString *commitMessage,
                                           NSString *token,
                                           UPCancelToken *cancelToken,
                                           void (^progressBlock)(float progress, NSString *statusText),
                                           NSUInteger *outUploadedCount,
                                           NSError **outError) {
    void (^report)(float, NSString *) = ^(float p, NSString *txt) {
        if (!progressBlock) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            progressBlock(p, txt);
        });
    };

    report(0.02f, @"جاري فحص الملفات...");
    unsigned long long totalBytes = 0;
    NSUInteger skippedCount = 0;
    NSUInteger hiddenCount = 0;
    NSString *oversizedFile = nil;
    NSArray<UPGitHubFileItem *> *files =
        UPGitHubScanItems(inputURLs, commonBaseURL, subPath, cancelToken, &totalBytes, &skippedCount, &hiddenCount, &oversizedFile);

    if (cancelToken.cancelled) {
        if (outError) *outError = UPCancelledError();
        return nil;
    }
    if (oversizedFile) {
        if (outError) {
            NSString *msg = [NSString stringWithFormat:@"الملف %@ يتجاوز الحد الآمن (25 MB) للرفع عبر API. استخدم git في NewTerm للملفات الضخمة.", oversizedFile];
            *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                            code:-20
                                        userInfo:@{NSLocalizedDescriptionKey: msg}];
        }
        return nil;
    }
    if (files.count == 0) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                            code:-21
                                        userInfo:@{NSLocalizedDescriptionKey: @"لا توجد ملفات صالحة للرفع."}];
        }
        return nil;
    }

    NSString *encOwner = UPGitHubEncodePathSegments(owner);
    NSString *encRepo = UPGitHubEncodePathSegments(repo);
    NSString *encBranch = UPGitHubEncodePathSegments(branch);
    NSString *repoBase = [NSString stringWithFormat:@"/repos/%@/%@", encOwner, encRepo];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.HTTPMaximumConnectionsPerHost = 2;
    cfg.timeoutIntervalForRequest = 60.0;
    cfg.timeoutIntervalForResource = 300.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    NSString *finalCommitSHA = nil;
    NSUInteger bootstrappedIndex = NSNotFound;

    @try {
        report(0.06f, [NSString stringWithFormat:@"الاتصال بالمستودع %@/%@ (%@)...", owner, repo, branch]);

        NSInteger refStatus = 0;
        NSError *refErr = nil;
        NSString *refPath = [NSString stringWithFormat:@"%@/git/ref/heads/%@", repoBase, encBranch];
        NSDictionary *refJSON = UPGitHubRequestJSON(session, @"GET", refPath, token, nil, cancelToken, &refStatus, &refErr);

        NSString *parentCommitSHA = nil;
        NSString *baseTreeSHA = nil;
        BOOL treatAsEmptyRepo = (refStatus == 409);

        if (!refJSON && refStatus == 404) {
            NSInteger repoStatus = 0;
            NSError *repoMetaErr = nil;
            NSDictionary *repoMeta = UPGitHubRequestJSON(session, @"GET", repoBase, token, nil, cancelToken, &repoStatus, &repoMetaErr);
            if (repoMeta && repoStatus == 200) {
                NSNumber *repoSize = [repoMeta[@"size"] isKindOfClass:[NSNumber class]] ? repoMeta[@"size"] : nil;
                NSString *defBranch = [repoMeta[@"default_branch"] isKindOfClass:[NSString class]] ? repoMeta[@"default_branch"] : nil;
                if (repoSize && repoSize.unsignedLongLongValue == 0) {
                    treatAsEmptyRepo = YES;
                } else if (defBranch.length > 0 && ![defBranch isEqualToString:branch]) {
                    if (outError) {
                        NSString *msg = [NSString stringWithFormat:@"الفرع '%@' غير موجود في المستودع %@/%@.\nالفرع الافتراضي الحالي هو: %@",
                                         branch, owner, repo, defBranch];
                        *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                        code:404
                                                    userInfo:@{NSLocalizedDescriptionKey: msg}];
                    }
                    return nil;
                }
            }
        }

        if (refJSON) {
            NSDictionary *obj = [refJSON[@"object"] isKindOfClass:[NSDictionary class]] ? refJSON[@"object"] : nil;
            parentCommitSHA = [obj[@"sha"] isKindOfClass:[NSString class]] ? obj[@"sha"] : nil;
        } else if (treatAsEmptyRepo) {
            NSUInteger pickIdx = 0;
            for (NSUInteger i = 0; i < files.count; i++) {
                if (![files[i].relativePath hasPrefix:@".github/workflows/"]) {
                    pickIdx = i;
                    break;
                }
            }
            UPGitHubFileItem *firstItem = files[pickIdx];
            report(0.10f, [NSString stringWithFormat:@"المستودع فارغ — تهيئة الفرع بالملف: %@", firstItem.relativePath]);

            __block NSString *firstBase64 = nil;
            __block NSString *firstExpectedSHA = nil;
            __block NSError *readErr = nil;
            @autoreleasepool {
                NSData *raw = UPReadFileDataSafely(firstItem.fileURL, &readErr);
                if (raw) {
                    firstExpectedSHA = UPGitBlobSHA1Hex(raw);
                    firstBase64 = [raw base64EncodedStringWithOptions:0];
                }
            }
            if (!firstBase64) {
                if (outError) {
                    *outError = readErr ?: [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                               code:-22
                                                           userInfo:@{NSLocalizedDescriptionKey: @"تعذّرت قراءة الملف الأول لتهيئة المستودع."}];
                }
                return nil;
            }

            NSString *initPath = [NSString stringWithFormat:@"%@/contents/%@", repoBase, UPGitHubEncodePathSegments(firstItem.relativePath)];
            NSDictionary *initBody = @{
                @"message": commitMessage,
                @"content": firstBase64,
                @"branch": branch,
            };
            NSError *initErr = nil;
            NSDictionary *initResp = UPGitHubRequestJSON(session, @"PUT", initPath, token, initBody, cancelToken, NULL, &initErr);
            if (!initResp) {
                if (outError) *outError = initErr;
                return nil;
            }

            NSDictionary *contentObj = [initResp[@"content"] isKindOfClass:[NSDictionary class]] ? initResp[@"content"] : nil;
            NSString *remoteContentSHA = [contentObj[@"sha"] isKindOfClass:[NSString class]] ? contentObj[@"sha"] : nil;
            if (firstExpectedSHA.length > 0 && remoteContentSHA.length > 0 &&
                ![remoteContentSHA.lowercaseString isEqualToString:firstExpectedSHA]) {
                if (outError) {
                    *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                    code:-30
                                                userInfo:@{NSLocalizedDescriptionKey: @"فشل التحقق من سلامة الملف الأول بعد الرفع (عدم تطابق SHA-1)."}];
                }
                return nil;
            }

            NSDictionary *commitObj = [initResp[@"commit"] isKindOfClass:[NSDictionary class]] ? initResp[@"commit"] : nil;
            parentCommitSHA = [commitObj[@"sha"] isKindOfClass:[NSString class]] ? commitObj[@"sha"] : nil;
            NSDictionary *initTreeObj = [commitObj[@"tree"] isKindOfClass:[NSDictionary class]] ? commitObj[@"tree"] : nil;
            if ([initTreeObj[@"sha"] isKindOfClass:[NSString class]]) {
                baseTreeSHA = initTreeObj[@"sha"];
            }

            if (!firstItem.isExecutable) {
                bootstrappedIndex = pickIdx;
                if (files.count == 1) {
                    if (outUploadedCount) *outUploadedCount = 1;
                    report(1.0f, @"تم الرفع بنجاح!");
                    return parentCommitSHA ?: @"ok";
                }
            }
        } else {
            if (outError) *outError = refErr;
            return nil;
        }

        if (parentCommitSHA.length == 0) {
            if (outError) {
                *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                code:-23
                                            userInfo:@{NSLocalizedDescriptionKey: @"تعذّر قراءة آخر Commit في الفرع المختار."}];
            }
            return nil;
        }

        if (baseTreeSHA.length == 0) {
            NSString *commitEndpoint = [NSString stringWithFormat:@"%@/git/commits/%@", repoBase, parentCommitSHA];
            NSError *commitErr = nil;
            NSDictionary *parentCommitJSON = UPGitHubRequestJSON(session, @"GET", commitEndpoint, token, nil, cancelToken, NULL, &commitErr);
            if (!parentCommitJSON) {
                if (outError) *outError = commitErr;
                return nil;
            }
            NSDictionary *baseTreeDict = [parentCommitJSON[@"tree"] isKindOfClass:[NSDictionary class]] ? parentCommitJSON[@"tree"] : nil;
            baseTreeSHA = [baseTreeDict[@"sha"] isKindOfClass:[NSString class]] ? baseTreeDict[@"sha"] : nil;
        }

        if (baseTreeSHA.length == 0) {
            if (outError) {
                *outError = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                code:-24
                                            userInfo:@{NSLocalizedDescriptionKey: @"تعذّر قراءة شجرة الملفات الأساسية للمستودع."}];
            }
            return nil;
        }

        NSMutableArray<NSDictionary *> *treeEntries = [NSMutableArray arrayWithCapacity:files.count];
        NSString *blobsEndpoint = [NSString stringWithFormat:@"%@/git/blobs", repoBase];
        NSUInteger uploadedSoFar = (bootstrappedIndex != NSNotFound) ? 1 : 0;

        for (NSUInteger i = 0; i < files.count; i++) {
            if (i == bootstrappedIndex) continue;
            if (cancelToken.cancelled) {
                if (outError) *outError = UPCancelledError();
                return nil;
            }

            UPGitHubFileItem *item = files[i];
            uploadedSoFar++;
            float frac = 0.12f + (0.76f * ((float)uploadedSoFar / (float)files.count));
            report(frac, [NSString stringWithFormat:@"رفع (%lu / %lu): %@",
                          (unsigned long)uploadedSoFar, (unsigned long)files.count, item.relativePath]);

            __block NSString *blobSHA = nil;
            __block NSError *blobErr = nil;
            @autoreleasepool {
                NSError *readErr = nil;
                NSData *raw = UPReadFileDataSafely(item.fileURL, &readErr);
                if (!raw) {
                    NSString *msg = [NSString stringWithFormat:@"تعذّرت قراءة الملف %@: %@",
                                     item.relativePath, readErr.localizedDescription ?: @"خطأ قراءة"];
                    blobErr = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                  code:-25
                                              userInfo:@{NSLocalizedDescriptionKey: msg}];
                } else {
                    NSString *expectedSHA = UPGitBlobSHA1Hex(raw);
                    NSString *b64 = [raw base64EncodedStringWithOptions:0];
                    NSDictionary *blobBody = @{
                        @"content": b64 ?: @"",
                        @"encoding": @"base64",
                    };
                    NSDictionary *blobResp = UPGitHubRequestJSON(session, @"POST", blobsEndpoint, token, blobBody, cancelToken, NULL, &blobErr);
                    if (blobResp && [blobResp[@"sha"] isKindOfClass:[NSString class]]) {
                        NSString *returnedSHA = blobResp[@"sha"];
                        if (expectedSHA.length > 0 && ![returnedSHA.lowercaseString isEqualToString:expectedSHA]) {
                            NSString *msg = [NSString stringWithFormat:@"تم رفض الملف %@ لأن بصمة SHA-1 على GitHub لم تطابق الملف الأصلي (حماية من التلف).", item.relativePath];
                            blobErr = [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                          code:-30
                                                      userInfo:@{NSLocalizedDescriptionKey: msg}];
                        } else {
                            blobSHA = returnedSHA;
                        }
                    }
                }
            }

            if (blobSHA.length == 0) {
                if (outError) {
                    *outError = blobErr ?: [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                               code:-26
                                                           userInfo:@{NSLocalizedDescriptionKey: @"فشل رفع أحد الملفات إلى GitHub."}];
                }
                return nil;
            }

            [treeEntries addObject:@{
                @"path": item.relativePath,
                @"mode": item.isExecutable ? @"100755" : @"100644",
                @"type": @"blob",
                @"sha": blobSHA,
            }];

            // Gentle pacing on large multi-file batches to reduce GitHub secondary rate-limit triggers
            if (files.count >= 40 && (uploadedSoFar % 25 == 0)) {
                if (!UPSleepCancellable(0.35, cancelToken)) {
                    if (outError) *outError = UPCancelledError();
                    return nil;
                }
            }
        }

        report(0.91f, @"بناء شجرة الملفات الكاملة...");
        NSString *treesEndpoint = [NSString stringWithFormat:@"%@/git/trees", repoBase];
        NSString *currentTreeSHA = baseTreeSHA;
        const NSUInteger chunkSize = 300;
        for (NSUInteger start = 0; start < treeEntries.count; start += chunkSize) {
            if (cancelToken.cancelled) {
                if (outError) *outError = UPCancelledError();
                return nil;
            }
            NSUInteger len = MIN(chunkSize, treeEntries.count - start);
            NSArray<NSDictionary *> *chunk = [treeEntries subarrayWithRange:NSMakeRange(start, len)];
            NSDictionary *treeBody = @{
                @"base_tree": currentTreeSHA,
                @"tree": chunk,
            };
            NSError *treeErr = nil;
            NSDictionary *treeResp = UPGitHubRequestJSON(session, @"POST", treesEndpoint, token, treeBody, cancelToken, NULL, &treeErr);
            if (!treeResp || ![treeResp[@"sha"] isKindOfClass:[NSString class]]) {
                if (outError) {
                    *outError = treeErr ?: [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                               code:-27
                                                           userInfo:@{NSLocalizedDescriptionKey: @"فشل إنشاء شجرة الملفات في GitHub."}];
                }
                return nil;
            }
            currentTreeSHA = treeResp[@"sha"];
        }
        NSString *newTreeSHA = currentTreeSHA;

        report(0.95f, @"إنشاء الـ Commit...");
        NSString *newCommitEndpoint = [NSString stringWithFormat:@"%@/git/commits", repoBase];
        NSDictionary *commitBody = @{
            @"message": commitMessage,
            @"tree": newTreeSHA,
            @"parents": @[parentCommitSHA],
        };
        NSError *newCommitErr = nil;
        NSDictionary *newCommitResp = UPGitHubRequestJSON(session, @"POST", newCommitEndpoint, token, commitBody, cancelToken, NULL, &newCommitErr);
        if (!newCommitResp || ![newCommitResp[@"sha"] isKindOfClass:[NSString class]]) {
            if (outError) {
                *outError = newCommitErr ?: [NSError errorWithDomain:@"UnrestrictedPicker.GitHub"
                                                                code:-28
                                                            userInfo:@{NSLocalizedDescriptionKey: @"فشل إنشاء الـ Commit في GitHub."}];
            }
            return nil;
        }
        finalCommitSHA = newCommitResp[@"sha"];

        report(0.98f, [NSString stringWithFormat:@"تحديث الفرع %@...", branch]);
        NSString *updateRefEndpoint = [NSString stringWithFormat:@"%@/git/refs/heads/%@", repoBase, encBranch];
        NSDictionary *refPatchBody = @{
            @"sha": finalCommitSHA,
            @"force": @NO,
        };
        NSError *patchErr = nil;
        NSDictionary *patchResp = UPGitHubRequestJSON(session, @"PATCH", updateRefEndpoint, token, refPatchBody, cancelToken, NULL, &patchErr);
        if (!patchResp) {
            if (outError) *outError = patchErr;
            return nil;
        }

        if (outUploadedCount) *outUploadedCount = files.count;
        UPLog(@"GitHub upload succeeded: %@/%@@%@ files=%lu hidden=%lu skipped=%lu bytes=%llu commit=%@",
              owner, repo, branch, (unsigned long)files.count, (unsigned long)hiddenCount, (unsigned long)skippedCount, totalBytes, finalCommitSHA);
        report(1.0f, @"تم الرفع بالكامل بنجاح!");
        return finalCommitSHA;
    } @finally {
        [session finishTasksAndInvalidate];
    }
}

// MARK: - NSItemProvider Resolution for Files App / Share Sheet

static NSString *UPPreferredProviderType(NSItemProvider *provider) {
    if ([provider hasItemConformingToTypeIdentifier:UTTypeFolder.identifier]) {
        return UTTypeFolder.identifier;
    }
    if ([provider hasItemConformingToTypeIdentifier:UTTypeDirectory.identifier]) {
        return UTTypeDirectory.identifier;
    }
    if ([provider hasItemConformingToTypeIdentifier:UTTypeFileURL.identifier]) {
        return UTTypeFileURL.identifier;
    }
    if ([provider hasItemConformingToTypeIdentifier:UTTypeData.identifier]) {
        return UTTypeData.identifier;
    }
    if ([provider hasItemConformingToTypeIdentifier:UTTypeItem.identifier]) {
        return UTTypeItem.identifier;
    }
    return provider.registeredTypeIdentifiers.firstObject;
}

static NSURL *UPResolveSingleItemProviderSync(NSItemProvider *provider,
                                              NSURL *stageDir,
                                              NSUInteger index,
                                              UPScopeGuard *scopeGuard) {
    NSString *typeID = UPPreferredProviderType(provider);
    if (typeID.length == 0) {
        UPLog(@"ItemProvider[%lu] has no type identifier (registered=%@)",
              (unsigned long)index, provider.registeredTypeIdentifiers);
        return nil;
    }

    __block NSURL *resolvedURL = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    NSFileManager *fm = [NSFileManager defaultManager];
    NSURL *slotDir = [stageDir URLByAppendingPathComponent:[NSString stringWithFormat:@"p%lu", (unsigned long)index] isDirectory:YES];

    [provider loadInPlaceFileRepresentationForTypeIdentifier:typeID
                                           completionHandler:^(NSURL * _Nullable url, BOOL isInPlace, NSError * _Nullable error) {
        if (error) {
            UPLog(@"ItemProvider[%lu] inPlace error (%@): %@", (unsigned long)index, typeID, error);
        }
        if (url && url.isFileURL) {
            if (isInPlace) {
                if ([url startAccessingSecurityScopedResource]) {
                    [scopeGuard addStartedScope:url];
                }
                resolvedURL = url;
            } else {
                NSError *dirErr = nil;
                [fm createDirectoryAtURL:slotDir withIntermediateDirectories:YES attributes:nil error:&dirErr];
                if (dirErr) UPLog(@"ItemProvider[%lu] mkdir error: %@", (unsigned long)index, dirErr);
                NSString *name = url.lastPathComponent.length > 0 ? url.lastPathComponent : (provider.suggestedName ?: @"file");
                NSURL *dest = [slotDir URLByAppendingPathComponent:name];
                [fm removeItemAtURL:dest error:nil];
                NSError *copyErr = nil;
                if ([fm copyItemAtURL:url toURL:dest error:&copyErr]) {
                    resolvedURL = dest;
                } else {
                    UPLog(@"ItemProvider[%lu] inPlace copy error (%@ -> %@): %@",
                          (unsigned long)index, url.path, dest.path, copyErr);
                }
            }
        }
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25.0 * NSEC_PER_SEC))) != 0) {
        UPLog(@"ItemProvider[%lu] inPlace timeout (%@)", (unsigned long)index, typeID);
    }

    if (resolvedURL) return resolvedURL;

    dispatch_semaphore_t sem2 = dispatch_semaphore_create(0);
    [provider loadFileRepresentationForTypeIdentifier:typeID
                                    completionHandler:^(NSURL * _Nullable url, NSError * _Nullable error) {
        if (error) {
            UPLog(@"ItemProvider[%lu] loadFile error (%@): %@", (unsigned long)index, typeID, error);
        }
        if (url && url.isFileURL) {
            NSError *dirErr = nil;
            [fm createDirectoryAtURL:slotDir withIntermediateDirectories:YES attributes:nil error:&dirErr];
            if (dirErr) UPLog(@"ItemProvider[%lu] mkdir2 error: %@", (unsigned long)index, dirErr);
            NSString *name = url.lastPathComponent.length > 0 ? url.lastPathComponent : (provider.suggestedName ?: @"file");
            NSURL *dest = [slotDir URLByAppendingPathComponent:name];
            [fm removeItemAtURL:dest error:nil];
            NSError *copyErr = nil;
            if ([fm copyItemAtURL:url toURL:dest error:&copyErr]) {
                resolvedURL = dest;
            } else {
                UPLog(@"ItemProvider[%lu] loadFile copy error (%@ -> %@): %@",
                      (unsigned long)index, url.path, dest.path, copyErr);
            }
        }
        dispatch_semaphore_signal(sem2);
    }];
    if (dispatch_semaphore_wait(sem2, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25.0 * NSEC_PER_SEC))) != 0) {
        UPLog(@"ItemProvider[%lu] loadFile timeout (%@)", (unsigned long)index, typeID);
    }

    return resolvedURL;
}

// MARK: - GitHub Upload View Controller (Files + Folders + Share Sheet)

@interface UPGitHubUploadViewController : UIViewController <UITextFieldDelegate, UIAdaptivePresentationControllerDelegate>
@property (nonatomic, strong) NSMutableArray<NSURL *> *itemURLs;
@property (nonatomic, copy) NSArray<NSItemProvider *> *itemProviders;
@property (nonatomic, strong) NSURL *commonBaseURL;
@property (nonatomic, strong) UPScopeGuard *scopeGuard;
@property (nonatomic, copy) void (^onFinish)(BOOL uploaded);
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UILabel *targetTitleLabel;
@property (nonatomic, strong) UILabel *folderSummaryLabel;
@property (nonatomic, strong) UITextField *repoField;
@property (nonatomic, strong) UITextField *branchField;
@property (nonatomic, strong) UITextField *subpathField;
@property (nonatomic, strong) UITextField *commitField;
@property (nonatomic, strong) UITextField *tokenField;
@property (nonatomic, strong) UISwitch *saveTokenSwitch;
@property (nonatomic, strong) UIButton *clearTokenButton;
@property (nonatomic, strong) UIProgressView *progressView;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIButton *uploadButton;
@property (nonatomic, strong) UPCancelToken *cancelToken;
@property (nonatomic, assign) BOOL isPreparing;
@property (nonatomic, assign) BOOL isUploading;
@property (nonatomic, assign) BOOL finished;
- (instancetype)initWithItemURLs:(NSArray<NSURL *> *)itemURLs
                   itemProviders:(NSArray<NSItemProvider *> *)itemProviders
                         baseURL:(NSURL *)commonBaseURL
                      scopeGuard:(UPScopeGuard *)scopeGuard
                        onFinish:(void (^)(BOOL uploaded))onFinish;
@end

@implementation UPGitHubUploadViewController

- (instancetype)initWithItemURLs:(NSArray<NSURL *> *)itemURLs
                   itemProviders:(NSArray<NSItemProvider *> *)itemProviders
                         baseURL:(NSURL *)commonBaseURL
                      scopeGuard:(UPScopeGuard *)scopeGuard
                        onFinish:(void (^)(BOOL uploaded))onFinish {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _itemURLs = [NSMutableArray arrayWithArray:(itemURLs ?: @[])];
        _itemProviders = [itemProviders copy] ?: @[];
        _commonBaseURL = commonBaseURL;
        _scopeGuard = scopeGuard ?: [[UPScopeGuard alloc] initWithStartedScopes:@[]];
        _onFinish = [onFinish copy];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (NSString *)displayTargetTitle {
    if (self.itemURLs.count == 1) {
        NSURL *u = self.itemURLs.firstObject;
        NSString *name = u.lastPathComponent.length > 0 ? u.lastPathComponent : @"عنصر";
        return UPURLIsRealDirectory(u)
            ? [NSString stringWithFormat:@"المجلد: %@", name]
            : [NSString stringWithFormat:@"الملف: %@", name];
    }
    if (self.itemURLs.count > 1) {
        return [NSString stringWithFormat:@"العناصر المختارة: %lu ملف/مجلد", (unsigned long)self.itemURLs.count];
    }
    if (self.itemProviders.count > 0) {
        return [NSString stringWithFormat:@"عناصر من المشاركة: %lu", (unsigned long)self.itemProviders.count];
    }
    return @"رفع إلى GitHub";
}

- (NSString *)defaultCommitMessage {
    if (self.itemURLs.count == 1) {
        NSString *name = self.itemURLs.firstObject.lastPathComponent ?: @"files";
        return [NSString stringWithFormat:@"Upload %@ via UnrestrictedPicker", name];
    }
    if (self.itemURLs.count > 1) {
        return [NSString stringWithFormat:@"Upload %lu items via UnrestrictedPicker", (unsigned long)self.itemURLs.count];
    }
    return @"Upload files via UnrestrictedPicker";
}

- (UITextField *)makeInputFieldWithPlaceholder:(NSString *)placeholder secure:(BOOL)secure {
    UITextField *tf = [[UITextField alloc] init];
    tf.placeholder = placeholder;
    tf.borderStyle = UITextBorderStyleRoundedRect;
    tf.font = [UIFont systemFontOfSize:15.0];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.spellCheckingType = UITextSpellCheckingTypeNo;
    tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    tf.secureTextEntry = secure;
    tf.returnKeyType = UIReturnKeyDone;
    tf.delegate = self;
    [tf.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return tf;
}

- (UILabel *)makeFieldTitle:(NSString *)text {
    UILabel *lbl = [[UILabel alloc] init];
    lbl.text = text;
    lbl.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightSemibold];
    lbl.textColor = [UIColor secondaryLabelColor];
    return lbl;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"رفع إلى GitHub API";
    self.view.backgroundColor = [UIColor systemGroupedBackgroundColor];

    self.navigationItem.leftBarButtonItem =
        [[UIBarButtonItem alloc] initWithTitle:@"إغلاق"
                                         style:UIBarButtonItemStylePlain
                                        target:self
                                        action:@selector(closeTapped)];

    self.scrollView = [[UIScrollView alloc] init];
    self.scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    self.scrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeInteractive;
    [self.view addSubview:self.scrollView];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.scrollView addGestureRecognizer:tap];

    UIStackView *stack = [[UIStackView alloc] init];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10.0;
    [self.scrollView addSubview:stack];

    UIView *card = [[UIView alloc] init];
    card.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
    card.layer.cornerRadius = 12.0;

    UIStackView *cardStack = [[UIStackView alloc] init];
    cardStack.translatesAutoresizingMaskIntoConstraints = NO;
    cardStack.axis = UILayoutConstraintAxisVertical;
    cardStack.spacing = 4.0;

    self.targetTitleLabel = [[UILabel alloc] init];
    self.targetTitleLabel.text = [self displayTargetTitle];
    self.targetTitleLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightBold];
    self.targetTitleLabel.textColor = [UIColor labelColor];
    self.targetTitleLabel.numberOfLines = 0;

    self.folderSummaryLabel = [[UILabel alloc] init];
    self.folderSummaryLabel.text = @"جاري تجهيز وفحص الملفات...";
    self.folderSummaryLabel.font = [UIFont systemFontOfSize:13.0];
    self.folderSummaryLabel.textColor = [UIColor secondaryLabelColor];
    self.folderSummaryLabel.numberOfLines = 0;

    [cardStack addArrangedSubview:self.targetTitleLabel];
    [cardStack addArrangedSubview:self.folderSummaryLabel];
    [card addSubview:cardStack];
    [NSLayoutConstraint activateConstraints:@[
        [cardStack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12.0],
        [cardStack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12.0],
        [cardStack.topAnchor constraintEqualToAnchor:card.topAnchor constant:10.0],
        [cardStack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-10.0],
    ]];
    [stack addArrangedSubview:card];

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];

    UIStackView *repoHeader = [[UIStackView alloc] init];
    repoHeader.axis = UILayoutConstraintAxisHorizontal;
    repoHeader.alignment = UIStackViewAlignmentCenter;
    repoHeader.spacing = 8.0;
    [repoHeader addArrangedSubview:[self makeFieldTitle:@"المستودع (owner/repo أو رابط GitHub)"]];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [pasteBtn setTitle:@"لصق رابط" forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold];
    [pasteBtn setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [pasteBtn addTarget:self action:@selector(pasteRepoTapped) forControlEvents:UIControlEventTouchUpInside];
    [repoHeader addArrangedSubview:pasteBtn];
    [stack addArrangedSubview:repoHeader];

    self.repoField = [self makeInputFieldWithPlaceholder:@"username/repo أو https://github.com/user/repo" secure:NO];
    self.repoField.text = [ud stringForKey:kUPGitHubLastRepoKey] ?: @"";
    [stack addArrangedSubview:self.repoField];

    [stack addArrangedSubview:[self makeFieldTitle:@"الفرع (Branch)"]];
    self.branchField = [self makeInputFieldWithPlaceholder:@"main" secure:NO];
    NSString *savedBranch = [ud stringForKey:kUPGitHubLastBranchKey];
    self.branchField.text = (savedBranch.length > 0) ? savedBranch : @"main";
    [stack addArrangedSubview:self.branchField];

    [stack addArrangedSubview:[self makeFieldTitle:@"مسار فرعي داخل المستودع (اختياري — اتركه فارغاً للجذر)"]];
    self.subpathField = [self makeInputFieldWithPlaceholder:@"مثال: src أو .github/workflows (أو فارغ للجذر)" secure:NO];
    self.subpathField.text = [ud stringForKey:kUPGitHubLastSubpathKey] ?: @"";
    [stack addArrangedSubview:self.subpathField];

    [stack addArrangedSubview:[self makeFieldTitle:@"رسالة التعديل (Commit Message)"]];
    self.commitField = [self makeInputFieldWithPlaceholder:@"Upload files via UnrestrictedPicker" secure:NO];
    self.commitField.text = [self defaultCommitMessage];
    [stack addArrangedSubview:self.commitField];

    [stack addArrangedSubview:[self makeFieldTitle:@"GitHub Token (فعّل صلاحية Contents + Workflows)"]];
    self.tokenField = [self makeInputFieldWithPlaceholder:@"ghp_... أو github_pat_..." secure:YES];
    NSString *savedToken = UPGitHubLoadToken();
    if (savedToken.length > 0) {
        self.tokenField.text = savedToken;
    }
    [stack addArrangedSubview:self.tokenField];

    UIStackView *tokenRow = [[UIStackView alloc] init];
    tokenRow.axis = UILayoutConstraintAxisHorizontal;
    tokenRow.alignment = UIStackViewAlignmentCenter;
    tokenRow.spacing = 8.0;

    UILabel *saveLbl = [[UILabel alloc] init];
    saveLbl.text = @"حفظ التوكن بأمان (Keychain)";
    saveLbl.font = [UIFont systemFontOfSize:13.5];
    saveLbl.textColor = [UIColor labelColor];

    self.saveTokenSwitch = [[UISwitch alloc] init];
    self.saveTokenSwitch.on = YES;

    self.clearTokenButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.clearTokenButton setTitle:@"مسح التوكن" forState:UIControlStateNormal];
    [self.clearTokenButton setTitleColor:[UIColor systemRedColor] forState:UIControlStateNormal];
    self.clearTokenButton.titleLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightSemibold];
    [self.clearTokenButton addTarget:self action:@selector(clearTokenTapped) forControlEvents:UIControlEventTouchUpInside];

    [tokenRow addArrangedSubview:self.saveTokenSwitch];
    [tokenRow addArrangedSubview:saveLbl];
    [tokenRow addArrangedSubview:self.clearTokenButton];
    [stack addArrangedSubview:tokenRow];

    self.progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.progressView.progress = 0.0f;
    self.progressView.hidden = YES;
    [stack addArrangedSubview:self.progressView];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont systemFontOfSize:13.0];
    self.statusLabel.textColor = [UIColor secondaryLabelColor];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.text = @"يرفع الملفات أو المجلدات الكاملة والملفات المخفية (.github/workflows) مع تحقق SHA-1 في Commit واحد.";
    [stack addArrangedSubview:self.statusLabel];

    self.uploadButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.uploadButton setTitle:@"بدء الرفع إلى GitHub" forState:UIControlStateNormal];
    [self.uploadButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.uploadButton.backgroundColor = [UIColor systemBlueColor];
    self.uploadButton.titleLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightBold];
    self.uploadButton.layer.cornerRadius = 12.0;
    [self.uploadButton.heightAnchor constraintEqualToConstant:48.0].active = YES;
    [self.uploadButton addTarget:self action:@selector(uploadOrCancelTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:self.uploadButton];

    [NSLayoutConstraint activateConstraints:@[
        [self.scrollView.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [self.scrollView.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [self.scrollView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [self.scrollView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.leadingAnchor constant:16.0],
        [stack.trailingAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.trailingAnchor constant:-16.0],
        [stack.topAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.topAnchor constant:14.0],
        [stack.bottomAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.bottomAnchor constant:-28.0],
        [stack.widthAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.widthAnchor constant:-32.0],
    ]];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(keyboardWillChange:)
                                                 name:UIKeyboardWillChangeFrameNotification
                                               object:nil];

    [self prepareAndScanItemsAsync];
}

- (void)keyboardWillChange:(NSNotification *)note {
    CGRect endFrame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect localFrame = [self.view convertRect:endFrame fromView:nil];
    CGFloat overlap = MAX(0.0, CGRectGetMaxY(self.view.bounds) - CGRectGetMinY(localFrame));
    UIEdgeInsets insets = self.scrollView.contentInset;
    insets.bottom = overlap + 16.0;
    self.scrollView.contentInset = insets;
    self.scrollView.verticalScrollIndicatorInsets = insets;
}

- (void)dismissKeyboard {
    [self.view endEditing:YES];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

- (void)pasteRepoTapped {
    NSString *clip = [UIPasteboard generalPasteboard].string;
    if (clip.length == 0) return;
    NSString *owner = nil;
    NSString *repo = nil;
    NSString *branch = nil;
    if (UPGitHubParseRepoInput(clip, &owner, &repo, &branch)) {
        self.repoField.text = [NSString stringWithFormat:@"%@/%@", owner, repo];
        if (branch.length > 0) {
            self.branchField.text = branch;
        }
    } else {
        self.repoField.text = [clip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
}

- (void)prepareAndScanItemsAsync {
    self.isPreparing = YES;
    self.uploadButton.enabled = NO;
    self.uploadButton.alpha = 0.6;

    NSArray<NSURL *> *initialURLs = [self.itemURLs copy];
    NSArray<NSItemProvider *> *providers = [self.itemProviders copy];
    NSURL *baseURL = self.commonBaseURL;
    UPScopeGuard *guard = self.scopeGuard;
    __weak typeof(self) weakSelf = self;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSURL *> *resolved = [NSMutableArray arrayWithArray:initialURLs];
        if (providers.count > 0) {
            NSError *dirErr = nil;
            NSURL *stageDir = UPMakeBatchDirectory(&dirErr);
            if (stageDir) {
                [guard addTempDirToClean:stageDir];
                for (NSUInteger i = 0; i < providers.count; i++) {
                    NSURL *u = UPResolveSingleItemProviderSync(providers[i], stageDir, i, guard);
                    if (u) {
                        BOOL exists = NO;
                        for (NSURL *ex in resolved) {
                            if (UPURLMatches(ex, u)) { exists = YES; break; }
                        }
                        if (!exists) [resolved addObject:u];
                    }
                }
            }
        }

        UPCancelToken *scanTok = [[UPCancelToken alloc] init];
        unsigned long long totalBytes = 0;
        NSUInteger skipped = 0;
        NSUInteger hidden = 0;
        NSString *oversized = nil;
        NSArray<UPGitHubFileItem *> *items =
            UPGitHubScanItems(resolved, baseURL, @"", scanTok, &totalBytes, &skipped, &hidden, &oversized);

        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.isPreparing = NO;
            s.itemURLs = resolved;
            s.targetTitleLabel.text = [s displayTargetTitle];
            if ([s.commitField.text hasPrefix:@"Upload "]) {
                s.commitField.text = [s defaultCommitMessage];
            }

            if (oversized) {
                s.folderSummaryLabel.textColor = [UIColor systemRedColor];
                s.folderSummaryLabel.text = [NSString stringWithFormat:@"تنبيه: الملف %@ أكبر من 25 MB.", oversized];
                s.uploadButton.enabled = NO;
                s.uploadButton.alpha = 0.5;
            } else if (items.count == 0) {
                UPLog(@"GitHub scan returned 0 items (resolved=%lu hidden=%lu skipped=%lu)",
                      (unsigned long)resolved.count, (unsigned long)hidden, (unsigned long)skipped);
                s.folderSummaryLabel.textColor = [UIColor systemRedColor];
                s.folderSummaryLabel.text = @"تعذّر العثور على ملفات صالحة للرفع.";
                s.uploadButton.enabled = NO;
                s.uploadButton.alpha = 0.5;
            } else {
                NSString *sizeStr = [NSByteCountFormatter stringFromByteCount:(long long)totalBytes
                                                                   countStyle:NSByteCountFormatterCountStyleFile];
                s.folderSummaryLabel.textColor = [UIColor secondaryLabelColor];
                s.folderSummaryLabel.text = [NSString stringWithFormat:@"%lu ملف جاهز للرفع (منها %lu مخفي مثل .github) • الحجم: %@ • تم استبعاد %lu",
                                             (unsigned long)items.count, (unsigned long)hidden, sizeStr, (unsigned long)skipped];
                s.uploadButton.enabled = YES;
                s.uploadButton.alpha = 1.0;
            }
        });
    });
}

- (void)completeWithUploaded:(BOOL)uploaded {
    if (self.finished) return;
    self.finished = YES;
    void (^cb)(BOOL) = self.onFinish;
    self.onFinish = nil;
    if (cb) cb(uploaded);
}

- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
    [self.cancelToken cancel];
    [self completeWithUploaded:NO];
}

- (void)closeTapped {
    if (self.isUploading) {
        [self.cancelToken cancel];
        self.statusLabel.text = @"جاري إلغاء الرفع...";
        return;
    }
    if (self.navigationController && self.navigationController.presentingViewController) {
        [self.navigationController dismissViewControllerAnimated:YES completion:^{
            [self completeWithUploaded:NO];
        }];
    } else {
        [self completeWithUploaded:NO];
    }
}

- (void)clearTokenTapped {
    UPGitHubDeleteToken();
    self.tokenField.text = @"";
    self.statusLabel.text = @"تم مسح التوكن المحفوظ من Keychain.";
}

- (void)setInputsEnabled:(BOOL)enabled {
    self.repoField.enabled = enabled;
    self.branchField.enabled = enabled;
    self.subpathField.enabled = enabled;
    self.commitField.enabled = enabled;
    self.tokenField.enabled = enabled;
    self.saveTokenSwitch.enabled = enabled;
    self.clearTokenButton.enabled = enabled;
    if (self.navigationController) {
        self.navigationController.modalInPresentation = !enabled;
    }
}

- (void)uploadOrCancelTapped {
    if (self.isPreparing) return;
    if (self.isUploading) {
        [self.cancelToken cancel];
        self.statusLabel.text = @"جاري إلغاء العملية...";
        self.uploadButton.enabled = NO;
        return;
    }
    [self dismissKeyboard];

    NSString *owner = nil;
    NSString *repo = nil;
    NSString *parsedBranch = nil;
    if (!UPGitHubParseRepoInput(self.repoField.text ?: @"", &owner, &repo, &parsedBranch)) {
        UPShowErrorAlertOnVC(self, @"أدخل اسم المستودع بصيغة صحيحة مثل: username/repo أو رابط المستودع على GitHub.", nil);
        return;
    }

    NSString *branch = [self.branchField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (branch.length == 0) {
        branch = parsedBranch.length > 0 ? parsedBranch : @"main";
        self.branchField.text = branch;
    }
    NSString *subPath = [self.subpathField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *commitMsg = [self.commitField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (commitMsg.length == 0) {
        commitMsg = [self defaultCommitMessage];
    }
    NSString *token = [self.tokenField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (token.length == 0) {
        UPShowErrorAlertOnVC(self, @"أدخل GitHub Personal Access Token أولاً (مع صلاحية Contents و Workflows).", nil);
        return;
    }

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:[NSString stringWithFormat:@"%@/%@", owner, repo] forKey:kUPGitHubLastRepoKey];
    [ud setObject:branch forKey:kUPGitHubLastBranchKey];
    [ud setObject:subPath forKey:kUPGitHubLastSubpathKey];
    if (self.saveTokenSwitch.isOn) {
        if (!UPGitHubSaveToken(token)) {
            self.statusLabel.text = @"تنبيه: تعذّر حفظ التوكن في Keychain لهذا التطبيق، سيتم استخدامه مؤقتاً للرفع.";
        }
    }

    self.isUploading = YES;
    self.cancelToken = [[UPCancelToken alloc] init];
    [self setInputsEnabled:NO];
    self.progressView.hidden = NO;
    self.progressView.progress = 0.02f;
    self.statusLabel.textColor = [UIColor labelColor];
    self.statusLabel.text = @"جاري بدء الرفع...";
    [self.uploadButton setTitle:@"إلغاء الرفع" forState:UIControlStateNormal];
    self.uploadButton.backgroundColor = [UIColor systemRedColor];

    __block UIBackgroundTaskIdentifier bgTask = UIBackgroundTaskInvalid;
    UIApplication *app = UPSharedApplication();
    UPCancelToken *activeToken = self.cancelToken;
    if (app) {
        bgTask = [app beginBackgroundTaskWithName:@"UnrestrictedPickerGitHubUpload"
                                expirationHandler:^{
            [activeToken cancel];
            dispatch_async(dispatch_get_main_queue(), ^{
                UIApplication *a = UPSharedApplication();
                if (a && bgTask != UIBackgroundTaskInvalid) {
                    UIBackgroundTaskIdentifier toEnd = bgTask;
                    bgTask = UIBackgroundTaskInvalid;
                    [a endBackgroundTask:toEnd];
                }
            });
        }];
    }

    NSArray<NSURL *> *urlsToUpload = [self.itemURLs copy];
    NSURL *baseURL = self.commonBaseURL;
    // Strongly retain guard inside worker block so security scopes & temp files stay valid until worker exits
    UPScopeGuard *workerGuard = self.scopeGuard;
    __weak typeof(self) weakSelf = self;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        (void)workerGuard;
        NSUInteger uploadedCount = 0;
        NSError *uploadErr = nil;
        NSString *commitSHA = UPGitHubUploadItemsAtomic(urlsToUpload,
                                                        baseURL,
                                                        owner,
                                                        repo,
                                                        branch,
                                                        subPath,
                                                        commitMsg,
                                                        token,
                                                        activeToken,
                                                        ^(float progress, NSString *statusText) {
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            [s.progressView setProgress:progress animated:YES];
            s.statusLabel.text = statusText;
        }, &uploadedCount, &uploadErr);

        dispatch_async(dispatch_get_main_queue(), ^{
            UIApplication *a = UPSharedApplication();
            if (a && bgTask != UIBackgroundTaskInvalid) {
                UIBackgroundTaskIdentifier toEnd = bgTask;
                bgTask = UIBackgroundTaskInvalid;
                [a endBackgroundTask:toEnd];
            }
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.isUploading = NO;
            [s setInputsEnabled:YES];
            s.uploadButton.enabled = YES;
            [s.uploadButton setTitle:@"بدء الرفع إلى GitHub" forState:UIControlStateNormal];
            s.uploadButton.backgroundColor = [UIColor systemBlueColor];

            if (activeToken.cancelled || (uploadErr && uploadErr.code == -99)) {
                s.statusLabel.textColor = [UIColor secondaryLabelColor];
                s.statusLabel.text = @"تم إلغاء الرفع.";
                return;
            }
            if (uploadErr || commitSHA.length == 0) {
                s.statusLabel.textColor = [UIColor systemRedColor];
                s.statusLabel.text = @"فشل الرفع — راجع الرسالة.";
                UPShowErrorAlertOnVC(s, uploadErr.localizedDescription ?: @"فشل الرفع إلى GitHub.", nil);
                return;
            }

            NSString *shortSHA = commitSHA.length > 7 ? [commitSHA substringToIndex:7] : commitSHA;
            NSString *commitURLStr = [NSString stringWithFormat:@"https://github.com/%@/%@/commit/%@", owner, repo, commitSHA];
            NSString *doneMsg = [NSString stringWithFormat:@"تم رفع %lu ملف (مع تحقق SHA-1) إلى %@/%@ (%@)\nCommit: %@",
                                 (unsigned long)uploadedCount, owner, repo, branch, shortSHA];

            UIAlertController *okAlert =
                [UIAlertController alertControllerWithTitle:@"تم الرفع إلى GitHub بنجاح"
                                                    message:doneMsg
                                             preferredStyle:UIAlertControllerStyleAlert];
            UPStyleInternalAlert(okAlert);
            [okAlert addAction:[UIAlertAction actionWithTitle:@"نسخ رابط الـ Commit وإغلاق"
                                                        style:UIAlertActionStyleDefault
                                                      handler:^(UIAlertAction *action) {
                [UIPasteboard generalPasteboard].string = commitURLStr;
                if (s.navigationController && s.navigationController.presentingViewController) {
                    [s.navigationController dismissViewControllerAnimated:YES completion:^{
                        [s completeWithUploaded:YES];
                    }];
                } else {
                    [s completeWithUploaded:YES];
                }
            }]];
            [okAlert addAction:[UIAlertAction actionWithTitle:@"تم"
                                                        style:UIAlertActionStyleCancel
                                                      handler:^(UIAlertAction *action) {
                if (s.navigationController && s.navigationController.presentingViewController) {
                    [s.navigationController dismissViewControllerAnimated:YES completion:^{
                        [s completeWithUploaded:YES];
                    }];
                } else {
                    [s completeWithUploaded:YES];
                }
            }]];
            UPPresentOnHostWhenReady(s, okAlert, YES, nil, ^{
                [s completeWithUploaded:YES];
            }, 10);
        });
    });
}

@end

static void UPPresentGitHubUploaderFromPicker(UIDocumentPickerViewController *pickerController,
                                              UIViewController *savedPresenter,
                                              id<UIDocumentPickerDelegate> realDelegate,
                                              NSArray<NSURL *> *itemURLs,
                                              NSURL *commonBaseURL,
                                              NSArray<NSURL *> *heldScopes) {
    UIDocumentPickerViewController *origPicker = UPCallbackController(pickerController);
    UPScopeGuard *guard = [[UPScopeGuard alloc] initWithStartedScopes:heldScopes];
    UPGitHubUploadViewController *vc =
        [[UPGitHubUploadViewController alloc] initWithItemURLs:itemURLs
                                                 itemProviders:nil
                                                       baseURL:commonBaseURL
                                                    scopeGuard:guard
                                                      onFinish:^(BOOL uploaded) {
        UPLog(@"GitHub uploader finished uploaded=%d", uploaded);
        UPCallDelegateCancelDirect(realDelegate, origPicker);
    }];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    nav.presentationController.delegate = vc;
    UPPresentNavAttempt(pickerController, savedPresenter, nav, ^{
        UPCallDelegateCancelDirect(realDelegate, origPicker);
    }, 30);
}

static void UPPresentGitHubUploaderModally(UIViewController *hostVC,
                                           NSArray<NSURL *> *itemURLs,
                                           NSURL *commonBaseURL,
                                           void (^onFinish)(BOOL uploaded)) {
    UPGitHubUploadViewController *vc =
        [[UPGitHubUploadViewController alloc] initWithItemURLs:itemURLs
                                                 itemProviders:nil
                                                       baseURL:commonBaseURL
                                                    scopeGuard:nil
                                                      onFinish:onFinish];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    nav.presentationController.delegate = vc;
    UPPresentOnHostWhenReady(hostVC, nav, YES, nil, ^{
        if (onFinish) onFinish(NO);
    }, 15);
}

// MARK: - Native Share Sheet UIActivity (Upload Right Away From Files App & Any App)

@protocol UPFileURLReadable <NSObject>
- (NSURL *)fileURL;
@end

@interface UPGitHubUploadActivity : UIActivity
@property (nonatomic, strong) NSMutableArray<NSURL *> *collectedURLs;
@property (nonatomic, strong) NSMutableArray<NSItemProvider *> *collectedProviders;
@end

@implementation UPGitHubUploadActivity

+ (UIActivityCategory)activityCategory {
    return UIActivityCategoryAction;
}

- (UIActivityType)activityType {
    return kUPGitHubActivityType;
}

- (NSString *)activityTitle {
    return @"رفع إلى GitHub (API)";
}

- (UIImage *)activityImage {
    UIImage *img = [UIImage systemImageNamed:@"arrow.up.to.line.circle.fill"];
    if (!img) img = [UIImage systemImageNamed:@"icloud.and.arrow.up"];
    return img;
}

- (BOOL)itemLooksLikeUploadableFile:(id)item {
    if (!item) return NO;
    if ([item isKindOfClass:[NSURL class]]) {
        return ((NSURL *)item).isFileURL;
    }
    if ([item isKindOfClass:[NSItemProvider class]]) {
        NSItemProvider *p = (NSItemProvider *)item;
        if ([p hasItemConformingToTypeIdentifier:UTTypeFolder.identifier] ||
            [p hasItemConformingToTypeIdentifier:UTTypeDirectory.identifier] ||
            [p hasItemConformingToTypeIdentifier:UTTypeFileURL.identifier] ||
            [p hasItemConformingToTypeIdentifier:UTTypeData.identifier]) {
            return YES;
        }
        return NO;
    }
    if ([item respondsToSelector:@selector(fileURL)]) {
        id u = [(id<UPFileURLReadable>)item fileURL];
        if ([u isKindOfClass:[NSURL class]] && ((NSURL *)u).isFileURL) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)canPerformWithActivityItems:(NSArray *)activityItems {
    for (id item in activityItems) {
        if ([self itemLooksLikeUploadableFile:item]) {
            return YES;
        }
    }
    return NO;
}

- (void)prepareWithActivityItems:(NSArray *)activityItems {
    self.collectedURLs = [NSMutableArray array];
    self.collectedProviders = [NSMutableArray array];
    for (id item in activityItems) {
        if ([item isKindOfClass:[NSURL class]] && ((NSURL *)item).isFileURL) {
            [self.collectedURLs addObject:(NSURL *)item];
        } else if ([item isKindOfClass:[NSItemProvider class]]) {
            NSItemProvider *p = (NSItemProvider *)item;
            if ([p hasItemConformingToTypeIdentifier:UTTypeFolder.identifier] ||
                [p hasItemConformingToTypeIdentifier:UTTypeDirectory.identifier] ||
                [p hasItemConformingToTypeIdentifier:UTTypeFileURL.identifier] ||
                [p hasItemConformingToTypeIdentifier:UTTypeData.identifier]) {
                [self.collectedProviders addObject:p];
            }
        } else if ([item respondsToSelector:@selector(fileURL)]) {
            id u = [(id<UPFileURLReadable>)item fileURL];
            if ([u isKindOfClass:[NSURL class]] && ((NSURL *)u).isFileURL) {
                [self.collectedURLs addObject:(NSURL *)u];
            }
        }
    }
    UPLog(@"ShareSheet activity prepared: urls=%lu providers=%lu",
          (unsigned long)self.collectedURLs.count, (unsigned long)self.collectedProviders.count);
}

- (UIViewController *)activityViewController {
    NSArray<NSURL *> *started = UPStartSecurityScopes(self.collectedURLs);
    UPScopeGuard *guard = [[UPScopeGuard alloc] initWithStartedScopes:started];
    __weak typeof(self) weakSelf = self;
    UPGitHubUploadViewController *vc =
        [[UPGitHubUploadViewController alloc] initWithItemURLs:self.collectedURLs
                                                 itemProviders:self.collectedProviders
                                                       baseURL:nil
                                                    scopeGuard:guard
                                                      onFinish:^(BOOL uploaded) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s) {
            [s activityDidFinish:uploaded];
        }
    }];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    nav.presentationController.delegate = vc;
    return nav;
}

@end

// MARK: - Built-in Hidden Files Browser (.github/workflows/main.yml & build.yml guaranteed)

@interface UPFileEntry : NSObject
@property (nonatomic, strong) NSURL *url;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, assign) BOOL isDirectory;
@property (nonatomic, assign) BOOL isHiddenDot;
@property (nonatomic, assign) BOOL isJunk;
@property (nonatomic, assign) unsigned long long fileSize;
@end

@implementation UPFileEntry
@end

@class UPHiddenFilesBrowserViewController;

@interface UPBrowserSession : NSObject <UIAdaptivePresentationControllerDelegate>
@property (nonatomic, strong) NSURL *rootURL;
@property (nonatomic, strong) UIDocumentPickerViewController *origPicker;
@property (nonatomic, weak) id<UIDocumentPickerDelegate> realDelegate;
@property (nonatomic, weak) UIViewController *hostPresenter;
@property (nonatomic, weak) UINavigationController *navController;
@property (nonatomic, assign) BOOL origAsCopy;
@property (nonatomic, assign) BOOL showSystemJunk;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, strong) NSArray<NSURL *> *heldScopes;
@property (nonatomic, strong) NSMutableArray<NSURL *> *selectedURLs;
- (BOOL)isSelectedURL:(NSURL *)url;
- (void)toggleURL:(NSURL *)url;
- (void)cancelFromBrowser;
- (void)finishWithURLs:(NSArray<NSURL *> *)urls fromViewController:(UIViewController *)vc;
- (void)presentSendOptionsForURLs:(NSArray<NSURL *> *)urls fromViewController:(UIViewController *)vc;
- (void)presentFolderActionsForURL:(NSURL *)folderURL fromViewController:(UIViewController *)vc;
@end

@implementation UPBrowserSession

- (instancetype)init {
    self = [super init];
    if (self) {
        _selectedURLs = [NSMutableArray array];
    }
    return self;
}

- (BOOL)isSelectedURL:(NSURL *)url {
    for (NSURL *u in self.selectedURLs) {
        if (UPURLMatches(u, url)) return YES;
    }
    return NO;
}

- (void)toggleURL:(NSURL *)url {
    for (NSUInteger i = 0; i < self.selectedURLs.count; i++) {
        if (UPURLMatches(self.selectedURLs[i], url)) {
            [self.selectedURLs removeObjectAtIndex:i];
            return;
        }
    }
    [self.selectedURLs addObject:url];
}

- (void)completeCancelInternal {
    if (self.finished) return;
    self.finished = YES;
    UPStopSecurityScopes(self.heldScopes);
    self.heldScopes = nil;
    id<UIDocumentPickerDelegate> real = self.realDelegate;
    UIDocumentPickerViewController *orig = self.origPicker;
    self.origPicker = nil;
    UPCallDelegateCancelDirect(real, orig);
}

- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
    [self completeCancelInternal];
}

- (void)cancelFromBrowser {
    if (self.finished) return;
    UINavigationController *nav = self.navController;
    if (nav && nav.presentingViewController) {
        [nav dismissViewControllerAnimated:YES completion:^{
            [self completeCancelInternal];
        }];
    } else {
        [self completeCancelInternal];
    }
}

- (void)deliverDirectAndDismiss:(NSArray<NSURL *> *)urls retainScopes:(BOOL)retainScopes {
    if (self.finished) return;
    self.finished = YES;
    if (retainScopes) {
        UPStoreRetainedScopeBatch(self.heldScopes);
    } else {
        UPStopSecurityScopes(self.heldScopes);
    }
    self.heldScopes = nil;
    id<UIDocumentPickerDelegate> real = self.realDelegate;
    UIDocumentPickerViewController *orig = self.origPicker;
    self.origPicker = nil;
    UINavigationController *nav = self.navController;
    NSArray<NSURL *> *finalURLs = [urls copy];
    if (nav && nav.presentingViewController) {
        [nav dismissViewControllerAnimated:YES completion:^{
            UPCallDelegateURLsDirect(real, orig, finalURLs);
        }];
    } else {
        UPCallDelegateURLsDirect(real, orig, finalURLs);
    }
}

- (void)presentSendOptionsForURLs:(NSArray<NSURL *> *)urls fromViewController:(UIViewController *)vc {
    if (self.finished || urls.count == 0) return;

    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"تم تحديد %lu ملف", (unsigned long)urls.count]
                                            message:@"اختر طريقة الإرسال (المسار النسبي مثل .github/workflows يُحفظ تلقائياً عند الرفع إلى GitHub):"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(sheet);

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع المحدد مباشرة إلى GitHub (API)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPPresentGitHubUploaderModally(vc, urls, self.rootURL, ^(BOOL uploaded) {
            if (uploaded) {
                [self cancelFromBrowser];
            }
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"إرسال إلى التطبيق الحالي"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self finishWithURLs:urls fromViewController:vc];
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];

    UPPresentOnHostWhenReady(vc, sheet, YES, nil, nil, 10);
}

- (void)finishWithURLs:(NSArray<NSURL *> *)urls fromViewController:(UIViewController *)vc {
    if (self.finished || urls.count == 0) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0), ^{
        UPCleanOldTempBatches();
    });
    if (!self.origAsCopy) {
        [self deliverDirectAndDismiss:urls retainScopes:YES];
        return;
    }

    UPRunWithLoadingOnVC(vc, @"جاري تجهيز الملفات المختارة بأمان...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
        NSURL *batchDir = UPMakeBatchDirectory(outError);
        if (!batchDir) return nil;
        NSMutableArray<NSURL *> *copied = [NSMutableArray arrayWithCapacity:urls.count];
        for (NSUInteger i = 0; i < urls.count; i++) {
            NSURL *c = UPCopyFileSafely(urls[i], batchDir, i, token, outError);
            if (!c) {
                [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                return nil;
            }
            [copied addObject:c];
        }
        return copied;
    }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
        if (cancelled) return;
        if (error || results.count == 0) {
            UPShowErrorAlertOnVC(vc, error.localizedDescription ?: @"تعذّر تجهيز الملفات.", nil);
            return;
        }
        [self deliverDirectAndDismiss:results retainScopes:NO];
    });
}

- (void)presentFolderActionsForURL:(NSURL *)folderURL fromViewController:(UIViewController *)vc {
    if (self.finished || !folderURL) return;
    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:folderURL.lastPathComponent ?: @"المجلد الحالي"
                                            message:@"اختر طريقة إرسال هذا المجلد (الملفات المخفية مثل .github محفوظة):"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(sheet);

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع المجلد مباشرة إلى GitHub (API)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPPresentGitHubUploaderModally(vc, @[folderURL], nil, ^(BOOL uploaded) {
            if (uploaded) {
                [self cancelFromBrowser];
            }
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"ضغط المجلد كـ ZIP ورفعه (يحفظ .github)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPRunWithLoadingOnVC(vc, @"جاري ضغط المجلد والتحقق من سلامة الـ ZIP...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSURL *zip = UPZipFolderToTemp(folderURL, batchDir, 0, token, outError);
            if (!zip) {
                [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                return nil;
            }
            return @[zip];
        }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
            if (cancelled) return;
            if (error || results.count == 0) {
                UPShowErrorAlertOnVC(vc, error.localizedDescription ?: @"تعذّر ضغط المجلد.", nil);
                return;
            }
            [self deliverDirectAndDismiss:results retainScopes:NO];
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع جميع الملفات بداخله (تشمل المخفية)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPRunWithLoadingOnVC(vc, @"جاري قراءة كل الملفات والمخفية...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
            NSArray<NSURL *> *all = UPCollectFilesInFolder(folderURL, YES, token);
            if (token.cancelled) {
                if (outError) *outError = UPCancelledError();
                return nil;
            }
            if (all.count == 0) {
                if (outError) {
                    *outError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                    code:-5
                                                userInfo:@{NSLocalizedDescriptionKey: @"المجلد المختار فارغ ولا يحتوي على ملفات."}];
                }
                return nil;
            }
            if (!self.origAsCopy) return all;
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *copied = [NSMutableArray arrayWithCapacity:all.count];
            for (NSUInteger i = 0; i < all.count; i++) {
                NSURL *c = UPCopyFileSafely(all[i], batchDir, i, token, outError);
                if (!c) {
                    [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                    return nil;
                }
                [copied addObject:c];
            }
            return copied;
        }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
            if (cancelled) return;
            if (error || results.count == 0) {
                UPShowErrorAlertOnVC(vc, error.localizedDescription ?: @"تعذّر قراءة ملفات المجلد.", nil);
                return;
            }
            [self deliverDirectAndDismiss:results retainScopes:!self.origAsCopy];
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"تمرير المجلد الأصلي كما هو"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self deliverDirectAndDismiss:@[folderURL] retainScopes:YES];
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];

    UPPresentOnHostWhenReady(vc, sheet, YES, nil, nil, 10);
}

@end

@interface UPHiddenFilesBrowserViewController : UITableViewController
@property (nonatomic, strong) UPBrowserSession *session;
@property (nonatomic, strong) NSURL *currentURL;
@property (nonatomic, assign) BOOL isRoot;
@property (nonatomic, strong) NSArray<UPFileEntry *> *entries;
@property (nonatomic, copy) NSString *loadErrorMessage;
@property (nonatomic, strong) UIBarButtonItem *sendItem;
@property (nonatomic, strong) UIBarButtonItem *junkToggleItem;
@end

@implementation UPHiddenFilesBrowserViewController

- (instancetype)initWithSession:(UPBrowserSession *)session url:(NSURL *)url isRoot:(BOOL)isRoot {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        _session = session;
        _currentURL = url;
        _isRoot = isRoot;
        _entries = @[];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = self.currentURL.lastPathComponent.length > 0 ? self.currentURL.lastPathComponent : @"المجلد";
    if (self.isRoot) {
        self.navigationItem.leftBarButtonItem =
            [[UIBarButtonItem alloc] initWithTitle:@"إلغاء"
                                             style:UIBarButtonItemStylePlain
                                            target:self
                                            action:@selector(cancelTapped)];
    }

    self.sendItem =
        [[UIBarButtonItem alloc] initWithTitle:@"إرسال (0)"
                                         style:UIBarButtonItemStyleDone
                                        target:self
                                        action:@selector(sendTapped)];
    self.navigationItem.rightBarButtonItem = self.sendItem;

    UIBarButtonItem *selectAllItem =
        [[UIBarButtonItem alloc] initWithTitle:@"تحديد الكل"
                                         style:UIBarButtonItemStylePlain
                                        target:self
                                        action:@selector(selectAllFilesTapped)];
    UIBarButtonItem *folderActionItem =
        [[UIBarButtonItem alloc] initWithTitle:@"هذا المجلد"
                                         style:UIBarButtonItemStylePlain
                                        target:self
                                        action:@selector(folderActionTapped)];
    self.junkToggleItem =
        [[UIBarButtonItem alloc] initWithTitle:@""
                                         style:UIBarButtonItemStylePlain
                                        target:self
                                        action:@selector(toggleJunkTapped)];
    UIBarButtonItem *flex1 =
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:nil];
    UIBarButtonItem *flex2 =
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:nil];
    self.toolbarItems = @[selectAllItem, flex1, folderActionItem, flex2, self.junkToggleItem];

    [self updateToolbarTitles];
    [self reloadDirectoryContents];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.navigationController setToolbarHidden:NO animated:animated];
    [self updateSendButton];
    [self updateToolbarTitles];
    [self.tableView reloadData];
}

- (void)updateSendButton {
    NSUInteger count = self.session.selectedURLs.count;
    self.sendItem.title = [NSString stringWithFormat:@"إرسال (%lu)", (unsigned long)count];
    self.sendItem.enabled = (count > 0);
}

- (void)updateToolbarTitles {
    self.junkToggleItem.title = self.session.showSystemJunk ? @"إخفاء المخلفات" : @"إظهار المخلفات";
}

- (void)reloadDirectoryContents {
    NSURL *dirURL = self.currentURL;
    BOOL includeJunk = self.session.showSystemJunk;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        NSError *err = nil;
        NSArray<NSURL *> *urls =
            [fm contentsOfDirectoryAtURL:dirURL
              includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLFileSizeKey]
                                 options:0
                                   error:&err];
        NSMutableArray<UPFileEntry *> *built = [NSMutableArray array];
        if (urls) {
            for (NSURL *u in urls) {
                NSString *name = u.lastPathComponent ?: @"";
                BOOL junk = UPIsSystemJunkName(name);
                if (junk && !includeJunk) continue;

                NSNumber *isDir = nil;
                NSNumber *sz = nil;
                [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
                [u getResourceValue:&sz forKey:NSURLFileSizeKey error:nil];

                UPFileEntry *e = [[UPFileEntry alloc] init];
                e.url = u;
                e.name = name;
                e.isDirectory = isDir.boolValue;
                e.isHiddenDot = UPIsHiddenDotName(name);
                e.isJunk = junk;
                e.fileSize = sz ? sz.unsignedLongLongValue : 0;
                [built addObject:e];
            }
            [built sortUsingComparator:^NSComparisonResult(UPFileEntry *a, UPFileEntry *b) {
                if (a.isDirectory != b.isDirectory) {
                    return a.isDirectory ? NSOrderedAscending : NSOrderedDescending;
                }
                if (a.isHiddenDot != b.isHiddenDot) {
                    return a.isHiddenDot ? NSOrderedAscending : NSOrderedDescending;
                }
                return [a.name localizedStandardCompare:b.name];
            }];
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) selfStrong = weakSelf;
            if (!selfStrong) return;
            selfStrong.loadErrorMessage = err ? err.localizedDescription : nil;
            selfStrong.entries = built;
            [selfStrong.tableView reloadData];
        });
    });
}

- (void)cancelTapped {
    [self.session cancelFromBrowser];
}

- (void)sendTapped {
    [self.session presentSendOptionsForURLs:[self.session.selectedURLs copy] fromViewController:self];
}

- (void)selectAllFilesTapped {
    NSUInteger added = 0;
    for (UPFileEntry *e in self.entries) {
        if (e.isDirectory) continue;
        if (![self.session isSelectedURL:e.url]) {
            [self.session toggleURL:e.url];
            added++;
        }
    }
    if (added == 0) {
        for (UPFileEntry *e in self.entries) {
            if (!e.isDirectory && [self.session isSelectedURL:e.url]) {
                [self.session toggleURL:e.url];
            }
        }
    }
    [self updateSendButton];
    [self.tableView reloadData];
}

- (void)folderActionTapped {
    [self.session presentFolderActionsForURL:self.currentURL fromViewController:self];
}

- (void)toggleJunkTapped {
    self.session.showSystemJunk = !self.session.showSystemJunk;
    [self updateToolbarTitles];
    [self reloadDirectoryContents];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return MAX((NSInteger)1, (NSInteger)self.entries.count);
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    NSString *rel = UPRelativePath(self.session.rootURL, self.currentURL);
    if (rel.length > 0) {
        return [NSString stringWithFormat:@"%@/%@", self.session.rootURL.lastPathComponent ?: @"", rel];
    }
    return @"تشمل الملفات والمجلدات المخفية (مثل .github و main.yml)";
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (self.entries.count == 0) {
        UITableViewCell *empty = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
        empty.textLabel.text = self.loadErrorMessage
            ? [NSString stringWithFormat:@"تعذرت القراءة: %@", self.loadErrorMessage]
            : @"لا توجد ملفات أو مجلدات هنا";
        empty.textLabel.textColor = [UIColor secondaryLabelColor];
        empty.textLabel.textAlignment = NSTextAlignmentCenter;
        empty.textLabel.numberOfLines = 0;
        empty.selectionStyle = UITableViewCellSelectionStyleNone;
        return empty;
    }

    static NSString *const reuseID = @"UPEntryCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:reuseID];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:reuseID];
    }

    UPFileEntry *entry = self.entries[indexPath.row];
    cell.textLabel.text = entry.name;
    cell.textLabel.textColor = entry.isJunk ? [UIColor secondaryLabelColor] : [UIColor labelColor];
    cell.textLabel.font = [UIFont systemFontOfSize:15.5 weight:entry.isHiddenDot ? UIFontWeightSemibold : UIFontWeightRegular];

    if (entry.isDirectory) {
        cell.imageView.image = [UIImage systemImageNamed:@"folder.fill"];
        cell.imageView.tintColor = entry.isHiddenDot ? [UIColor systemPurpleColor] : [UIColor systemBlueColor];
        cell.detailTextLabel.text = entry.isHiddenDot ? @"مجلد مخفي (اضغط للدخول)" : @"مجلد";
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        NSString *sizeStr = [NSByteCountFormatter stringFromByteCount:(long long)entry.fileSize
                                                           countStyle:NSByteCountFormatterCountStyleFile];
        cell.imageView.image = [UIImage systemImageNamed:entry.isHiddenDot ? @"doc.badge.gearshape.fill" : @"doc.fill"];
        cell.imageView.tintColor = entry.isHiddenDot ? [UIColor systemPurpleColor] : [UIColor secondaryLabelColor];
        cell.detailTextLabel.text = entry.isHiddenDot
            ? [NSString stringWithFormat:@"ملف مخفي • %@", sizeStr]
            : sizeStr;
        cell.accessoryType = [self.session isSelectedURL:entry.url]
            ? UITableViewCellAccessoryCheckmark
            : UITableViewCellAccessoryNone;
    }
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (self.entries.count == 0) return;
    UPFileEntry *entry = self.entries[indexPath.row];
    if (entry.isDirectory) {
        UPHiddenFilesBrowserViewController *sub =
            [[UPHiddenFilesBrowserViewController alloc] initWithSession:self.session url:entry.url isRoot:NO];
        [self.navigationController pushViewController:sub animated:YES];
    } else {
        [self.session toggleURL:entry.url];
        [self updateSendButton];
        [tableView reloadRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationNone];
    }
}

@end

static void UPPresentHiddenBrowser(UIDocumentPickerViewController *pickerController,
                                   UIViewController *savedPresenter,
                                   id<UIDocumentPickerDelegate> realDelegate,
                                   BOOL origAsCopy,
                                   NSURL *rootURL,
                                   NSArray<NSURL *> *heldScopes) {
    UIDocumentPickerViewController *origPicker = UPCallbackController(pickerController);
    UPBrowserSession *session = [[UPBrowserSession alloc] init];
    session.rootURL = rootURL;
    session.origPicker = origPicker;
    session.realDelegate = realDelegate;
    session.hostPresenter = savedPresenter;
    session.origAsCopy = origAsCopy;
    session.heldScopes = heldScopes;

    UPHiddenFilesBrowserViewController *rootVC =
        [[UPHiddenFilesBrowserViewController alloc] initWithSession:session url:rootURL isRoot:YES];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:rootVC];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    nav.presentationController.delegate = session;
    session.navController = nav;

    UPPresentNavAttempt(pickerController, savedPresenter, nav, ^{
        UPStopSecurityScopes(heldScopes);
        UPCallDelegateCancelDirect(realDelegate, origPicker);
    }, 30);
}

// MARK: - Delegate Proxy

@interface UPPickerSafeProxy : NSObject <UIDocumentPickerDelegate>
@property (nonatomic, weak) id<UIDocumentPickerDelegate> realDelegate;
@property (nonatomic, weak) UIViewController *hostPresenter;
@end

static id<UIDocumentPickerDelegate> UPUnwrapDelegate(UIDocumentPickerViewController *picker) {
    id<UIDocumentPickerDelegate> del = picker.delegate;
    if ([del isKindOfClass:[UPPickerSafeProxy class]]) {
        return ((UPPickerSafeProxy *)del).realDelegate;
    }
    return del;
}

@implementation UPPickerSafeProxy

- (BOOL)respondsToSelector:(SEL)aSelector {
    if (aSelector == @selector(documentPicker:didPickDocumentsAtURLs:) ||
        aSelector == @selector(documentPicker:didPickDocumentAtURL:) ||
        aSelector == @selector(documentPickerWasCancelled:)) {
        return YES;
    }
    return [super respondsToSelector:aSelector] || [self.realDelegate respondsToSelector:aSelector];
}

- (id)forwardingTargetForSelector:(SEL)aSelector {
    return self.realDelegate;
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    UPLog(@"Picker cancelled");
    UPDeliverCancel(self.realDelegate, controller);
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentAtURL:(NSURL *)url {
    if (url) {
        [self documentPicker:controller didPickDocumentsAtURLs:@[url]];
    }
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    id<UIDocumentPickerDelegate> real = self.realDelegate;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0), ^{
        UPCleanOldTempBatches();
    });

    if (urls.count == 0) {
        if (real) UPDeliverURLs(real, controller, urls);
        return;
    }

    NSArray<NSURL *> *heldScopes = UPStartSecurityScopes(urls);
    BOOL origAsCopy = [objc_getAssociatedObject(controller, &kOrigAsCopyKey) boolValue];
    BOOL openHiddenBrowser = [objc_getAssociatedObject(controller, &kOpenHiddenBrowserAfterPickKey) boolValue];
    BOOL openGitHubUploader = [objc_getAssociatedObject(controller, &kOpenGitHubUploaderAfterPickKey) boolValue];

    BOOL hasFolder = NO;
    for (NSURL *u in urls) {
        if (UPURLIsRealDirectory(u)) {
            hasFolder = YES;
            break;
        }
    }

    UIViewController *savedPresenter = self.hostPresenter;
    UPLog(@"didPickDocumentsAtURLs count=%lu hasFolder=%d openHidden=%d openGH=%d origAsCopy=%d",
          (unsigned long)urls.count, hasFolder, openHiddenBrowser, openGitHubUploader, origAsCopy);

    // Direct GitHub upload works for single files, multiple files, folders, or mixed items
    if (openGitHubUploader) {
        UPPresentGitHubUploaderFromPicker(controller, savedPresenter, real, urls, nil, heldScopes);
        return;
    }

    if (!real) {
        UPStopSecurityScopes(heldScopes);
        return;
    }

    if (openHiddenBrowser && urls.count == 1 && UPURLIsRealDirectory(urls.firstObject)) {
        UPPresentHiddenBrowser(controller, savedPresenter, real, origAsCopy, urls.firstObject, heldScopes);
        return;
    }

    if (!hasFolder) {
        if (!origAsCopy) {
            UPStoreRetainedScopeBatch(heldScopes);
            UPDeliverURLs(real, controller, urls);
            return;
        }
        UIDocumentPickerViewController *strongController = controller;
        UPRunWithLoading(strongController, savedPresenter, @"جاري تجهيز الملفات بأمان...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *copied = [NSMutableArray arrayWithCapacity:urls.count];
            for (NSUInteger i = 0; i < urls.count; i++) {
                NSURL *c = UPCopyFileSafely(urls[i], batchDir, i, token, outError);
                if (!c) {
                    [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                    return nil;
                }
                [copied addObject:c];
            }
            return copied;
        }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
            UPStopSecurityScopes(heldScopes);
            if (cancelled) {
                UPDeliverCancel(real, strongController);
                return;
            }
            if (error || results.count == 0) {
                UPShowErrorAndCancel(strongController, savedPresenter, real, error.localizedDescription ?: @"تعذّر تجهيز الملفات.");
                return;
            }
            UPDeliverURLs(real, strongController, results);
        });
        return;
    }

    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:@"تم اختيار مجلد"
                                            message:@"اختر الطريقة المناسبة (الملفات المخفية مثل .github و main.yml مدعومة):"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UIDocumentPickerViewController *strongController = controller;

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع مباشرة إلى GitHub (API)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPPresentGitHubUploaderFromPicker(strongController, savedPresenter, real, urls, nil, heldScopes);
    }]];

    if (urls.count == 1 && UPURLIsRealDirectory(urls.firstObject)) {
        [sheet addAction:[UIAlertAction actionWithTitle:@"تصفح الملفات المخفية بالداخل (.github)"
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
            UPPresentHiddenBrowser(strongController, savedPresenter, real, origAsCopy, urls.firstObject, heldScopes);
        }]];
    }

    [sheet addAction:[UIAlertAction actionWithTitle:@"ضغط المجلد كـ ZIP ورفعه (يحفظ .github)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        __block BOOL hasDirectFiles = NO;
        UPRunWithLoading(strongController, savedPresenter, @"جاري ضغط المجلد والتحقق من سلامة الـ ZIP...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *out = [NSMutableArray array];
            for (NSUInteger i = 0; i < urls.count; i++) {
                NSURL *u = urls[i];
                if (UPURLIsRealDirectory(u)) {
                    NSURL *zip = UPZipFolderToTemp(u, batchDir, i, token, outError);
                    if (!zip) {
                        [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                        return nil;
                    }
                    [out addObject:zip];
                } else if (origAsCopy) {
                    NSURL *copied = UPCopyFileSafely(u, batchDir, i, token, outError);
                    if (!copied) {
                        [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                        return nil;
                    }
                    [out addObject:copied];
                } else {
                    hasDirectFiles = YES;
                    [out addObject:u];
                }
            }
            return out;
        }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
            if (cancelled) {
                UPStopSecurityScopes(heldScopes);
                UPDeliverCancel(real, strongController);
                return;
            }
            if (error || results.count == 0) {
                UPStopSecurityScopes(heldScopes);
                UPShowErrorAndCancel(strongController, savedPresenter, real, error.localizedDescription ?: @"تعذّر ضغط المجلد.");
                return;
            }
            if (hasDirectFiles) {
                UPStoreRetainedScopeBatch(heldScopes);
            } else {
                UPStopSecurityScopes(heldScopes);
            }
            UPDeliverURLs(real, strongController, results);
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع جميع الملفات بداخله (تشمل المخفية)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPRunWithLoading(strongController, savedPresenter, @"جاري قراءة كل الملفات والمخفية...", ^NSArray<NSURL *> *(UPCancelToken *token, NSError **outError) {
            NSMutableArray<NSURL *> *all = [NSMutableArray array];
            for (NSURL *u in urls) {
                if (token.cancelled) {
                    if (outError) *outError = UPCancelledError();
                    return nil;
                }
                if (UPURLIsRealDirectory(u)) {
                    [all addObjectsFromArray:UPCollectFilesInFolder(u, YES, token)];
                } else {
                    [all addObject:u];
                }
            }
            if (token.cancelled) {
                if (outError) *outError = UPCancelledError();
                return nil;
            }
            if (all.count == 0) {
                if (outError) {
                    *outError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                    code:-5
                                                userInfo:@{NSLocalizedDescriptionKey: @"المجلد المختار فارغ ولا يحتوي على ملفات."}];
                }
                return nil;
            }
            if (!origAsCopy) {
                return all;
            }
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *copied = [NSMutableArray arrayWithCapacity:all.count];
            for (NSUInteger i = 0; i < all.count; i++) {
                NSURL *cp = UPCopyFileSafely(all[i], batchDir, i, token, outError);
                if (!cp) {
                    [[NSFileManager defaultManager] removeItemAtURL:batchDir error:nil];
                    return nil;
                }
                [copied addObject:cp];
            }
            return copied;
        }, ^(NSArray<NSURL *> *results, NSError *error, BOOL cancelled) {
            if (cancelled) {
                UPStopSecurityScopes(heldScopes);
                UPDeliverCancel(real, strongController);
                return;
            }
            if (error || results.count == 0) {
                UPStopSecurityScopes(heldScopes);
                UPShowErrorAndCancel(strongController, savedPresenter, real, error.localizedDescription ?: @"تعذّر قراءة ملفات المجلد.");
                return;
            }
            if (origAsCopy) {
                UPStopSecurityScopes(heldScopes);
            } else {
                UPStoreRetainedScopeBatch(heldScopes);
            }
            UPDeliverURLs(real, strongController, results);
        });
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"تمرير المجلد الأصلي كما هو"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPStoreRetainedScopeBatch(heldScopes);
        UPDeliverURLs(real, strongController, urls);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                              style:UIAlertActionStyleCancel
                                            handler:^(UIAlertAction *action) {
        UPStopSecurityScopes(heldScopes);
        UPDeliverCancel(real, strongController);
    }]];

    UPPresentWhenReady(strongController, savedPresenter, sheet, nil, ^{
        UPStoreRetainedScopeBatch(heldScopes);
        UPDeliverURLs(real, strongController, urls);
    }, 15);
}

@end

// MARK: - Type-Safe Runtime Checks & PAC-Safe Logos Hook Groups

static BOOL UPMethodIsBoolGetter(Class cls, SEL sel) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 2) return NO;
    char ret[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    return (ret[0] == 'B' || ret[0] == 'c');
}

static BOOL UPMethodIsVoidObjSetter(Class cls, SEL sel) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 3) return NO;
    char ret[16] = {0};
    char arg[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    method_getArgumentType(m, 2, arg, sizeof(arg));
    return (ret[0] == 'v' && arg[0] == '@');
}

@interface DOCConfiguration : NSObject
- (void)setExcludedContentTypes:(NSArray<UTType *> *)types;
- (void)setExcludedDocumentContentTypes:(NSArray<UTType *> *)types;
- (BOOL)showsHiddenFiles;
@end

@interface FPItem : NSObject
- (BOOL)isHidden;
- (NSString *)filename;
@end

%group DOCExcludedContentTypesGroup
%hook DOCConfiguration
- (void)setExcludedContentTypes:(NSArray<UTType *> *)types {
    %orig(@[]);
}
%end
%end

%group DOCExcludedDocumentContentTypesGroup
%hook DOCConfiguration
- (void)setExcludedDocumentContentTypes:(NSArray<UTType *> *)types {
    %orig(@[]);
}
%end
%end

%group DOCShowsHiddenGroup
%hook DOCConfiguration
- (BOOL)showsHiddenFiles {
    return YES;
}
%end
%end

%group FPItemHiddenGroup
%hook FPItem
- (BOOL)isHidden {
    BOOL orig = %orig;
    if (!orig || !gUPEnableHiddenFileHooks) return orig;
    if ([self respondsToSelector:@selector(filename)]) {
        NSString *name = [self filename];
        if ([name isKindOfClass:[NSString class]] &&
            UPIsHiddenDotName(name) && !UPIsSystemJunkName(name)) {
            return NO;
        }
    }
    return orig;
}
%end
%end

%group HiddenFilesGroup
%hook NSFileManager
- (NSArray<NSURL *> *)contentsOfDirectoryAtURL:(NSURL *)url
                    includingPropertiesForKeys:(NSArray<NSURLResourceKey> *)keys
                                       options:(NSDirectoryEnumerationOptions)mask
                                         error:(NSError * __autoreleasing *)error {
    BOOL hadSkip = (mask & NSDirectoryEnumerationSkipsHiddenFiles) != 0;
    if (gUPEnableHiddenFileHooks && hadSkip) {
        NSArray<NSURL *> *all = %orig(url, keys, mask & ~NSDirectoryEnumerationSkipsHiddenFiles, error);
        if (!all) return nil;
        NSMutableArray<NSURL *> *filtered = [NSMutableArray arrayWithCapacity:all.count];
        for (NSURL *u in all) {
            if (!UPIsSystemJunkName(u.lastPathComponent)) {
                [filtered addObject:u];
            }
        }
        return [filtered copy];
    }
    return %orig;
}

- (NSDirectoryEnumerator<NSURL *> *)enumeratorAtURL:(NSURL *)url
                         includingPropertiesForKeys:(NSArray<NSURLResourceKey> *)keys
                                            options:(NSDirectoryEnumerationOptions)mask
                                       errorHandler:(BOOL (^)(NSURL *url, NSError *error))handler {
    if (gUPEnableHiddenFileHooks && (mask & NSDirectoryEnumerationSkipsHiddenFiles) != 0) {
        return %orig(url, keys, mask & ~NSDirectoryEnumerationSkipsHiddenFiles, handler);
    }
    return %orig;
}
%end

%hook NSURL
- (BOOL)getResourceValue:(id __autoreleasing *)value
                  forKey:(NSURLResourceKey)key
                   error:(NSError * __autoreleasing *)error {
    BOOL ok = %orig;
    if (!ok || !gUPEnableHiddenFileHooks || !value || !key || !self.isFileURL) {
        return ok;
    }
    if (key == NSURLIsHiddenKey || [key isEqualToString:NSURLIsHiddenKey]) {
        NSString *name = self.lastPathComponent;
        if (UPIsHiddenDotName(name) && !UPIsSystemJunkName(name)) {
            *value = @NO;
        }
    }
    return ok;
}

- (NSDictionary<NSURLResourceKey, id> *)resourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys
                                                        error:(NSError * __autoreleasing *)error {
    NSDictionary<NSURLResourceKey, id> *orig = %orig;
    if (!gUPEnableHiddenFileHooks || !orig || !self.isFileURL) return orig;
    if (![keys containsObject:NSURLIsHiddenKey]) return orig;
    NSNumber *hid = orig[NSURLIsHiddenKey];
    if (!hid || !hid.boolValue) return orig;
    NSString *name = self.lastPathComponent;
    if (UPIsHiddenDotName(name) && !UPIsSystemJunkName(name)) {
        NSMutableDictionary<NSURLResourceKey, id> *mut = [orig mutableCopy];
        mut[NSURLIsHiddenKey] = @NO;
        return [mut copy];
    }
    return orig;
}
%end
%end

static void UPEnsureDOCHooked(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        if (!objc_getClass("DOCConfiguration")) {
            dlopen("/System/Library/PrivateFrameworks/DocumentManagerCore.framework/DocumentManagerCore", RTLD_LAZY);
        }
        if (!objc_getClass("DOCConfiguration")) {
            dlopen("/System/Library/PrivateFrameworks/DocumentManager.framework/DocumentManager", RTLD_LAZY);
        }
        Class docCls = objc_getClass("DOCConfiguration");
        if (docCls) {
            if (UPMethodIsVoidObjSetter(docCls, @selector(setExcludedContentTypes:))) {
                %init(DOCExcludedContentTypesGroup);
                UPLog(@"Hooked DOCConfiguration setExcludedContentTypes:");
            }
            if (UPMethodIsVoidObjSetter(docCls, @selector(setExcludedDocumentContentTypes:))) {
                %init(DOCExcludedDocumentContentTypesGroup);
                UPLog(@"Hooked DOCConfiguration setExcludedDocumentContentTypes:");
            }
            if (UPMethodIsBoolGetter(docCls, @selector(showsHiddenFiles))) {
                %init(DOCShowsHiddenGroup);
                UPLog(@"Hooked DOCConfiguration showsHiddenFiles");
            }
        }
    });
}

static void UPEnsureFPItemHooked(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        if (!objc_getClass("FPItem")) {
            dlopen("/System/Library/Frameworks/FileProvider.framework/FileProvider", RTLD_LAZY);
        }
        Class fpCls = objc_getClass("FPItem");
        if (fpCls && UPMethodIsBoolGetter(fpCls, @selector(isHidden))) {
            %init(FPItemHiddenGroup);
            UPLog(@"Hooked FPItem isHidden");
        }
    });
}

// MARK: - Picker Factory

static BOOL UPDetermineIsExport(UIDocumentPickerViewController *picker) {
    if ([objc_getAssociatedObject(picker, &kIsExportPickerKey) boolValue]) {
        return YES;
    }
    if ([objc_getAssociatedObject(picker, &kIsOpenPickerKey) boolValue]) {
        return NO;
    }
    UIDocumentPickerMode mode = picker.documentPickerMode;
    return (mode == UIDocumentPickerModeExportToService || mode == UIDocumentPickerModeMoveToService);
}

static BOOL UPDetermineOrigAsCopy(UIDocumentPickerViewController *picker) {
    NSNumber *stored = objc_getAssociatedObject(picker, &kOrigAsCopyKey);
    if (stored) return stored.boolValue;
    return (picker.documentPickerMode == UIDocumentPickerModeImport);
}

static UIDocumentPickerViewController *UPBuildReplacementPicker(UIDocumentPickerViewController *origPicker,
                                                                UIViewController *presenter,
                                                                id<UIDocumentPickerDelegate> realDelegate,
                                                                BOOL origAsCopy,
                                                                BOOL folderMode,
                                                                BOOL openHiddenAfterPick,
                                                                BOOL openGitHubAfterPick) {
    UPEnsureDOCHooked();
    NSArray<UTType *> *types = folderMode ? UPFolderOnlyUTTypes() : UPFileOnlyUTTypes();

    gUPInsideFactory = YES;
    UIDocumentPickerViewController *newPicker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:NO];
    gUPInsideFactory = NO;

    newPicker.allowsMultipleSelection = !folderMode;

    UIModalPresentationStyle style = origPicker.modalPresentationStyle;
    if (style == UIModalPresentationPopover) {
        UIPopoverPresentationController *origPop = origPicker.popoverPresentationController;
        if (origPop && (origPop.sourceView || origPop.barButtonItem)) {
            newPicker.modalPresentationStyle = UIModalPresentationPopover;
            UIPopoverPresentationController *newPop = newPicker.popoverPresentationController;
            newPop.sourceView = origPop.sourceView;
            newPop.sourceRect = origPop.sourceRect;
            newPop.barButtonItem = origPop.barButtonItem;
            newPop.permittedArrowDirections = origPop.permittedArrowDirections;
        } else {
            newPicker.modalPresentationStyle = UIModalPresentationPageSheet;
        }
    } else {
        newPicker.modalPresentationStyle = style;
    }

    if (origPicker.directoryURL) {
        newPicker.directoryURL = origPicker.directoryURL;
    }
    if ([newPicker respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
        newPicker.shouldShowFileExtensions = YES;
    }

    UPPickerSafeProxy *proxy = [[UPPickerSafeProxy alloc] init];
    proxy.realDelegate = realDelegate;
    proxy.hostPresenter = presenter;

    objc_setAssociatedObject(newPicker, &kProxyKey, proxy, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kOrigAsCopyKey, @(origAsCopy), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kOriginalPickerKey, origPicker, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kIsFolderModeKey, @(folderMode), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kOpenHiddenBrowserAfterPickKey, @(openHiddenAfterPick), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kOpenGitHubUploaderAfterPickKey, @(openGitHubAfterPick), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(newPicker, &kIsOpenPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    newPicker.delegate = proxy;

    UPWeakBox *presBox = objc_getAssociatedObject(origPicker, &kOrigPresentationDelegateBoxKey);
    id<UIAdaptivePresentationControllerDelegate> presDel = presBox.value ?: origPicker.presentationController.delegate;
    if (presDel) {
        UPWeakBox *newBox = [[UPWeakBox alloc] init];
        newBox.value = presDel;
        objc_setAssociatedObject(newPicker, &kOrigPresentationDelegateBoxKey, newBox, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        newPicker.presentationController.delegate = presDel;
    }

    UPLog(@"Built replacement picker folderMode=%d hidden=%d github=%d origAsCopy=%d",
          folderMode, openHiddenAfterPick, openGitHubAfterPick, origAsCopy);
    return newPicker;
}

// MARK: - Blur Draggable Floating Mode-Switch Banner (UP4.1)

@interface UPBannerHelper : NSObject
@property (nonatomic, weak) UIDocumentPickerViewController *picker;
@property (nonatomic, weak) UIView *pillView;
@property (nonatomic, strong) NSLayoutConstraint *centerXConstraint;
@property (nonatomic, strong) NSLayoutConstraint *bottomConstraint;
- (void)switchToFiles:(id)sender;
- (void)switchToHiddenBrowser:(id)sender;
- (void)switchToGitHub:(id)sender;
- (void)switchToFolder:(id)sender;
- (void)hideBanner:(id)sender;
- (void)handlePan:(UIPanGestureRecognizer *)pan;
- (void)clampIntoSafeArea;
@end

@implementation UPBannerHelper

- (void)switchModeFolder:(BOOL)folderMode openHidden:(BOOL)openHidden openGitHub:(BOOL)openGitHub {
    UIDocumentPickerViewController *current = self.picker;
    if (!current || current.isBeingDismissed) return;
    UIViewController *presenter = current.presentingViewController;
    if (!presenter) return;

    UIDocumentPickerViewController *origPicker = UPCallbackController(current);
    // Strongly capture realDelegate across dismiss/re-present transition so weak reference is not dropped
    id<UIDocumentPickerDelegate> strongDelegate = UPUnwrapDelegate(current) ?: UPUnwrapDelegate(origPicker);
    BOOL origAsCopy = UPDetermineOrigAsCopy(current);

    UIDocumentPickerViewController *replacement =
        UPBuildReplacementPicker(origPicker, presenter, strongDelegate, origAsCopy, folderMode, openHidden, openGitHub);

    [current dismissViewControllerAnimated:YES completion:^{
        UPPresentOnHostWhenReady(presenter, replacement, YES, nil, ^{
            UPDeliverCancel(strongDelegate, origPicker);
        }, 25);
    }];
}

- (void)switchToFiles:(id)sender {
    [self switchModeFolder:NO openHidden:NO openGitHub:NO];
}

- (void)switchToHiddenBrowser:(id)sender {
    [self switchModeFolder:YES openHidden:YES openGitHub:NO];
}

- (void)switchToGitHub:(id)sender {
    UIDocumentPickerViewController *current = self.picker;
    if (!current || current.isBeingDismissed) return;
    UIAlertController *ask =
        [UIAlertController alertControllerWithTitle:@"رفع إلى GitHub (API)"
                                            message:@"اختر نوع العناصر المراد رفعها:"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(ask);
    [ask addAction:[UIAlertAction actionWithTitle:@"ملفات (ملف واحد أو عدة ملفات)"
                                            style:UIAlertActionStyleDefault
                                          handler:^(UIAlertAction *action) {
        [self switchModeFolder:NO openHidden:NO openGitHub:YES];
    }]];
    [ask addAction:[UIAlertAction actionWithTitle:@"مجلد كامل (مع .github)"
                                            style:UIAlertActionStyleDefault
                                          handler:^(UIAlertAction *action) {
        [self switchModeFolder:YES openHidden:NO openGitHub:YES];
    }]];
    [ask addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                            style:UIAlertActionStyleCancel
                                          handler:nil]];
    UPPresentOnHostWhenReady(current, ask, YES, nil, nil, 10);
}

- (void)switchToFolder:(id)sender {
    UIDocumentPickerViewController *current = self.picker;
    BOOL keepGitHub = current ? [objc_getAssociatedObject(current, &kOpenGitHubUploaderAfterPickKey) boolValue] : NO;
    [self switchModeFolder:YES openHidden:NO openGitHub:keepGitHub];
}

- (void)hideBanner:(id)sender {
    self.pillView.hidden = YES;
}

- (void)clampIntoSafeArea {
    UIDocumentPickerViewController *picker = self.picker;
    UIView *pill = self.pillView;
    if (!picker || !pill || !picker.viewIfLoaded) return;
    CGRect safe = picker.view.safeAreaLayoutGuide.layoutFrame;
    if (CGRectGetWidth(safe) < 100.0 || CGRectGetHeight(safe) < 100.0) return;

    CGFloat pillW = CGRectGetWidth(pill.bounds) > 0 ? CGRectGetWidth(pill.bounds) : 280.0;
    CGFloat pillH = CGRectGetHeight(pill.bounds) > 0 ? CGRectGetHeight(pill.bounds) : 34.0;
    CGFloat maxDX = MAX(0.0, (CGRectGetWidth(safe) - pillW) * 0.5 - 8.0);
    CGFloat maxUp = MAX(8.0, CGRectGetHeight(safe) - pillH - 16.0);

    self.centerXConstraint.constant = MIN(MAX(self.centerXConstraint.constant, -maxDX), maxDX);
    self.bottomConstraint.constant = MIN(MAX(self.bottomConstraint.constant, -maxUp), -8.0);
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIDocumentPickerViewController *picker = self.picker;
    UIView *pill = self.pillView;
    if (!picker || !pill || !picker.viewIfLoaded) return;

    if (pan.state == UIGestureRecognizerStateChanged) {
        CGPoint delta = [pan translationInView:picker.view];
        self.centerXConstraint.constant += delta.x;
        self.bottomConstraint.constant += delta.y;
        [self clampIntoSafeArea];
        [pan setTranslation:CGPointZero inView:picker.view];
    } else if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setDouble:(double)self.centerXConstraint.constant forKey:kUPBannerOffsetXKey];
        [ud setDouble:(double)self.bottomConstraint.constant forKey:kUPBannerOffsetBottomKey];
    }
}

@end

static UIButton *UPMakePillButton(NSString *title, UIColor *bgColor, id target, SEL action) {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btn.backgroundColor = bgColor;
    btn.titleLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
    btn.layer.cornerRadius = 11.0;
    btn.contentEdgeInsets = UIEdgeInsetsMake(3, 7, 3, 7);
    [btn addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

static void UPAttachBannerIfNeeded(UIDocumentPickerViewController *picker) {
    if (!picker.viewIfLoaded || !picker.viewIfLoaded.window) return;
    UIView *existing = [picker.view viewWithTag:kUPBannerTag];
    if (existing) {
        [picker.view bringSubviewToFront:existing];
        return;
    }

    BOOL isManaged = [objc_getAssociatedObject(picker, &kBypassChooserKey) boolValue];
    BOOL isFolderMode = [objc_getAssociatedObject(picker, &kIsFolderModeKey) boolValue];
    BOOL openHidden = [objc_getAssociatedObject(picker, &kOpenHiddenBrowserAfterPickKey) boolValue];
    BOOL openGitHub = [objc_getAssociatedObject(picker, &kOpenGitHubUploaderAfterPickKey) boolValue];

    UPBannerHelper *helper = [[UPBannerHelper alloc] init];
    helper.picker = picker;

    UIBlurEffect *blur = [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemChromeMaterial];
    UIVisualEffectView *pill = [[UIVisualEffectView alloc] initWithEffect:blur];
    pill.tag = kUPBannerTag;
    pill.translatesAutoresizingMaskIntoConstraints = NO;
    pill.layer.cornerRadius = 16.0;
    pill.layer.masksToBounds = YES;
    pill.layer.borderWidth = 0.5;
    pill.layer.borderColor = [[UIColor separatorColor] colorWithAlphaComponent:0.5].CGColor;
    pill.layer.zPosition = 9999;
    helper.pillView = pill;

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:helper action:@selector(handlePan:)];
    [pill addGestureRecognizer:pan];

    UIStackView *stack = [[UIStackView alloc] init];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisHorizontal;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = 4.0;

    UILabel *label = [[UILabel alloc] init];
    label.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightSemibold];
    label.textColor = [UIColor labelColor];
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    if (isManaged && openGitHub) {
        label.text = isFolderMode ? @"GH مجلد" : @"GH ملفات";
    } else if (isManaged && openHidden) {
        label.text = @"UP4 مخفي";
    } else if (isManaged && isFolderMode) {
        label.text = @"UP4 مجلد";
    } else if (isManaged) {
        label.text = @"UP4 ملفات";
    } else {
        label.text = @"UP4.1.1";
    }
    [stack addArrangedSubview:label];

    if (!isManaged || isFolderMode || openGitHub) {
        [stack addArrangedSubview:UPMakePillButton(@"ملفات", [UIColor systemBlueColor], helper, @selector(switchToFiles:))];
    }
    if (!isManaged || !openHidden) {
        [stack addArrangedSubview:UPMakePillButton(@"مخفي", [UIColor systemPurpleColor], helper, @selector(switchToHiddenBrowser:))];
    }
    [stack addArrangedSubview:UPMakePillButton(@"GitHub", [UIColor systemIndigoColor], helper, @selector(switchToGitHub:))];
    if (!isManaged || !isFolderMode || openHidden || openGitHub) {
        [stack addArrangedSubview:UPMakePillButton(@"مجلد", [UIColor systemGreenColor], helper, @selector(switchToFolder:))];
    }

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [closeBtn setTitle:@"×" forState:UIControlStateNormal];
    [closeBtn setTitleColor:[UIColor secondaryLabelColor] forState:UIControlStateNormal];
    closeBtn.titleLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightBold];
    closeBtn.contentEdgeInsets = UIEdgeInsetsMake(0, 3, 0, 2);
    [closeBtn addTarget:helper action:@selector(hideBanner:) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:closeBtn];

    [pill.contentView addSubview:stack];
    [picker.view addSubview:pill];

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    CGFloat savedX = [ud objectForKey:kUPBannerOffsetXKey] ? (CGFloat)[ud doubleForKey:kUPBannerOffsetXKey] : 0.0;
    CGFloat savedBottom = [ud objectForKey:kUPBannerOffsetBottomKey] ? (CGFloat)[ud doubleForKey:kUPBannerOffsetBottomKey] : -58.0;

    NSLayoutConstraint *centerX = [pill.centerXAnchor constraintEqualToAnchor:picker.view.safeAreaLayoutGuide.centerXAnchor constant:savedX];
    NSLayoutConstraint *bottom = [pill.bottomAnchor constraintEqualToAnchor:picker.view.safeAreaLayoutGuide.bottomAnchor constant:savedBottom];
    helper.centerXConstraint = centerX;
    helper.bottomConstraint = bottom;

    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:pill.contentView.leadingAnchor constant:9.0],
        [stack.trailingAnchor constraintEqualToAnchor:pill.contentView.trailingAnchor constant:-6.0],
        [stack.topAnchor constraintEqualToAnchor:pill.contentView.topAnchor constant:4.0],
        [stack.bottomAnchor constraintEqualToAnchor:pill.contentView.bottomAnchor constant:-4.0],
        centerX,
        bottom,
        [pill.widthAnchor constraintLessThanOrEqualToAnchor:picker.view.widthAnchor constant:-12.0],
    ]];

    objc_setAssociatedObject(picker, &kBannerHelperKey, helper, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [picker.view bringSubviewToFront:pill];
}

// MARK: - App-Level Picker & Share Sheet Interception Group

%group PickerUIGroup

%hook UIActivityViewController

- (instancetype)initWithActivityItems:(NSArray *)activityItems
                applicationActivities:(NSArray<__kindof UIActivity *> *)applicationActivities {
    if (activityItems.count > 0) {
        BOOL alreadyAdded = NO;
        for (UIActivity *act in applicationActivities) {
            if ([act isKindOfClass:[UPGitHubUploadActivity class]]) {
                alreadyAdded = YES;
                break;
            }
        }
        if (!alreadyAdded) {
            NSMutableArray<UIActivity *> *augmented =
                [NSMutableArray arrayWithArray:(applicationActivities ?: @[])];
            [augmented addObject:[[UPGitHubUploadActivity alloc] init]];
            return %orig(activityItems, augmented);
        }
    }
    return %orig;
}

- (instancetype)initWithActivityItemsConfiguration:(id<UIActivityItemsConfigurationReading>)activityItemsConfiguration {
    if (activityItemsConfiguration &&
        [activityItemsConfiguration respondsToSelector:@selector(itemProvidersForActivityItemsConfiguration)]) {
        NSArray<NSItemProvider *> *providers = activityItemsConfiguration.itemProvidersForActivityItemsConfiguration;
        if ([providers isKindOfClass:[NSArray class]] && providers.count > 0) {
            UPLog(@"Intercepted initWithActivityItemsConfiguration: providers=%lu", (unsigned long)providers.count);
            return [self initWithActivityItems:providers
                         applicationActivities:@[[[UPGitHubUploadActivity alloc] init]]];
        }
    }
    UPLog(@"initWithActivityItemsConfiguration: passed through (no providers)");
    return %orig;
}

%end

%hook UIDocumentPickerViewController

- (instancetype)initForOpeningContentTypes:(NSArray<UTType *> *)contentTypes asCopy:(BOOL)asCopy {
    self = %orig;
    if (self && !gUPInsideFactory) {
        objc_setAssociatedObject(self, &kIsOpenPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(self, &kOrigAsCopyKey, @(asCopy), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        UPLog(@"Intercepted initForOpeningContentTypes:asCopy:%d", asCopy);
    }
    return self;
}

- (instancetype)initForOpeningContentTypes:(NSArray<UTType *> *)contentTypes {
    self = %orig;
    if (self && !gUPInsideFactory) {
        objc_setAssociatedObject(self, &kIsOpenPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(self, &kOrigAsCopyKey, @(NO), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        UPLog(@"Intercepted initForOpeningContentTypes:");
    }
    return self;
}

- (instancetype)initWithDocumentTypes:(NSArray<NSString *> *)allowedUTIs inMode:(UIDocumentPickerMode)mode {
    self = %orig;
    if (self && !gUPInsideFactory) {
        if (mode == UIDocumentPickerModeImport || mode == UIDocumentPickerModeOpen) {
            objc_setAssociatedObject(self, &kIsOpenPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            objc_setAssociatedObject(self, &kOrigAsCopyKey, @(mode == UIDocumentPickerModeImport), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        } else {
            objc_setAssociatedObject(self, &kIsExportPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        UPLog(@"Intercepted initWithDocumentTypes:inMode:%ld", (long)mode);
    }
    return self;
}

- (instancetype)initForExportingURLs:(NSArray<NSURL *> *)urls asCopy:(BOOL)asCopy {
    self = %orig;
    if (self && !gUPInsideFactory) {
        objc_setAssociatedObject(self, &kIsExportPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return self;
}

- (instancetype)initForExportingURLs:(NSArray<NSURL *> *)urls {
    self = %orig;
    if (self && !gUPInsideFactory) {
        objc_setAssociatedObject(self, &kIsExportPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return self;
}

- (instancetype)initWithURL:(NSURL *)url inMode:(UIDocumentPickerMode)mode {
    self = %orig;
    if (self && !gUPInsideFactory) {
        if (mode == UIDocumentPickerModeExportToService || mode == UIDocumentPickerModeMoveToService) {
            objc_setAssociatedObject(self, &kIsExportPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    return self;
}

- (instancetype)initWithURLs:(NSArray<NSURL *> *)urls inMode:(UIDocumentPickerMode)mode {
    self = %orig;
    if (self && !gUPInsideFactory) {
        if (mode == UIDocumentPickerModeExportToService || mode == UIDocumentPickerModeMoveToService) {
            objc_setAssociatedObject(self, &kIsExportPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    return self;
}

- (void)setAllowsMultipleSelection:(BOOL)allowsMultipleSelection {
    if ([objc_getAssociatedObject(self, &kIsFolderModeKey) boolValue]) {
        %orig(NO);
        return;
    }
    %orig(allowsMultipleSelection);
}

- (void)viewDidAppear:(BOOL)animated {
    %orig;
    if (!UPDetermineIsExport(self)) {
        UPAttachBannerIfNeeded(self);
        __weak UIDocumentPickerViewController *weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            UIDocumentPickerViewController *strongSelf = weakSelf;
            if (strongSelf && !UPDetermineIsExport(strongSelf)) {
                UPAttachBannerIfNeeded(strongSelf);
                UPBannerHelper *helper = objc_getAssociatedObject(strongSelf, &kBannerHelperKey);
                [helper clampIntoSafeArea];
            }
        });
    }
}

- (void)viewDidLayoutSubviews {
    %orig;
    UIView *existing = [self.view viewWithTag:kUPBannerTag];
    if (existing) {
        [self.view bringSubviewToFront:existing];
        UPBannerHelper *helper = objc_getAssociatedObject(self, &kBannerHelperKey);
        [helper clampIntoSafeArea];
    }
}

%end

%hook UIViewController

- (void)presentViewController:(UIViewController *)viewControllerToPresent
                     animated:(BOOL)flag
                   completion:(void (^)(void))completion {
    if ([objc_getAssociatedObject(viewControllerToPresent, &kInternalAlertKey) boolValue]) {
        %orig;
        return;
    }
    if (![viewControllerToPresent isKindOfClass:[UIDocumentPickerViewController class]]) {
        %orig;
        return;
    }

    UIDocumentPickerViewController *picker = (UIDocumentPickerViewController *)viewControllerToPresent;
    if ([objc_getAssociatedObject(picker, &kBypassChooserKey) boolValue]) {
        %orig;
        return;
    }
    if (UPDetermineIsExport(picker)) {
        UPLog(@"Skipping export/move picker");
        %orig;
        return;
    }
    if ([objc_getAssociatedObject(picker, &kChooserScheduledKey) boolValue]) {
        return;
    }
    objc_setAssociatedObject(picker, &kChooserScheduledKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    BOOL origAsCopy = UPDetermineOrigAsCopy(picker);
    UPLog(@"Intercepted presentViewController for picker (origAsCopy=%d)", origAsCopy);
    UIViewController *presenter = self;

    UIAlertController *chooser =
        [UIAlertController alertControllerWithTitle:@"UnrestrictedPicker 4.1.1"
                                            message:@"اختر الوضع المناسب:"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(chooser);

    void (^fallbackToOriginal)(void) = ^{
        objc_setAssociatedObject(picker, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        UIViewController *topHost = UPFindHostViewController(nil, presenter);
        if (topHost && !topHost.presentedViewController && !topHost.isBeingDismissed) {
            [topHost presentViewController:picker animated:flag completion:completion];
        } else if (presenter && !presenter.presentedViewController && !presenter.isBeingDismissed) {
            [presenter presentViewController:picker animated:flag completion:completion];
        } else {
            UPLog(@"fallbackToOriginal: no free host VC (presenter=%@ presented=%@ dismissing=%d)",
                  presenter, presenter.presentedViewController, presenter.isBeingDismissed);
            id<UIDocumentPickerDelegate> del = UPUnwrapDelegate(picker);
            UPCallDelegateCancelDirect(del, picker);
            if (completion) {
                completion();
            }
        }
    };

    [chooser addAction:[UIAlertAction actionWithTitle:@"رفع ملفات مباشرة إلى GitHub (API)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *ghFilesPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, NO, NO, YES);
        UPPresentOnHostWhenReady(presenter, ghFilesPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"رفع مجلد مباشرة إلى GitHub (API)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *ghFolderPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, YES, NO, YES);
        UPPresentOnHostWhenReady(presenter, ghFolderPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"ملفات (كل الصيغ + تحديد متعدد)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *filesPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, NO, NO, NO);
        UPPresentOnHostWhenReady(presenter, filesPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"تصفح الملفات المخفية (.github و main.yml)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *hiddenRootPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, YES, YES, NO);
        UPPresentOnHostWhenReady(presenter, hiddenRootPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"مجلد كامل (GitHub API / ZIP / ملفات)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *folderPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, YES, NO, NO);
        UPPresentOnHostWhenReady(presenter, folderPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                                style:UIAlertActionStyleCancel
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UPCallDelegateCancelDirect(realDelegate, picker);
        if (completion) {
            completion();
        }
    }]];

    if (self.isBeingDismissed || self.presentedViewController != nil) {
        UPLog(@"Presenter busy; deferring chooser alert");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UIViewController *topHost = UPFindHostViewController(nil, presenter);
            UPPresentOnHostWhenReady(topHost ?: presenter, chooser, YES, nil, fallbackToOriginal, 25);
        });
        return;
    }

    %orig(chooser, YES, nil);
}

%end

%end

// MARK: - Constructor with System-Wide Safe Filtering

static BOOL UPShouldEnableHiddenFileHooks(NSString *bundleID) {
    return ([bundleID isEqualToString:@"com.apple.DocumentsApp"] ||
            [bundleID hasPrefix:@"com.apple.DocumentManager"] ||
            [bundleID hasPrefix:@"com.apple.FileProvider"] ||
            [bundleID hasPrefix:@"com.apple.CloudDocs"]);
}

%ctor {
    NSString *bundleID = [NSBundle mainBundle].bundleIdentifier;
    NSString *procName = [NSProcessInfo processInfo].processName ?: @"";
    if (!bundleID) return;

    if ([bundleID isEqualToString:@"com.apple.springboard"] ||
        [bundleID isEqualToString:@"com.apple.backboardd"] ||
        [bundleID isEqualToString:@"com.apple.assertiond"] ||
        [bundleID isEqualToString:@"com.apple.runningboardd"] ||
        [bundleID isEqualToString:@"com.apple.PosterBoard"] ||
        [bundleID isEqualToString:@"com.apple.Spotlight"] ||
        [bundleID isEqualToString:@"com.apple.mediaserverd"] ||
        [bundleID isEqualToString:@"com.apple.cfprefsd"] ||
        [bundleID isEqualToString:@"com.apple.locationd"] ||
        [bundleID isEqualToString:@"com.apple.fileproviderd"] ||
        [bundleID isEqualToString:@"com.apple.bird"] ||
        [bundleID hasPrefix:@"com.apple.WebKit."] ||
        [procName isEqualToString:@"fileproviderd"] ||
        [procName isEqualToString:@"bird"] ||
        [procName isEqualToString:@"SpringBoard"] ||
        [procName isEqualToString:@"backboardd"] ||
        [procName isEqualToString:@"launchd"]) {
        return;
    }

    BOOL enableHidden = UPShouldEnableHiddenFileHooks(bundleID);
    if (enableHidden) {
        gUPEnableHiddenFileHooks = YES;
        %init(HiddenFilesGroup);
        UPEnsureFPItemHooked();
        UPEnsureDOCHooked();
    } else if (objc_getClass("DOCConfiguration")) {
        UPEnsureDOCHooked();
    }

    BOOL isExt = UPBundleIsAppExtension();
    if (objc_getClass("UIDocumentPickerViewController") && objc_getClass("UIViewController")) {
        %init(PickerUIGroup);
    }

    UPLog(@"Loaded v4.1.1 in %@ (ext=%d hiddenHooks=%d)", bundleID, isExt, enableHidden);
}
