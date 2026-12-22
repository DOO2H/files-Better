#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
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
static char kBannerHelperKey;
static char kInternalAlertKey;
static char kOrigPresentationDelegateBoxKey;
static char kChooserScheduledKey;

static BOOL gUPInsideFactory = NO;
static BOOL gUPEnableHiddenFileHooks = NO;

static const NSInteger kUPBannerTag = 0x55503331;
static NSString *const kUPBannerOffsetXKey = @"UPBannerOffsetX_v31";
static NSString *const kUPBannerOffsetBottomKey = @"UPBannerOffsetBottom_v31";
static const unsigned long long kUPMaxTempCacheBytes = 500ULL * 1024ULL * 1024ULL;
static const unsigned long long kUPMaxStageBytes = 250ULL * 1024ULL * 1024ULL;

// MARK: - Core Utility Boxes

@interface UPWeakBox : NSObject
@property (nonatomic, weak) id value;
@end

@implementation UPWeakBox
@end

@interface UPCancelToken : NSObject
@property (atomic, assign) BOOL cancelled;
@end

@implementation UPCancelToken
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
    return (name.length > 1 && [name hasPrefix:@"."]);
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

// MARK: - Unified Security Scopes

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
    NSNumber *isPkg = nil;
    [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
    [url getResourceValue:&isPkg forKey:NSURLIsPackageKey error:nil];
    return isDir.boolValue && !isPkg.boolValue;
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

// Bounded scan to avoid stalling on huge folders or non-downloaded iCloud items.
// Returns -1 when exact local size could not be computed quickly.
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

// Copies folder structure including dotfiles (.github/workflows/main.yml) while skipping system junk.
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
        NSString *stagePath = [batchDir.path stringByAppendingPathComponent:[NSString stringWithFormat:@"_stage_%lu", (unsigned long)index]];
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
            [current.transitionCoordinator animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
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
                token.cancelled = YES;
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
                    [loading.transitionCoordinator animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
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
        token.cancelled = YES;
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

// MARK: - Built-in Hidden Files Browser (.github/workflows/main.yml guaranteed)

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
        // options:0 explicitly ensures hidden dotfiles (.github, .gitignore, .env) are ALWAYS returned.
        NSArray<NSURL *> *urls =
            [fm contentsOfDirectoryAtURL:dirURL
              includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsPackageKey, NSURLFileSizeKey]
                                 options:0
                                   error:&err];

        NSMutableArray<UPFileEntry *> *built = [NSMutableArray array];
        if (urls) {
            for (NSURL *u in urls) {
                NSString *name = u.lastPathComponent ?: @"";
                BOOL junk = UPIsSystemJunkName(name);
                if (junk && !includeJunk) continue;

                NSNumber *isDir = nil;
                NSNumber *isPkg = nil;
                NSNumber *sz = nil;
                [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
                [u getResourceValue:&isPkg forKey:NSURLIsPackageKey error:nil];
                [u getResourceValue:&sz forKey:NSURLFileSizeKey error:nil];

                UPFileEntry *e = [[UPFileEntry alloc] init];
                e.url = u;
                e.name = name;
                e.isDirectory = (isDir.boolValue && !isPkg.boolValue);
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
    [self.session finishWithURLs:[self.session.selectedURLs copy] fromViewController:self];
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
    return @"تشمل الملفات والمجلدات المخفية (مثل .github)";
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
        NSString *sizeStr = [NSByteCountFormatter stringFromByteCount:(long long)entry.fileSize countStyle:NSByteCountFormatterCountStyleFile];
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

static void UPPresentHiddenBrowserAttempt(UIDocumentPickerViewController *pickerController,
                                          UIViewController *savedPresenter,
                                          id<UIDocumentPickerDelegate> realDelegate,
                                          UIDocumentPickerViewController *origPicker,
                                          NSArray<NSURL *> *heldScopes,
                                          UINavigationController *nav,
                                          int attemptsLeft) {
    if (attemptsLeft <= 0) {
        UPStopSecurityScopes(heldScopes);
        UPCallDelegateCancelDirect(realDelegate, origPicker);
        return;
    }
    UIViewController *host = UPFindHostViewController(pickerController, savedPresenter);
    if (!host || !host.viewIfLoaded || !host.viewIfLoaded.window ||
        pickerController.isBeingDismissed || host.presentedViewController == pickerController) {
        id<UIViewControllerTransitionCoordinator> tc = pickerController.transitionCoordinator ?: host.transitionCoordinator;
        if (tc) {
            [tc animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UPPresentHiddenBrowserAttempt(pickerController, savedPresenter, realDelegate, origPicker, heldScopes, nav, attemptsLeft - 1);
                });
            }];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentHiddenBrowserAttempt(pickerController, savedPresenter, realDelegate, origPicker, heldScopes, nav, attemptsLeft - 1);
        });
        return;
    }
    if (host.presentedViewController) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentHiddenBrowserAttempt(pickerController, savedPresenter, realDelegate, origPicker, heldScopes, nav, attemptsLeft - 1);
        });
        return;
    }
    [host presentViewController:nav animated:YES completion:nil];
}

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

    UPPresentHiddenBrowserAttempt(pickerController, savedPresenter, realDelegate, origPicker, heldScopes, nav, 30);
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
    if (!real) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0), ^{
        UPCleanOldTempBatches();
    });

    if (urls.count == 0) {
        UPDeliverURLs(real, controller, urls);
        return;
    }

    NSArray<NSURL *> *heldScopes = UPStartSecurityScopes(urls);
    BOOL origAsCopy = [objc_getAssociatedObject(controller, &kOrigAsCopyKey) boolValue];
    BOOL openHiddenBrowser = [objc_getAssociatedObject(controller, &kOpenHiddenBrowserAfterPickKey) boolValue];
    BOOL hasFolder = NO;
    for (NSURL *u in urls) {
        if (UPURLIsRealDirectory(u)) {
            hasFolder = YES;
            break;
        }
    }

    UIViewController *savedPresenter = self.hostPresenter;
    UPLog(@"didPickDocumentsAtURLs count=%lu hasFolder=%d openHidden=%d origAsCopy=%d",
          (unsigned long)urls.count, hasFolder, openHiddenBrowser, origAsCopy);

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
                                            message:@"اختر الطريقة المناسبة (الملفات المخفية مثل .github مدعومة):"
                                     preferredStyle:UIAlertControllerStyleAlert];

    UIDocumentPickerViewController *strongController = controller;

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
                                                                BOOL openHiddenAfterPick) {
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

    UPLog(@"Built replacement picker folderMode=%d hidden=%d origAsCopy=%d", folderMode, openHiddenAfterPick, origAsCopy);
    return newPicker;
}

// MARK: - Blur Draggable Floating Mode-Switch Banner (with Persistent Position)

@interface UPBannerHelper : NSObject
@property (nonatomic, weak) UIDocumentPickerViewController *picker;
@property (nonatomic, weak) UIView *pillView;
@property (nonatomic, strong) NSLayoutConstraint *centerXConstraint;
@property (nonatomic, strong) NSLayoutConstraint *bottomConstraint;
- (void)switchToFiles:(id)sender;
- (void)switchToHiddenBrowser:(id)sender;
- (void)switchToFolder:(id)sender;
- (void)hideBanner:(id)sender;
- (void)handlePan:(UIPanGestureRecognizer *)pan;
- (void)clampIntoSafeArea;
@end

@implementation UPBannerHelper

- (void)switchModeFolder:(BOOL)folderMode openHidden:(BOOL)openHidden {
    UIDocumentPickerViewController *current = self.picker;
    if (!current || current.isBeingDismissed) return;
    UIViewController *presenter = current.presentingViewController;
    if (!presenter) return;

    UIDocumentPickerViewController *origPicker = UPCallbackController(current);
    id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(current) ?: UPUnwrapDelegate(origPicker);
    BOOL origAsCopy = UPDetermineOrigAsCopy(current);

    UIDocumentPickerViewController *replacement =
        UPBuildReplacementPicker(origPicker, presenter, realDelegate, origAsCopy, folderMode, openHidden);

    [current dismissViewControllerAnimated:YES completion:^{
        UPPresentOnHostWhenReady(presenter, replacement, YES, nil, ^{
            UPDeliverCancel(realDelegate, origPicker);
        }, 25);
    }];
}

- (void)switchToFiles:(id)sender {
    [self switchModeFolder:NO openHidden:NO];
}

- (void)switchToHiddenBrowser:(id)sender {
    [self switchModeFolder:YES openHidden:YES];
}

- (void)switchToFolder:(id)sender {
    [self switchModeFolder:YES openHidden:NO];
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

    CGFloat pillW = CGRectGetWidth(pill.bounds) > 0 ? CGRectGetWidth(pill.bounds) : 250.0;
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
    btn.titleLabel.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightBold];
    btn.layer.cornerRadius = 11.0;
    btn.contentEdgeInsets = UIEdgeInsetsMake(3, 8, 3, 8);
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
    stack.spacing = 5.0;

    UILabel *label = [[UILabel alloc] init];
    label.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightSemibold];
    label.textColor = [UIColor labelColor];
    label.lineBreakMode = NSLineBreakByTruncatingTail;

    if (isManaged && openHidden) {
        label.text = @"UP3.1 مخفي";
    } else if (isManaged && isFolderMode) {
        label.text = @"UP3.1 مجلد";
    } else if (isManaged) {
        label.text = @"UP3.1 ملفات";
    } else {
        label.text = @"UP3.1";
    }
    [stack addArrangedSubview:label];

    if (!isManaged || isFolderMode) {
        [stack addArrangedSubview:UPMakePillButton(@"ملفات", [UIColor systemBlueColor], helper, @selector(switchToFiles:))];
    }
    if (!isManaged || !openHidden) {
        [stack addArrangedSubview:UPMakePillButton(@"مخفي", [UIColor systemPurpleColor], helper, @selector(switchToHiddenBrowser:))];
    }
    if (!isManaged || !isFolderMode || openHidden) {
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
        [stack.leadingAnchor constraintEqualToAnchor:pill.contentView.leadingAnchor constant:10.0],
        [stack.trailingAnchor constraintEqualToAnchor:pill.contentView.trailingAnchor constant:-7.0],
        [stack.topAnchor constraintEqualToAnchor:pill.contentView.topAnchor constant:4.0],
        [stack.bottomAnchor constraintEqualToAnchor:pill.contentView.bottomAnchor constant:-4.0],
        centerX,
        bottom,
        [pill.widthAnchor constraintLessThanOrEqualToAnchor:picker.view.widthAnchor constant:-16.0],
    ]];

    objc_setAssociatedObject(picker, &kBannerHelperKey, helper, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [picker.view bringSubviewToFront:pill];
}

// MARK: - App-Level Picker Interception Group

%group PickerUIGroup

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
        [UIAlertController alertControllerWithTitle:@"UnrestrictedPicker 3.1"
                                            message:@"اختر الوضع المناسب:"
                                     preferredStyle:UIAlertControllerStyleAlert];
    UPStyleInternalAlert(chooser);

    void (^fallbackToOriginal)(void) = ^{
        objc_setAssociatedObject(picker, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (presenter && !presenter.presentedViewController && !presenter.isBeingDismissed) {
            [presenter presentViewController:picker animated:flag completion:completion];
        } else {
            id<UIDocumentPickerDelegate> del = UPUnwrapDelegate(picker);
            UPCallDelegateCancelDirect(del, picker);
            if (completion) {
                completion();
            }
        }
    };

    [chooser addAction:[UIAlertAction actionWithTitle:@"ملفات (كل الصيغ + تحديد متعدد)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *filesPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, NO, NO);
        UPPresentOnHostWhenReady(presenter, filesPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"تصفح الملفات المخفية (.github وغيرها)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *hiddenRootPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, YES, YES);
        UPPresentOnHostWhenReady(presenter, hiddenRootPicker, flag, completion, fallbackToOriginal, 25);
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"مجلد كامل (ZIP / ملفات / تمرير)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> realDelegate = UPUnwrapDelegate(picker);
        UIDocumentPickerViewController *folderPicker =
            UPBuildReplacementPicker(picker, presenter, realDelegate, origAsCopy, YES, NO);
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
        UPPresentOnHostWhenReady(presenter, chooser, YES, nil, fallbackToOriginal, 25);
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
    }

    if (objc_getClass("DOCConfiguration")) {
        UPEnsureDOCHooked();
    }

    BOOL isExt = UPBundleIsAppExtension();
    if (!isExt && objc_getClass("UIDocumentPickerViewController") && objc_getClass("UIViewController")) {
        %init(PickerUIGroup);
    }

    UPLog(@"Loaded v3.1.0 in %@ (ext=%d hiddenHooks=%d)", bundleID, isExt, enableHidden);
}
