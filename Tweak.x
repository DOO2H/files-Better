#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <objc/runtime.h>
#import <dlfcn.h>

static char kOrigAsCopyKey;
static char kProxyKey;
static char kIsUploadPickerKey;
static char kIsFolderOnlyPickerKey;
static char kBypassChooserKey;
static char kOriginalPickerKey;

static BOOL gUPCreatingFolderPicker = NO;

static NSArray<UTType *> *UPFileOnlyUTTypes(void) {
    return @[UTTypeItem, UTTypeData, UTTypeContent];
}

static NSArray<NSString *> *UPFileOnlyLegacyUTIs(void) {
    return @[@"public.item", @"public.data", @"public.content"];
}

static NSArray<UTType *> *UPFolderOnlyUTTypes(void) {
    return @[UTTypeFolder];
}

static UIDocumentPickerViewController *UPCallbackController(UIDocumentPickerViewController *controller) {
    UIDocumentPickerViewController *orig = objc_getAssociatedObject(controller, &kOriginalPickerKey);
    return orig ?: controller;
}

// MARK: - Unified Security Scopes Management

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

// MARK: - Temp Storage Helpers

static NSString *UPBaseTempPath(void) {
    return [NSTemporaryDirectory() stringByAppendingPathComponent:@"UnrestrictedPicker"];
}

static void UPCleanOldTempBatches(void) {
    NSString *base = UPBaseTempPath();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:base error:nil];
    NSDate *cutoff = [NSDate dateWithTimeIntervalSinceNow:-86400];
    for (NSString *name in items) {
        NSString *full = [base stringByAppendingPathComponent:name];
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
        NSDate *mod = attrs[NSFileModificationDate];
        if (mod && [mod compare:cutoff] == NSOrderedAscending) {
            [fm removeItemAtPath:full error:nil];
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

// MARK: - File / Folder Operations

static BOOL UPURLIsRealDirectory(NSURL *url) {
    NSNumber *isDir = nil;
    NSNumber *isPkg = nil;
    [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
    [url getResourceValue:&isPkg forKey:NSURLIsPackageKey error:nil];
    return isDir.boolValue && !isPkg.boolValue;
}

static NSURL *UPCopyFileSafely(NSURL *sourceURL, NSURL *batchDir, NSUInteger index, NSError **outError) {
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
                                         userInfo:@{NSLocalizedDescriptionKey: @"المساحة المتاحة غير كافية لنسخ هذا الملف بأمان دون إتلافه."}];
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
        *outError = coordError ?: innerError ?: [NSError errorWithDomain:@"UnrestrictedPicker"
                                                                    code:-1
                                                                userInfo:@{NSLocalizedDescriptionKey: @"تعذّر نسخ الملف."}];
    }
    return resultURL;
}

static NSURL *UPZipFolderToTemp(NSURL *folderURL, NSURL *batchDir, NSUInteger index, NSError **outError) {
    __block NSURL *zippedURL = nil;
    __block NSError *innerError = nil;
    NSError *coordError = nil;

    NSString *slotPath = [batchDir.path stringByAppendingPathComponent:[NSString stringWithFormat:@"%lu", (unsigned long)index]];
    NSURL *slotDir = [NSURL fileURLWithPath:slotPath isDirectory:YES];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtURL:slotDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *folderName = folderURL.lastPathComponent.length > 0 ? folderURL.lastPathComponent : @"Folder";
    NSString *zipName = [NSString stringWithFormat:@"%@.zip", folderName];
    NSURL *destURL = [slotDir URLByAppendingPathComponent:zipName];

    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
    [coordinator coordinateReadingItemAtURL:folderURL
                                    options:NSFileCoordinatorReadingForUploading
                                      error:&coordError
                                 byAccessor:^(NSURL *newURL) {
        [fm removeItemAtURL:destURL error:nil];
        NSError *copyError = nil;
        if ([fm copyItemAtURL:newURL toURL:destURL error:&copyError]) {
            NSDictionary *attrs = [fm attributesOfItemAtPath:destURL.path error:nil];
            NSNumber *size = attrs[NSFileSize];
            if (size && size.unsignedLongLongValue > 0) {
                zippedURL = destURL;
            } else {
                [fm removeItemAtURL:destURL error:nil];
                innerError = [NSError errorWithDomain:@"UnrestrictedPicker"
                                                 code:-2
                                             userInfo:@{NSLocalizedDescriptionKey: @"ملف الـ ZIP الناتج فارغ."}];
            }
        } else {
            innerError = copyError;
        }
    }];

    if (!zippedURL && outError) {
        *outError = coordError ?: innerError ?: [NSError errorWithDomain:@"UnrestrictedPicker"
                                                                    code:-1
                                                                userInfo:@{NSLocalizedDescriptionKey: @"تعذّر ضغط المجلد (تأكد من وجود مساحة حرة كافية)."}];
    }
    return zippedURL;
}

static NSArray<NSURL *> *UPCollectFilesInFolder(NSURL *folderURL) {
    NSMutableArray<NSURL *> *files = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSURL *> *en =
        [fm enumeratorAtURL:folderURL
 includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsPackageKey]
                    options:0
               errorHandler:^BOOL(NSURL *url, NSError *error) {
                   return YES;
               }];
    for (NSURL *u in en) {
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

// MARK: - Safe Presentation Helpers

static UIViewController *UPFindHostViewController(UIDocumentPickerViewController *controller) {
    UIViewController *vc = controller.presentingViewController;
    while (vc && vc.isBeingDismissed) {
        vc = vc.presentingViewController;
    }
    if (!vc) {
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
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
                               UIAlertController *alert,
                               void (^onPresented)(void),
                               void (^onFallback)(void),
                               int attemptsLeft) {
    if (attemptsLeft <= 0) {
        if (onFallback) onFallback();
        return;
    }

    UIViewController *host = UPFindHostViewController(controller);
    if (!host || !host.viewIfLoaded || !host.viewIfLoaded.window) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentWhenReady(controller, alert, onPresented, onFallback, attemptsLeft - 1);
        });
        return;
    }

    if (controller.isBeingDismissed) {
        id<UIViewControllerTransitionCoordinator> tc = controller.transitionCoordinator ?: host.transitionCoordinator;
        if (tc) {
            [tc animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> ctx) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    UPPresentWhenReady(controller, alert, onPresented, onFallback, attemptsLeft - 1);
                });
            }];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UPPresentWhenReady(controller, alert, onPresented, onFallback, attemptsLeft - 1);
        });
        return;
    }

    if (host.presentedViewController == controller) {
        if (attemptsLeft > 10) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UPPresentWhenReady(controller, alert, onPresented, onFallback, attemptsLeft - 1);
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
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.12 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UPPresentWhenReady(controller, alert, onPresented, onFallback, attemptsLeft - 1);
            });
            return;
        }
        if (onFallback) onFallback();
        return;
    }

    [host presentViewController:alert animated:YES completion:onPresented];
}

static void UPDeliverCancel(id<UIDocumentPickerDelegate> delegate,
                            UIDocumentPickerViewController *controller) {
    if (!delegate) return;
    UIDocumentPickerViewController *cbController = UPCallbackController(controller);
    void (^notify)(void) = ^{
        if ([delegate respondsToSelector:@selector(documentPickerWasCancelled:)]) {
            [delegate documentPickerWasCancelled:cbController];
        }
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
        if ([delegate respondsToSelector:@selector(documentPicker:didPickDocumentsAtURLs:)]) {
            [delegate documentPicker:cbController didPickDocumentsAtURLs:urls];
        } else if ([delegate respondsToSelector:@selector(documentPicker:didPickDocumentAtURL:)]) {
            [delegate documentPicker:cbController didPickDocumentAtURL:urls.firstObject];
        }
    };
    if (cbController != controller && controller.presentingViewController && !controller.isBeingDismissed) {
        [controller dismissViewControllerAnimated:YES completion:deliver];
    } else {
        deliver();
    }
}

static void UPShowErrorAndCancel(UIDocumentPickerViewController *controller,
                                 id<UIDocumentPickerDelegate> real,
                                 NSString *message) {
    UIAlertController *errAlert =
        [UIAlertController alertControllerWithTitle:@"تعذّر إتمام العملية"
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    [errAlert addAction:[UIAlertAction actionWithTitle:@"حسناً"
                                                 style:UIAlertActionStyleDefault
                                               handler:^(UIAlertAction *action) {
        UPDeliverCancel(real, controller);
    }]];
    UPPresentWhenReady(controller, errAlert, nil, ^{
        UPDeliverCancel(real, controller);
    }, 12);
}

static void UPRunWithLoading(UIDocumentPickerViewController *controller,
                             NSString *message,
                             NSArray<NSURL *> *(^workBlock)(NSError **outError),
                             void (^doneBlock)(NSArray<NSURL *> *results, NSError *error)) {
    UIAlertController *loading = [UIAlertController alertControllerWithTitle:nil
                                                                     message:message
                                                              preferredStyle:UIAlertControllerStyleAlert];
    void (^runWork)(BOOL) = ^(BOOL presented) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSError *err = nil;
            NSArray<NSURL *> *out = workBlock(&err);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (presented && loading.presentingViewController) {
                    [loading dismissViewControllerAnimated:YES completion:^{
                        doneBlock(out, err);
                    }];
                } else {
                    doneBlock(out, err);
                }
            });
        });
    };

    UPPresentWhenReady(controller, loading, ^{
        runWork(YES);
    }, ^{
        runWork(NO);
    }, 12);
}

// MARK: - Delegate Proxy

@interface UPPickerSafeProxy : NSObject <UIDocumentPickerDelegate>
@property (nonatomic, weak) id<UIDocumentPickerDelegate> realDelegate;
@end

@implementation UPPickerSafeProxy

- (BOOL)respondsToSelector:(SEL)aSelector {
    if (aSelector == @selector(documentPicker:didPickDocumentsAtURLs:) ||
        aSelector == @selector(documentPicker:didPickDocumentAtURL:) ||
        aSelector == @selector(documentPickerWasCancelled:)) {
        return YES;
    }
    return [self.realDelegate respondsToSelector:aSelector];
}

- (id)forwardingTargetForSelector:(SEL)aSelector {
    return self.realDelegate;
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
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
    BOOL hasFolder = NO;
    for (NSURL *u in urls) {
        if (UPURLIsRealDirectory(u)) {
            hasFolder = YES;
            break;
        }
    }

    if (!hasFolder) {
        if (!origAsCopy) {
            UPStoreRetainedScopeBatch(heldScopes);
            UPDeliverURLs(real, controller, urls);
            return;
        }
        UIDocumentPickerViewController *strongController = controller;
        UPRunWithLoading(strongController, @"جاري تجهيز الملفات بأمان...", ^NSArray<NSURL *> *(NSError **outError) {
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *copied = [NSMutableArray arrayWithCapacity:urls.count];
            for (NSUInteger i = 0; i < urls.count; i++) {
                NSURL *c = UPCopyFileSafely(urls[i], batchDir, i, outError);
                if (!c) return nil;
                [copied addObject:c];
            }
            return copied;
        }, ^(NSArray<NSURL *> *results, NSError *error) {
            UPStopSecurityScopes(heldScopes);
            if (error || results.count == 0) {
                UPShowErrorAndCancel(strongController, real, error.localizedDescription ?: @"تعذّر تجهيز الملفات.");
                return;
            }
            UPDeliverURLs(real, strongController, results);
        });
        return;
    }

    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:@"تم اختيار مجلد"
                                            message:@"اختر طريقة الإرسال مع الحفاظ على سلامة الملفات:"
                                     preferredStyle:UIAlertControllerStyleAlert];

    UIDocumentPickerViewController *strongController = controller;

    [sheet addAction:[UIAlertAction actionWithTitle:@"ضغط المجلد كـ ZIP ورفعه (يعمل بمعظم المواقع)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        __block BOOL hasDirectFiles = NO;
        UPRunWithLoading(strongController, @"جاري ضغط المجلد بأمان (قد يستغرق وقتاً للمجلدات الكبيرة)...", ^NSArray<NSURL *> *(NSError **outError) {
            NSURL *batchDir = UPMakeBatchDirectory(outError);
            if (!batchDir) return nil;
            NSMutableArray<NSURL *> *out = [NSMutableArray array];
            for (NSUInteger i = 0; i < urls.count; i++) {
                NSURL *u = urls[i];
                if (UPURLIsRealDirectory(u)) {
                    NSURL *zip = UPZipFolderToTemp(u, batchDir, i, outError);
                    if (!zip) return nil;
                    [out addObject:zip];
                } else if (origAsCopy) {
                    NSURL *copied = UPCopyFileSafely(u, batchDir, i, outError);
                    if (!copied) return nil;
                    [out addObject:copied];
                } else {
                    hasDirectFiles = YES;
                    [out addObject:u];
                }
            }
            return out;
        }, ^(NSArray<NSURL *> *results, NSError *error) {
            if (error || results.count == 0) {
                UPStopSecurityScopes(heldScopes);
                UPShowErrorAndCancel(strongController, real, error.localizedDescription ?: @"تعذّر ضغط المجلد.");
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

    [sheet addAction:[UIAlertAction actionWithTitle:@"رفع جميع الملفات بداخله مباشرة"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        UPRunWithLoading(strongController, @"جاري قراءة محتويات المجلد...", ^NSArray<NSURL *> *(NSError **outError) {
            NSMutableArray<NSURL *> *all = [NSMutableArray array];
            for (NSURL *u in urls) {
                if (UPURLIsRealDirectory(u)) {
                    [all addObjectsFromArray:UPCollectFilesInFolder(u)];
                } else {
                    [all addObject:u];
                }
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
                NSURL *cp = UPCopyFileSafely(all[i], batchDir, i, outError);
                if (!cp) return nil;
                [copied addObject:cp];
            }
            return copied;
        }, ^(NSArray<NSURL *> *results, NSError *error) {
            if (error || results.count == 0) {
                UPStopSecurityScopes(heldScopes);
                UPShowErrorAndCancel(strongController, real, error.localizedDescription ?: @"تعذّر قراءة ملفات المجلد.");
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

    UPPresentWhenReady(strongController, sheet, nil, ^{
        UPStoreRetainedScopeBatch(heldScopes);
        UPDeliverURLs(real, strongController, urls);
    }, 12);
}

@end

// MARK: - Dynamic DOCConfiguration Hook

@interface DOCConfiguration : NSObject
@property (nonatomic, copy) NSArray<UTType *> *excludedContentTypes;
@end

%group DOCGroup

%hook DOCConfiguration
- (void)setExcludedContentTypes:(NSArray<UTType *> *)types {
    %orig(@[]);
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
        if (objc_getClass("DOCConfiguration")) {
            %init(DOCGroup);
        }
    });
}

// MARK: - UIDocumentPickerViewController Hooks

%hook UIDocumentPickerViewController

- (instancetype)initForOpeningContentTypes:(NSArray<UTType *> *)contentTypes asCopy:(BOOL)asCopy {
    UPEnsureDOCHooked();
    if (gUPCreatingFolderPicker) {
        self = %orig(UPFolderOnlyUTTypes(), NO);
        if (self) {
            objc_setAssociatedObject(self, &kIsFolderOnlyPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            objc_setAssociatedObject(self, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            self.allowsMultipleSelection = NO;
            if ([self respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
                self.shouldShowFileExtensions = YES;
            }
        }
        return self;
    }
    self = %orig(UPFileOnlyUTTypes(), NO);
    if (self) {
        objc_setAssociatedObject(self, &kIsUploadPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(self, &kOrigAsCopyKey, @(asCopy), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        self.allowsMultipleSelection = YES;
        if ([self respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
            self.shouldShowFileExtensions = YES;
        }
    }
    return self;
}

- (instancetype)initForOpeningContentTypes:(NSArray<UTType *> *)contentTypes {
    UPEnsureDOCHooked();
    if (gUPCreatingFolderPicker) {
        return [self initForOpeningContentTypes:UPFolderOnlyUTTypes() asCopy:NO];
    }
    self = %orig(UPFileOnlyUTTypes());
    if (self) {
        objc_setAssociatedObject(self, &kIsUploadPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (!objc_getAssociatedObject(self, &kOrigAsCopyKey)) {
            objc_setAssociatedObject(self, &kOrigAsCopyKey, @(NO), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        self.allowsMultipleSelection = YES;
        if ([self respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
            self.shouldShowFileExtensions = YES;
        }
    }
    return self;
}

- (instancetype)initWithDocumentTypes:(NSArray<NSString *> *)allowedUTIs inMode:(UIDocumentPickerMode)mode {
    if (mode == UIDocumentPickerModeImport || mode == UIDocumentPickerModeOpen) {
        UPEnsureDOCHooked();
        self = %orig(UPFileOnlyLegacyUTIs(), UIDocumentPickerModeOpen);
        if (self) {
            objc_setAssociatedObject(self, &kIsUploadPickerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            BOOL wasCopy = (mode == UIDocumentPickerModeImport);
            objc_setAssociatedObject(self, &kOrigAsCopyKey, @(wasCopy), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            self.allowsMultipleSelection = YES;
            if ([self respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
                self.shouldShowFileExtensions = YES;
            }
        }
        return self;
    }
    return %orig;
}

- (void)setAllowsMultipleSelection:(BOOL)allowsMultipleSelection {
    if ([objc_getAssociatedObject(self, &kIsFolderOnlyPickerKey) boolValue]) {
        %orig(NO);
        return;
    }
    if ([objc_getAssociatedObject(self, &kIsUploadPickerKey) boolValue]) {
        %orig(YES);
        return;
    }
    %orig(allowsMultipleSelection);
}

- (void)setDelegate:(id<UIDocumentPickerDelegate>)delegate {
    if (!delegate) {
        objc_setAssociatedObject(self, &kProxyKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        %orig(nil);
        return;
    }
    if ([delegate isKindOfClass:[UPPickerSafeProxy class]]) {
        %orig(delegate);
        return;
    }
    UPPickerSafeProxy *proxy = [[UPPickerSafeProxy alloc] init];
    proxy.realDelegate = delegate;
    objc_setAssociatedObject(self, &kProxyKey, proxy, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    %orig((id<UIDocumentPickerDelegate>)proxy);
}

%end

// MARK: - Mode Chooser Before Presenting Picker

%hook UIViewController

- (void)presentViewController:(UIViewController *)viewControllerToPresent
                     animated:(BOOL)flag
                   completion:(void (^)(void))completion {
    if (![viewControllerToPresent isKindOfClass:[UIDocumentPickerViewController class]]) {
        %orig;
        return;
    }

    UIDocumentPickerViewController *picker = (UIDocumentPickerViewController *)viewControllerToPresent;
    BOOL isUpload = [objc_getAssociatedObject(picker, &kIsUploadPickerKey) boolValue];
    BOOL bypass = [objc_getAssociatedObject(picker, &kBypassChooserKey) boolValue];

    if (!isUpload || bypass) {
        %orig;
        return;
    }

    objc_setAssociatedObject(picker, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    UIViewController *presenter = self;
    UIAlertController *chooser =
        [UIAlertController alertControllerWithTitle:@"UnrestrictedPicker"
                                            message:@"اختر ما تريد تحديده (iOS يفصل وضع الملفات عن وضع المجلدات):"
                                     preferredStyle:UIAlertControllerStyleAlert];

    [chooser addAction:[UIAlertAction actionWithTitle:@"ملفات (كل الصيغ + تحديد متعدد)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        [presenter presentViewController:picker animated:flag completion:completion];
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"مجلد كامل (يظهر زر فتح / Open)"
                                                style:UIAlertActionStyleDefault
                                              handler:^(UIAlertAction *action) {
        gUPCreatingFolderPicker = YES;
        UIDocumentPickerViewController *folderPicker =
            [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:UPFolderOnlyUTTypes() asCopy:NO];
        gUPCreatingFolderPicker = NO;

        NSNumber *origAsCopy = objc_getAssociatedObject(picker, &kOrigAsCopyKey) ?: @(NO);
        objc_setAssociatedObject(folderPicker, &kOrigAsCopyKey, origAsCopy, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(folderPicker, &kOriginalPickerKey, picker, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(folderPicker, &kBypassChooserKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

        folderPicker.delegate = picker.delegate;
        if (picker.directoryURL) {
            folderPicker.directoryURL = picker.directoryURL;
        }
        if ([folderPicker respondsToSelector:@selector(setShouldShowFileExtensions:)]) {
            folderPicker.shouldShowFileExtensions = YES;
        }

        [presenter presentViewController:folderPicker animated:flag completion:completion];
    }]];

    [chooser addAction:[UIAlertAction actionWithTitle:@"إلغاء"
                                                style:UIAlertActionStyleCancel
                                              handler:^(UIAlertAction *action) {
        id<UIDocumentPickerDelegate> del = picker.delegate;
        if ([del respondsToSelector:@selector(documentPickerWasCancelled:)]) {
            [del documentPickerWasCancelled:picker];
        }
        if (completion) {
            completion();
        }
    }]];

    %orig(chooser, YES, nil);
}

%end

%ctor {
    NSString *bundleID = [NSBundle mainBundle].bundleIdentifier;
    if (!bundleID || [bundleID isEqualToString:@"com.apple.springboard"]) return;
    %init;
    if (objc_getClass("DOCConfiguration")) {
        UPEnsureDOCHooked();
    }
}
