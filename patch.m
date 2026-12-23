// Stops common crashes in re-signed apps that have lost entitlements.
//
// Turn a fix off with a Boolean in Info.plist (the appex has its own):
//   FDPDisableAppGroups, FDPDisableKeychain, FDPDisableCloudKit,
//   FDPDisableSiri, FDPDisableVPN
//
// Build (macOS with Xcode):
//   git clone https://github.com/facebook/fishhook
//   git -C fishhook checkout aadc161ac3b80db07a9908851839a17ba63a9eb1
//   xcrun -sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
//     -dynamiclib -fobjc-arc -framework Foundation -framework NetworkExtension -framework Security -framework UIKit -Ifishhook \
//     -install_name @rpath/FairDumpPatch.dylib -o FairDumpPatch.dylib patch.m fishhook/fishhook.c

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import "fishhook.h"

// Reads this process's signed entitlements. Private API, so look it up at runtime.
// Returns nil if missing or unreadable, in which case the fix is applied.
static id entitlement(NSString *key) {
    typedef CFTypeRef (*Create)(CFAllocatorRef);
    typedef CFTypeRef (*Copy)(CFTypeRef, CFStringRef, CFErrorRef *);
    Create create = (Create)dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
    Copy copy = (Copy)dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (!create || !copy) return nil;

    CFTypeRef task = create(kCFAllocatorDefault);
    if (!task) return nil;
    CFTypeRef value = copy(task, (__bridge CFStringRef)key, NULL);
    CFRelease(task);
    return CFBridgingRelease(value);
}

static BOOL disabled(NSString *name) {
    NSString *key = [@"FDPDisable" stringByAppendingString:name];
    return [[[NSBundle mainBundle] objectForInfoDictionaryKey:key] boolValue];
}

// 1. App Groups (apps with widgets/extensions): the container comes back nil
static void hookAppGroups(void) {
    SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
    Method m = class_getInstanceMethod([NSFileManager class], sel);
    if (!m) return;

    typedef NSURL *(*Fn)(id, SEL, NSString *);
    Fn orig = (Fn)method_getImplementation(m);

    method_setImplementation(m, imp_implementationWithBlock(^NSURL *(NSFileManager *fm, NSString *group) {
        NSURL *url = orig(fm, sel, group);
        if (url || !group) return url;

        // Fallback: a private folder inside this process's sandbox.
        // Use only the last path component so a group id cannot escape that folder.
        NSString *name = group.lastPathComponent;
        if (name.length == 0 || [name isEqualToString:@"."] || [name isEqualToString:@".."]) return nil;

        NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:
            [@"Library/FakeAppGroups" stringByAppendingPathComponent:name]];
        [fm createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
        NSLog(@"[FairDumpPatch] app group fallback: %@", group);
        return [NSURL fileURLWithPath:path isDirectory:YES];
    }));
}

// 2. VPN apps: loading the tunnel list fails without the entitlement
static void hookTunnelList(void) {
    Class cls = NSClassFromString(@"NETunnelProviderManager");
    SEL sel = NSSelectorFromString(@"loadAllFromPreferencesWithCompletionHandler:");
    Method m = class_getClassMethod(cls, sel);
    if (!m) return;

    typedef void (^Done)(NSArray *, NSError *);
    typedef void (*Fn)(id, SEL, Done);
    Fn orig = (Fn)method_getImplementation(m);

    method_setImplementation(m, imp_implementationWithBlock(^(id self, Done done) {
        orig(self, sel, ^(NSArray *managers, NSError *error) {
            if (error) NSLog(@"[FairDumpPatch] tunnel load failed: %@", error);
            // Keep the error. An empty list avoids a nil dereference if the caller ignores it.
            if (done) done(managers ?: @[], error);
        });
    }));
}

static void hookVPNLoad(void) {
    Class cls = NSClassFromString(@"NEVPNManager");
    SEL sel = NSSelectorFromString(@"loadFromPreferencesWithCompletionHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;

    typedef void (^Done)(NSError *);
    typedef void (*Fn)(id, SEL, Done);
    Fn orig = (Fn)method_getImplementation(m);

    method_setImplementation(m, imp_implementationWithBlock(^(id self, Done done) {
        orig(self, sel, ^(NSError *error) {
            if (error) NSLog(@"[FairDumpPatch] VPN load failed: %@", error);
            if (done) done(error);
        });
    }));
}

static void showVPNMessage(void) {
    // Extensions have no UI of their own
    if ([[NSBundle mainBundle].bundlePath hasSuffix:@".appex"]) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *top = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.isKeyWindow) top = w.rootViewController;
            }
        }
        while (top.presentedViewController) top = top.presentedViewController;
        if (!top || [top isKindOfClass:[UIAlertController class]]) return;

        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:@"VPN unavailable"
                             message:@"VPN is not available in this build."
                      preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK"
            style:UIAlertActionStyleDefault handler:nil]];
        [top presentViewController:alert animated:YES completion:nil];
    });
}

static void hookVPNSave(void) {
    Class cls = NSClassFromString(@"NEVPNManager");
    SEL sel = NSSelectorFromString(@"saveToPreferencesWithCompletionHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;

    typedef void (^Done)(NSError *);
    typedef void (*Fn)(id, SEL, Done);
    Fn orig = (Fn)method_getImplementation(m);

    method_setImplementation(m, imp_implementationWithBlock(^(id self, Done done) {
        orig(self, sel, ^(NSError *error) {
            if (error) {
                NSLog(@"[FairDumpPatch] VPN save failed: %@", error);
                showVPNMessage();
            }
            if (done) done(error); // never report a failed save as success
        });
    }));
}

// 3. iCloud: CloudKit aborts without the entitlement, so disable it
static void hookCloudKit(void) {
    Class cls = NSClassFromString(@"CKContainer");
    if (!cls) return;

    Method def = class_getClassMethod(cls, NSSelectorFromString(@"defaultContainer"));
    id containers = entitlement(@"com.apple.developer.icloud-container-identifiers");
    NSArray *allowed = [containers isKindOfClass:[NSArray class]] ? containers : nil;
    BOOL hasCloud = entitlement(@"com.apple.developer.icloud-services") && allowed.count > 0;

    // Returning nil avoids the entitlement abort. Callers must tolerate a nil container.
    if (def && !hasCloud) method_setImplementation(def, imp_implementationWithBlock(^id(id self) {
        NSLog(@"[FairDumpPatch] blocked CKContainer default");
        return nil;
    }));

    SEL sel = NSSelectorFromString(@"containerWithIdentifier:");
    Method named = class_getClassMethod(cls, sel);
    if (!named) return;

    typedef id (*Fn)(id, SEL, NSString *);
    Fn orig = (Fn)method_getImplementation(named);
    method_setImplementation(named, imp_implementationWithBlock(^id(id self, NSString *ident) {
        if (hasCloud && ident && [allowed containsObject:ident]) return orig(self, sel, ident);
        NSLog(@"[FairDumpPatch] blocked CKContainer %@", ident);
        return nil;
    }));
}

// 4. Siri: asking for permission throws without the entitlement
static void hookSiri(void) {
    Class cls = NSClassFromString(@"INPreferences");
    Method m = class_getClassMethod(cls, NSSelectorFromString(@"requestSiriAuthorization:"));
    if (!m) return;

    method_setImplementation(m, imp_implementationWithBlock(^(id self, void (^done)(NSInteger)) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (done) done(2); // INSiriAuthorizationStatusDenied
        });
    }));
}

// 5. Diagnostics: save uncaught ObjC exceptions to Documents/FairDumpPatch_crash.txt
static NSUncaughtExceptionHandler *previousHandler;

static void logException(NSException *e) {
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/FairDumpPatch_crash.txt"];
    NSString *report = [NSString stringWithFormat:@"%@\n%@\n%@\n",
        e.name, e.reason, [e.callStackSymbols componentsJoinedByString:@"\n"]];
    [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    if (previousHandler) previousHandler(e);
}

// 6. Keychain: retry without the access group we're no longer entitled to
static OSStatus (*origAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*origCopy)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*origUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*origDelete)(CFDictionaryRef);

static NSDictionary *noGroup(CFDictionaryRef query) {
    NSMutableDictionary *d = [(__bridge NSDictionary *)query mutableCopy];
    [d removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
    return d;
}

static OSStatus newAdd(CFDictionaryRef q, CFTypeRef *result) {
    if (!origAdd) return errSecMissingEntitlement;
    OSStatus s = origAdd(q, result);
    if (s != errSecMissingEntitlement || !q) return s;
    return origAdd((__bridge CFDictionaryRef)noGroup(q), result);
}

static OSStatus newCopy(CFDictionaryRef q, CFTypeRef *result) {
    if (!origCopy) return errSecMissingEntitlement;
    OSStatus s = origCopy(q, result);
    if (s != errSecMissingEntitlement || !q) return s;
    return origCopy((__bridge CFDictionaryRef)noGroup(q), result);
}

static OSStatus newUpdate(CFDictionaryRef q, CFDictionaryRef attrs) {
    if (!origUpdate) return errSecMissingEntitlement;
    OSStatus s = origUpdate(q, attrs);
    if (s != errSecMissingEntitlement || !q || !attrs) return s;
    return origUpdate((__bridge CFDictionaryRef)noGroup(q),
                      (__bridge CFDictionaryRef)noGroup(attrs));
}

static OSStatus newDelete(CFDictionaryRef q) {
    if (!origDelete) return errSecMissingEntitlement;
    OSStatus s = origDelete(q);
    if (s != errSecMissingEntitlement || !q) return s;
    return origDelete((__bridge CFDictionaryRef)noGroup(q));
}

static void hookKeychain(void) {
    struct rebinding r[] = {
        {"SecItemAdd", (void *)newAdd, (void **)&origAdd},
        {"SecItemCopyMatching", (void *)newCopy, (void **)&origCopy},
        {"SecItemUpdate", (void *)newUpdate, (void **)&origUpdate},
        {"SecItemDelete", (void *)newDelete, (void **)&origDelete},
    };
    rebind_symbols(r, sizeof(r) / sizeof(r[0]));
}

__attribute__((constructor))
static void patchInit(void) {
    @autoreleasepool {
        previousHandler = NSGetUncaughtExceptionHandler();
        NSSetUncaughtExceptionHandler(&logException);
        if (!disabled(@"Keychain")) hookKeychain();
        if (!disabled(@"CloudKit")) hookCloudKit();
        if (!disabled(@"Siri") && ![entitlement(@"com.apple.developer.siri") boolValue]) hookSiri();
        if (!disabled(@"AppGroups")) hookAppGroups();

        BOOL hasVPN = entitlement(@"com.apple.developer.networking.networkextension") ||
                      entitlement(@"com.apple.developer.networking.vpn.api");
        if (!disabled(@"VPN") && !hasVPN) {
            hookTunnelList();
            hookVPNLoad();
            hookVPNSave();
        }
        NSLog(@"[FairDumpPatch] loaded");
    }
}
