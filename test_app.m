// Calls each API that FairDumpPatch hooks and prints what happened.
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CloudKit/CloudKit.h>
#import <Intents/Intents.h>
#import <NetworkExtension/NetworkExtension.h>

@interface SceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UITextView *output;
@end

@implementation SceneDelegate

- (void)log:(NSString *)line {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSLog(@"[FDPTest] %@", line);
        self.output.text = [self.output.text stringByAppendingFormat:@"%@\n\n", line];
    });
}

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)options {
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.systemBackgroundColor;

    UIButton *save = [UIButton buttonWithType:UIButtonTypeSystem];
    [save setTitle:@"Test VPN save" forState:UIControlStateNormal];
    [save addTarget:self action:@selector(testSave) forControlEvents:UIControlEventTouchUpInside];

    self.output = [UITextView new];
    self.output.editable = NO;
    self.output.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightRegular];
    self.output.text = @"";

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[save, self.output]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [vc.view addSubview:stack];
    UILayoutGuide *g = vc.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:g.topAnchor],
        [stack.bottomAnchor constraintEqualToAnchor:g.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:g.trailingAnchor constant:-16],
    ]];

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    [self runTests];
}

- (void)runTests {
    NSURL *url = [NSFileManager.defaultManager
        containerURLForSecurityApplicationGroupIdentifier:@"group.fdp.missing"];
    [self log:[NSString stringWithFormat:@"App group: %@", url ? @"got a URL" : @"nil"]];

    NSDictionary *item = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"fdp.test",
        (__bridge id)kSecAttrAccount: @"fdp",
        (__bridge id)kSecAttrAccessGroup: @"ABCDE12345.fdp.missing",
        (__bridge id)kSecValueData: [@"ok" dataUsingEncoding:NSUTF8StringEncoding],
    };
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    [self log:[NSString stringWithFormat:@"Keychain add: %d (0 = saved, -25299 = already saved)", (int)status]];

    [self log:@"iCloud: calling..."];
    CKContainer *c = [CKContainer containerWithIdentifier:@"iCloud.fdp.missing"];
    [self log:[NSString stringWithFormat:@"iCloud: %@", c ? @"container" : @"nil (blocked)"]];

    [self log:@"Siri: requesting..."];
    [INPreferences requestSiriAuthorization:^(INSiriAuthorizationStatus s) {
        [self log:[NSString stringWithFormat:@"Siri: status %ld (2 = denied)", (long)s]];
    }];

    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:
        ^(NSArray *managers, NSError *error) {
        [self log:[NSString stringWithFormat:@"Tunnel list: %lu, error: %@",
            (unsigned long)managers.count, error.localizedDescription ?: @"none"]];
    }];

    [NEVPNManager.sharedManager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        [self log:[NSString stringWithFormat:@"VPN load error: %@",
            error.localizedDescription ?: @"none"]];
    }];
}

- (void)testSave {
    NEVPNManager *vpn = NEVPNManager.sharedManager;
    NEVPNProtocolIKEv2 *p = [NEVPNProtocolIKEv2 new];
    p.serverAddress = @"example.com";
    p.remoteIdentifier = @"example.com";
    vpn.protocolConfiguration = p;
    [vpn saveToPreferencesWithCompletionHandler:^(NSError *error) {
        [self log:[NSString stringWithFormat:@"VPN save error: %@",
            error.localizedDescription ?: @"none"]];
    }];
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation AppDelegate
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
    }
}
