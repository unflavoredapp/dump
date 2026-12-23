# FairDumpPatch

Dylib that works around common crashes in re-signed iOS apps.

## Build
Push to GitHub, or run **Actions > Build FairDumpPatch > Run workflow**.
Artifacts: `FairDumpPatch` (the dylib) and `FDPTest` (test app IPA).
The CI test IPA is ad-hoc signed.

Local dylib build, with fishhook checked out at `aadc161ac3b80db07a9908851839a17ba63a9eb1`:

    git clone https://github.com/facebook/fishhook
    git -C fishhook checkout aadc161ac3b80db07a9908851839a17ba63a9eb1
    xcrun -sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
      -dynamiclib -fobjc-arc -framework Foundation -framework NetworkExtension -framework Security -framework UIKit -Ifishhook \
      -install_name @rpath/FairDumpPatch.dylib -o FairDumpPatch.dylib patch.m fishhook/fishhook.c

## Use
    python3 add_privacy.py app.ipa app-fixed.ipa

The output path must be a different file from the input. The script fills missing or empty privacy strings in the main app, PlugIns appex, and Watch app Info.plist files. Then inject FairDumpPatch.dylib and re-sign. Load the dylib in each extension process that needs the same crash workarounds.

## Turn fixes off
Set any of these to Boolean true in that process's Info.plist:
FDPDisableAppGroups, FDPDisableKeychain, FDPDisableCloudKit,
FDPDisableSiri, FDPDisableVPN

## Limits
App Group fallbacks use a folder inside the current process. The host app and its extensions do not share that folder.
Keychain retries drop the access group and use the app's default group.
CloudKit constructors return nil when the iCloud entitlement is missing. Callers have to tolerate a nil container.
VPN load reports the original error. Save still fails and shows a message when the UI is available.
