# FairDumpPatch

Dylib that works around common crashes in re-signed iOS apps.

## Build
Push to GitHub, or run **Actions > Build FairDumpPatch > Run workflow**.
Artifacts: `FairDumpPatch` (the dylib) and `FDPTest` (test app IPA).

## Use
    python3 add_privacy.py app.ipa app-fixed.ipa
Then inject FairDumpPatch.dylib and re-sign.

## Turn fixes off
Set any of these to Boolean true in Info.plist:
FDPDisableAppGroups, FDPDisableKeychain, FDPDisableCloudKit,
FDPDisableSiri, FDPDisableVPN
