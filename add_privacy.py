#!/usr/bin/env python3
"""Add missing privacy strings to an IPA. Re-sign the output before installing.

Usage: python3 add_privacy.py input.ipa output.ipa
"""
import plistlib, re, sys, zipfile

KEYS = [
    "NSCameraUsageDescription", "NSMicrophoneUsageDescription",
    "NSPhotoLibraryUsageDescription", "NSPhotoLibraryAddUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSContactsUsageDescription", "NSCalendarsUsageDescription",
    "NSRemindersUsageDescription", "NSBluetoothAlwaysUsageDescription",
    "NSFaceIDUsageDescription", "NSMotionUsageDescription",
    "NSSpeechRecognitionUsageDescription", "NSLocalNetworkUsageDescription",
    "NSUserTrackingUsageDescription", "NSSiriUsageDescription", "NSAppleMusicUsageDescription",
]
PLIST = re.compile(r"^Payload/[^/]+\.app/(PlugIns/[^/]+\.appex/)?Info\.plist$")

def main(src, dst):
    if src == dst:
        sys.exit("Output must differ from input")
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info)
            if PLIST.match(info.filename):
                binary = data.startswith(b"bplist")
                plist = plistlib.loads(data)
                added = [k for k in KEYS if k not in plist]
                for k in added:
                    plist[k] = "This app needs access for this feature."
                fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
                data = plistlib.dumps(plist, fmt=fmt)
                print(f"{info.filename}: added {len(added)}")
            zout.writestr(info, data)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
