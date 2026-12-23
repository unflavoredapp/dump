#!/usr/bin/env python3
"""Add missing privacy strings to an IPA. Re-sign the output before installing.

Usage: python3 add_privacy.py input.ipa output.ipa
"""
import os
import plistlib
import re
import sys
import tempfile
import zipfile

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
# Main app, PlugIns appex, Watch app, and Watch appex Info.plist files.
PLIST = re.compile(
    r"^Payload/[^/]+\.app/"
    r"(?:PlugIns/[^/]+\.appex/)?"
    r"(?:Watch/[^/]+\.app/(?:PlugIns/[^/]+\.appex/)?)?"
    r"Info\.plist$"
)
DEFAULT = "This app needs access for this feature."


def same_path(src, dst):
    if os.path.abspath(src) == os.path.abspath(dst):
        return True
    try:
        return os.path.exists(dst) and os.path.samefile(src, dst)
    except OSError:
        return False


def needs_string(plist, key):
    value = plist.get(key)
    return not isinstance(value, str) or not value.strip()


def patch_plist(data):
    binary = data.startswith(b"bplist")
    plist = plistlib.loads(data)
    if not isinstance(plist, dict):
        raise ValueError("Info.plist is not a dictionary")
    changed = [k for k in KEYS if needs_string(plist, k)]
    for k in changed:
        plist[k] = DEFAULT
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    return plistlib.dumps(plist, fmt=fmt), changed


def main(src, dst):
    if same_path(src, dst):
        sys.exit("Output must differ from input")
    if not zipfile.is_zipfile(src):
        sys.exit("Input is not an IPA zip")

    dst_dir = os.path.dirname(os.path.abspath(dst)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".add_privacy.", suffix=".ipa", dir=dst_dir)
    os.close(fd)
    try:
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if PLIST.match(info.filename):
                    data, changed = patch_plist(data)
                    print(f"{info.filename}: updated {len(changed)}")
                zout.writestr(info, data)
        os.replace(tmp, dst)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
