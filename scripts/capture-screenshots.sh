#!/bin/zsh
# Capture App Store screenshots from the Simulator using the Debug-only demo
# mesh (App/Debug/DemoMode.swift). Output: fastlane/screenshots/en-US/
#   iPhone 6.9" (1320x2868) and iPad 13" (2064x2752)
#
# Usage: scripts/capture-screenshots.sh ["iPhone sim name"] ["iPad sim name"]
set -euo pipefail
cd "$(dirname "$0")/.."

IPHONE="${1:-iPhone 18 Pro Max}"
IPAD="${2:-iPad Pro 13-inch (M5)}"
BUNDLE="com.skychord.tincmesh"
DD="build/screenshots-derived"
OUT="fastlane/screenshots/en-US"

udid() {
  xcrun simctl list devices available -j | python3 -c "
import json,sys
d=json.load(sys.stdin)['devices']
print(next(x['udid'] for v in d.values() for x in v if x['name']==sys.argv[1]))" "$1"
}

xcodegen generate --quiet
xcodebuild -project TincMesh.xcodeproj -scheme TincMesh -configuration Debug \
  -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$DD" CODE_SIGNING_ALLOWED=NO build -quiet
APP="$DD/Build/Products/Debug-iphonesimulator/TincMesh.app"

mkdir -p "$OUT"; rm -f "$OUT"/*.(png|jpg)(N)

capture() {  # capture <sim name> <prefix>
  local id; id=$(udid "$1"); local prefix=$2
  echo "Capturing on $1"
  # A fresh boot clears system alerts left over from other apps.
  xcrun simctl shutdown "$id" 2>/dev/null || true
  xcrun simctl boot "$id"
  xcrun simctl bootstatus "$id" -b >/dev/null
  xcrun simctl ui "$id" appearance light
  xcrun simctl status_bar "$id" override --time 9:41 --batteryState charged --batteryLevel 100 \
    --cellularMode active --cellularBars 4 --wifiMode active --wifiBars 3
  xcrun simctl uninstall "$id" "$BUNDLE" 2>/dev/null || true
  xcrun simctl install "$id" "$APP"

  shot() {  # shot <name> <launch args...>
    local name=$1; shift
    xcrun simctl terminate "$id" "$BUNDLE" 2>/dev/null || true
    xcrun simctl launch "$id" "$BUNDLE" -demoMesh "$@" >/dev/null
    sleep 4
    # JPEG: App Store Connect rejects PNGs with an alpha channel (Simulator PNGs have one).
    xcrun simctl io "$id" screenshot --type=jpeg "$OUT/${prefix}-${name}.jpg" >/dev/null 2>&1
  }
  shot 1-devices
  shot 2-device-detail -openNode nyc
  shot 3-rules         -openRules
  shot 4-invite        -openInvite
  shot 5-settings      -openSettings

  xcrun simctl terminate "$id" "$BUNDLE" 2>/dev/null || true
  xcrun simctl status_bar "$id" clear
}

capture "$IPHONE" iphone
capture "$IPAD" ipad
echo "Screenshots written to $OUT"
