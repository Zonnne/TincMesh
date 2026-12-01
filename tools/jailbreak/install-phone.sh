#!/bin/sh
# Replaces the TincMesh already installed on a jailbroken iPhone with a new
# build, keeping its data and VPN configuration, then runs fixup-phone.sh:
#
#     xcodebuild -project TincMesh.xcodeproj -scheme TincMesh -sdk iphoneos \
#         -configuration Release CODE_SIGNING_ALLOWED=NO -derivedDataPath build/dd build
#     tools/jailbreak/install-phone.sh root@192.168.1.44 build/dd/Build/Products/Release-iphoneos/TincMesh.app
#
# The app must have been installed once (e.g. from an ipa through AppSync).
set -eu

target=${1:?usage: $0 root@phone path/to/TincMesh.app}
app=${2:?usage: $0 root@phone path/to/TincMesh.app}
here=$(cd "$(dirname "$0")" && pwd)
[ -x "$app/TincMesh" ] || { echo "$app is not a TincMesh build" >&2; exit 1; }

if [ -n "${SSHPASS:-}" ]; then
    ssh() { sshpass -e command ssh "$@"; }
fi

dest=$(ssh "$target" "uicache -i com.example.tincmesh | sed -n 's|^Path: ||p'")
[ -n "$dest" ] || { echo "TincMesh is not installed on $target" >&2; exit 1; }

# Stop running copies, then swap the bundle's contents in place.
ssh "$target" "for pid in \$(ps ax -o pid= -o command= | grep 'TincMesh.app/' | grep -v grep | sed 's/^ *\([0-9]*\).*/\1/'); do kill \"\$pid\"; done"
COPYFILE_DISABLE=1 tar --no-xattrs -C "$app" -cf - . | ssh "$target" "set -e
    rm -rf '$dest.new' && mkdir '$dest.new' && tar -C '$dest.new' -xf -
    chown -R _installd:_installd '$dest.new'
    rm -rf '$dest' && mv '$dest.new' '$dest'"

"$here/fixup-phone.sh" "$target"
