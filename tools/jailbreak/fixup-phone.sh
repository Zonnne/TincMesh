#!/bin/sh
# Makes an ad-hoc TincMesh install usable on a jailbroken iPhone (Dopamine +
# AppSync). Run it from the Mac after every install of the ipa:
#
#     tools/jailbreak/fixup-phone.sh root@192.168.1.44 [TEAMID]
#
# It fixes two problems with such installs:
#
# 1. The VPN never starts ("Found 0 extension(s) with identifier
#    ...PacketTunnel" in the phone's log). LaunchServices registered the
#    tunnel extension without its data container, and iOS skips such
#    extensions when looking one up. register.m re-registers the app with
#    every container path filled in.
# 2. The app cannot talk to the running tunnel ("not entitled to establish
#    IPC with plugins"), so node status shows nothing. Both binaries are
#    re-signed with their bundle IDs as signing identifiers and
#    team-prefixed application-identifier entitlements.
#
# Needs ssh access as root (sshpass is used if SSHPASS is set) and Xcode.
set -eu

target=${1:?usage: $0 root@phone [TEAMID]}
team=${2:-$(sed -n 's/^DEVELOPMENT_TEAM *= *//p' "$(dirname "$0")/../../Config/Shared.xcconfig")}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "${SSHPASS:-}" ]; then
    ssh() { sshpass -e command ssh "$@"; }
    scp() { sshpass -e command scp "$@"; }
fi

remote=/var/jb/usr/local/libexec/tincmesh
app_id=com.example.tincmesh
ext_id=$app_id.PacketTunnel

xcrun -sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 -fobjc-arc \
    -framework Foundation -framework Security -framework MobileCoreServices \
    "$here/register.m" -o "$work/register"

for id in $app_id $ext_id; do
    cat > "$work/$id.entitlements" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>application-identifier</key><string>$team.$id</string>
<key>com.apple.developer.team-identifier</key><string>$team</string>
<key>com.apple.developer.networking.networkextension</key><array><string>packet-tunnel-provider</string></array>
<key>com.apple.security.application-groups</key><array><string>group.$app_id</string></array>
<key>keychain-access-groups</key><array><string>$team.$id</string></array>
<key>get-task-allow</key><true/>
</dict></plist>
EOF
done

ssh "$target" "mkdir -p $remote"
scp -q "$work/register" "$here/register.entitlements" "$work"/*.entitlements "$target:$remote/"

ssh "$target" sh -s <<EOF
set -eu
cd $remote
ldid -Sregister.entitlements register

info=\$(uicache -i $app_id)
field() { echo "\$info" | sed -n "s|^\$1 ||p"; }
app=\$(field 'Path:')
container=\$(field 'Container Path:')
group=\$(field 'Group Container: group.$app_id ->')
plugin=\$(field 'App Plugin Container: $ext_id ->')
[ -n "\$app" ] && [ -n "\$container" ] && [ -n "\$group" ] && [ -n "\$plugin" ] || {
    echo "Could not find TincMesh's containers; open the app once and retry." >&2
    echo "\$info" >&2
    exit 1
}

resign() {
    cp -p "\$1" "\$1.new"
    ldid -S$remote/\$2.entitlements -I\$2 "\$1.new"
    chown _installd:_installd "\$1.new"
    mv -f "\$1.new" "\$1"
}
resign "\$app/TincMesh" $app_id
resign "\$app/PlugIns/PacketTunnel.appex/PacketTunnel" $ext_id

./register "\$app" "\$container" "\$plugin" group.$app_id "\$group"

# Running copies still carry the old signature.
for pid in \$(ps ax -o pid= -o command= | grep 'TincMesh.app/' | grep -v grep | sed 's/^ *\([0-9]*\).*/\1/'); do
    kill "\$pid"
done
echo "Done. Open TincMesh and connect."
EOF
