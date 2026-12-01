#!/bin/sh
# Sets up a Linux server as a TincMesh hub and exit node, then prints an
# invitation for the app. Run it as root; run it again for every new device:
#
#     sh tincmesh-server.sh [device-name]
#
# The first run installs tinc 1.1, creates the network, routes the VPN range
# into tinc and NATs it out to the Internet (so rules can send sites through
# this server), and starts tinc at boot. An existing network in /etc/tinc is
# adopted instead of created. Every run prints an invitation URL, and a QR
# code when qrencode is installed, with a free VPN address assigned.
#
# Settings (environment variables, only used when creating a network):
#   NET      network name             (default: the only one in /etc/tinc, else tincmesh)
#   NAME     this server's node name  (default: hostname)
#   PORT     port tinc listens on     (default: 655)
#   RANGE    VPN range, a /24         (default: 10.200.0.0/24; the server takes .1)
#   ADDRESS  public name or IP devices connect to (default: detected)
#
# ISOLATED=1 (pass it on every run) makes a sandboxed network, e.g. for App
# Review on a server that also runs other networks: no forwarding or NAT, and
# members can only ping this server; everything else on it is unreachable.
set -eu

die() { echo "tincmesh-server: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"

device=${1:-phone}
case $device in *[!A-Za-z0-9_]*|"") die "device names may only contain letters, digits and underscores" ;; esac

# --- tinc 1.1 -----------------------------------------------------------------

install_packages() {
    if command -v apk >/dev/null; then
        apk add -q tinc-pre iptables
    elif command -v apt-get >/dev/null; then
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tinc iptables
    elif command -v dnf >/dev/null; then
        dnf install -y -q tinc iptables
    else
        die "install tinc 1.1 and iptables, then run this again"
    fi
}

# tinc 1.0 has no tinc command at all, and some 1.1 builds report version UNKNOWN.
tinc_is_11() { command -v tinc >/dev/null && tinc --help 2>&1 | grep -q invite; }

if ! tinc_is_11 || ! command -v iptables >/dev/null; then
    install_packages
fi
tinc_is_11 || die "tinc 1.1 is required (1.0 has no invitations), but this system's package is older. Install tinc 1.1pre18 from https://tinc-vpn.org and run this again."

# --- network ------------------------------------------------------------------

if [ -z "${NET:-}" ]; then
    existing=$(ls -d /etc/tinc/*/tinc.conf 2>/dev/null | sed 's|/etc/tinc/||; s|/tinc.conf||')
    case $(echo "$existing" | grep -c .) in
        0) NET=tincmesh ;;
        1) NET=$existing ;;
        *) die "several networks in /etc/tinc ($(echo $existing)); choose one with NET=..." ;;
    esac
fi
dir=/etc/tinc/$NET

conf() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//Ip" "$2" | head -1; }

if [ ! -f "$dir/tinc.conf" ]; then
    name=${NAME:-$(hostname -s | tr -c 'A-Za-z0-9_\n' _)}
    port=${PORT:-655}
    range=${RANGE:-10.200.0.0/24}
    case $range in *.0/24) ;; *) die "RANGE must be a /24 such as 10.200.0.0/24" ;; esac
    address=${ADDRESS:-}
    if [ -z "$address" ]; then
        address=$(wget -qO- -T 5 https://api.ipify.org 2>/dev/null || curl -fsS -m 5 https://api.ipify.org 2>/dev/null || true)
        [ -n "$address" ] || die "could not detect this server's public address; set ADDRESS=..."
    fi
    echo "Creating network $NET: node $name, $address port $port, range $range"
    tinc -n "$NET" init "$name"
    tinc -n "$NET" set Port "$port"
    tinc -n "$NET" add Address "$address"
    tinc -n "$NET" add Subnet "${range%.0/24}.1/32"
fi

name=$(conf Name "$dir/tinc.conf")
[ -n "$name" ] || die "$dir/tinc.conf has no Name"
server_ip=$(conf Subnet "$dir/hosts/$name" | sed 's|/32$||')
case $server_ip in *.*.*.*) ;; *) die "hosts/$name needs an IPv4 Subnet such as 10.200.0.1/32" ;; esac
prefix=${server_ip%.*}

# Forward everything that is not for this server through the kernel, which
# routes it back into tinc or NATs it out to the Internet.
if [ -n "${ISOLATED:-}" ]; then
    # tinc itself must not relay between members either.
    grep -vi '^[[:space:]]*Forwarding[[:space:]]*=' "$dir/tinc.conf" > "$dir/tinc.conf.tmp" || true
    echo "Forwarding = off" >> "$dir/tinc.conf.tmp"
    cat "$dir/tinc.conf.tmp" > "$dir/tinc.conf"
    rm -f "$dir/tinc.conf.tmp"
else
    grep -qi '^[[:space:]]*Forwarding[[:space:]]*=' "$dir/tinc.conf" || echo "Forwarding = kernel" >> "$dir/tinc.conf"
fi

marker="# Managed by tincmesh-server.sh"
for script in tinc-up tinc-down; do
    if [ -f "$dir/$script" ] && ! grep -q "$marker" "$dir/$script"; then
        mv "$dir/$script" "$dir/$script.orig"
        echo "Replaced $dir/$script (kept as $script.orig)"
    fi
done
if [ -n "${ISOLATED:-}" ]; then
cat > "$dir/tinc-up" <<EOF
#!/bin/sh
$marker (isolated)
ip link set "\$INTERFACE" up
ip addr add $server_ip/24 dev "\$INTERFACE"
# Members may ping this server and get replies; nothing else gets in or through.
iptables -I INPUT 1 -i "\$INTERFACE" -j DROP
iptables -I INPUT 1 -i "\$INTERFACE" -p icmp -j ACCEPT
iptables -I INPUT 1 -i "\$INTERFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -I FORWARD 1 -i "\$INTERFACE" -j DROP
iptables -I FORWARD 1 -o "\$INTERFACE" -j DROP
EOF
cat > "$dir/tinc-down" <<EOF
#!/bin/sh
$marker (isolated)
iptables -D FORWARD -o "\$INTERFACE" -j DROP
iptables -D FORWARD -i "\$INTERFACE" -j DROP
iptables -D INPUT -i "\$INTERFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -D INPUT -i "\$INTERFACE" -p icmp -j ACCEPT
iptables -D INPUT -i "\$INTERFACE" -j DROP
ip addr del $server_ip/24 dev "\$INTERFACE"
ip link set "\$INTERFACE" down
EOF
else
cat > "$dir/tinc-up" <<EOF
#!/bin/sh
$marker
ip link set "\$INTERFACE" up
ip addr add $server_ip/24 dev "\$INTERFACE"
sysctl -q -w net.ipv4.ip_forward=1
iptables -I FORWARD 1 -i "\$INTERFACE" -j ACCEPT
iptables -I FORWARD 1 -o "\$INTERFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -I POSTROUTING 1 -s $prefix.0/24 ! -o "\$INTERFACE" -j MASQUERADE
EOF
cat > "$dir/tinc-down" <<EOF
#!/bin/sh
$marker
iptables -t nat -D POSTROUTING -s $prefix.0/24 ! -o "\$INTERFACE" -j MASQUERADE
iptables -D FORWARD -o "\$INTERFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -D FORWARD -i "\$INTERFACE" -j ACCEPT
ip addr del $server_ip/24 dev "\$INTERFACE"
ip link set "\$INTERFACE" down
EOF
fi
chmod 755 "$dir/tinc-up" "$dir/tinc-down"

# --- service ------------------------------------------------------------------

if tinc -n "$NET" pid >/dev/null 2>&1; then
    tinc -n "$NET" reload
elif command -v rc-service >/dev/null; then
    grep -qx "NETWORK: $NET" /etc/conf.d/tinc.networks 2>/dev/null || echo "NETWORK: $NET" >> /etc/conf.d/tinc.networks
    rc-update add tincd default >/dev/null
    # One OpenRC service runs every network: restarting it would drop the
    # others, so start just this one when the service is already running.
    if rc-service tincd status >/dev/null 2>&1; then
        tincd -n "$NET"
    else
        rc-service tincd start
    fi
elif command -v systemctl >/dev/null; then
    systemctl enable --now "tinc@$NET"
else
    tincd -n "$NET"
fi
sleep 1
tinc -n "$NET" pid >/dev/null 2>&1 || die "tinc did not start; see 'tincd -n $NET -D -d3'"

# --- invitation ---------------------------------------------------------------

# Make the device name unique, then give it the lowest free address. Addresses
# of joined nodes and of outstanding invitations are both taken.
base=$device
n=2
while [ -e "$dir/hosts/$device" ] || grep -qsx "Name = $device" "$dir"/invitations/????????????????????????; do
    device=${base}_$n
    n=$((n + 1))
done
taken=$(cat "$dir"/hosts/* "$dir"/invitations/???????????????????????? 2>/dev/null |
    sed -n "s|^[[:space:]]*Subnet[[:space:]]*=[[:space:]]*\($prefix\.[0-9]*\)\(/32\)\{0,1\}[[:space:]]*$|\1|p")
ip=
for i in $(seq 2 254); do
    echo "$taken" | grep -qx "$prefix.$i" || { ip=$prefix.$i; break; }
done
[ -n "$ip" ] || die "no free address left in $prefix.0/24"

before=$(ls "$dir/invitations" 2>/dev/null || true)
url=$(tinc -n "$NET" invite "$device")
file=
for f in $(ls "$dir/invitations"); do
    echo "$before" | grep -qx "$f" || file=$dir/invitations/$f
done
[ -n "$file" ] || die "could not find the invitation file tinc just wrote"
# Lines before the first "#---" separator are the invitee's own settings.
awk -v name="Name = $device" -v ip="$ip" '{ print } $0 == name { print "Ifconfig = " ip "/24"; print "Subnet = " ip }' \
    "$file" > "$file.tmp"
cat "$file.tmp" > "$file"
rm -f "$file.tmp"

echo
echo "Invitation for $device ($ip), valid for a week and usable once:"
echo
echo "    $url"
echo
if command -v qrencode >/dev/null; then
    qrencode -t ansiutf8 "$url"
fi
echo "In TincMesh: Join Network, then paste the URL or scan the QR code."
