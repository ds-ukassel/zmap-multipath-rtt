#!/usr/bin/env bash
# Self-contained functional test for the four multipath probe modules.
#
# Builds a small virtual network inside an unprivileged user+network
# namespace (no root needed, nothing on the host is touched):
#
#                    brA (10.0.0.0/24)          brB (10.0.1.0/24)
#   [zmap 10.0.0.1] ------+---- [r1] --(+D1)------+---- [target 10.0.1.10]
#                         +---- [r2] --(+D2)------+     (default gw = r1)
#
# r1 / r2 are routers whose brA-side MACs are the two "egress" next hops listed
# in the route table. netem adds D1 (5 ms) / D2 (25 ms) on the forward path, so
# each path has a distinct, known RTT.
#
# Usage: test/multipath_lab/multipath_lab.sh <path-to-zmap> [outdir]
# Exit status is non-zero if any check fails.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${MPLAB_INNER:-}" != 1 ]]; then
	ZMAP="$(readlink -f "${1:?usage: $0 <path-to-zmap> [outdir]}")"
	OUT="$(readlink -f "${2:-$(mktemp -d)}")"
	mkdir -p "$OUT"
	MPLAB_INNER=1 exec unshare --user --map-root-user --net --fork \
		"$0" "$ZMAP" "$OUT"
fi

ZMAP="$1"
OUT="$2"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

R1_MAC=02:00:00:00:00:01
R2_MAC=02:00:00:00:00:02
TARGET=10.0.1.10
D1=5ms
D2=25ms

# ---------------------------------------------------------------- topology --
declare -A NS
mkns() { unshare --net sleep infinity & NS[$1]=$!; PIDS+=($!); }
in_ns() { local n=$1; shift; nsenter --preserve-credentials -t "${NS[$n]}" -n "$@"; }
for n in zmap r1 r2 target; do mkns $n; done
sleep 0.2

ip link add name brA type bridge && ip link set dev brA up
ip link add name brB type bridge && ip link set dev brB up
# link <ns> <ifname> <bridge> [mac]
link() {
	ip link add name "$1-$2" type veth peer name "$2"
	ip link set dev "$1-$2" master "$3" up
	ip link set dev "$2" netns "${NS[$1]}"
	[[ -n "${4:-}" ]] && in_ns "$1" ip link set dev "$2" address "$4"
	in_ns "$1" ip link set dev "$2" up
	in_ns "$1" ip link set dev lo up
}
link zmap z0 brA 02:00:00:00:00:10
link r1 a0 brA $R1_MAC
link r2 a0 brA $R2_MAC
link r1 b0 brB 02:00:00:00:01:01
link r2 b0 brB 02:00:00:00:01:02
link target t0 brB 02:00:00:00:00:20

in_ns zmap ip addr add 10.0.0.1/24 dev z0
in_ns zmap ip route add 10.0.1.0/24 via 10.0.0.2
in_ns r1 ip addr add 10.0.0.2/24 dev a0
in_ns r1 ip addr add 10.0.1.2/24 dev b0
in_ns r2 ip addr add 10.0.0.3/24 dev a0
in_ns r2 ip addr add 10.0.1.3/24 dev b0
in_ns target ip addr add $TARGET/24 dev t0
in_ns target ip route add default via 10.0.1.2
for n in r1 r2; do
	in_ns $n sysctl -qw net.ipv4.ip_forward=1
	in_ns $n sysctl -qw net.ipv4.icmp_ratelimit=0
done
in_ns target sysctl -qw net.ipv4.icmp_ratelimit=0
# static neighbours on brB: otherwise ARP exchanges also go through netem and
# the first probe on each path sees twice the delay
for n in r1 r2; do
	in_ns $n ip neigh replace $TARGET lladdr 02:00:00:00:00:20 dev b0 nud permanent
done
in_ns target ip neigh replace 10.0.1.2 lladdr 02:00:00:00:01:01 dev t0 nud permanent
set_delay() {
	in_ns r1 tc qdisc replace dev b0 root netem delay "$1"
	in_ns r2 tc qdisc replace dev b0 root netem delay "$2"
}
set_delay $D1 $D2

# target services: TCP 80 open, TCP 81 rejected with ICMP port unreachable,
# UDP 5353 closed (kernel answers ICMP port unreachable).
in_ns target socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:true &
PIDS+=($!)
in_ns target nft -f - <<'EOF'
table inet lab {
	chain input {
		type filter hook input priority 0;
		tcp dport 81 reject with icmp type port-unreachable
	}
}
EOF
sleep 0.3

printf '10.0.1,%s,%s\n' $R1_MAC $R2_MAC >"$OUT/routes.csv"
: >"$OUT/blocklist.conf"

# ------------------------------------------------------------------ runner --
# run_zmap <name> <module> <fields> [extra zmap args...]
run_zmap() {
	local name=$1 mod=$2 fields=$3
	shift 3
	in_ns zmap "$ZMAP" -M "$mod" --probe-args="$OUT/routes.csv" \
		-i z0 -S 10.0.0.1 -G $R1_MAC -b "$OUT/blocklist.conf" \
		--disable-syslog -r 100 -c "${COOLDOWN:-2}" -O csv -f "$fields" \
		-o "$OUT/$name.csv" "$@" $TARGET/32 >"$OUT/$name.log" 2>&1 ||
		echo "zmap run '$name' exited with $? (see $OUT/$name.log)"
}

F_ICMP=saddr,eth_sent_payload_dst,rtt_us,classification,success
F_TCP=saddr,sport,dport,eth_sent_payload_dst,rtt_us,classification,success
F_UDP=saddr,dport,eth_sent_payload_dst,rtt_us,classification,success

echo "[*] functional runs ($D1 via r1, $D2 via r2)"
run_zmap icmp icmp_echoscan_sweeproutes $F_ICMP
run_zmap icmp_ttl1 icmp_echoscan_sweeproutes $F_ICMP --probe-ttl=1
run_zmap syn tcp_synscan_multipath_rtt $F_TCP -p 80
run_zmap ack_rst tcp_ackscan_multipath_rtt $F_TCP -p 80
run_zmap ack_icmp tcp_ackscan_multipath_rtt $F_TCP -p 81
run_zmap syn_icmp tcp_synscan_multipath_rtt $F_TCP -p 81
run_zmap udp udp_multipath_rtt $F_UDP -p 5353

# echo replies whose payload is truncated to 4 bytes (kernel echo disabled)
in_ns target sysctl -qw net.ipv4.icmp_echo_ignore_all=1
in_ns target python3 -I "$HERE/truncating_echo_responder.py" 4 &
TRUNC_PID=$!
PIDS+=($TRUNC_PID)
sleep 0.3
run_zmap icmp_trunc icmp_echoscan_sweeproutes $F_ICMP
kill $TRUNC_PID 2>/dev/null || true
in_ns target sysctl -qw net.ipv4.icmp_echo_ignore_all=0

# Seconds-field wrap: the TCP modules keep 6 bits of seconds, UDP keeps 7.
# Send during second 126/127 (mod 128) with a 2.5 s path delay so every reply
# arrives after the counter wrapped (128 = 0 mod 64 and mod 128).
if [[ "${MPLAB_SKIP_WRAP:-}" != 1 ]]; then
	set_delay 2500ms 2600ms
	python3 -I -c 'import time
while True:
    t = time.time() % 128
    if 126.0 <= t < 126.3: break
    time.sleep(0.02)'
	echo "[*] wrap runs started at $(date +%s) (mod 128 = $(($(date +%s) % 128)))"
	WRAP=()
	COOLDOWN=5 run_zmap wrap_syn tcp_synscan_multipath_rtt $F_TCP -p 80 &
	WRAP+=($!)
	COOLDOWN=5 run_zmap wrap_ack tcp_ackscan_multipath_rtt $F_TCP -p 81 &
	WRAP+=($!)
	COOLDOWN=5 run_zmap wrap_udp udp_multipath_rtt $F_UDP -p 5353 &
	WRAP+=($!)
	wait "${WRAP[@]}" || true
	set_delay $D1 $D2
fi

echo "[*] results in $OUT"
python3 -I "$HERE/check_results.py" "$OUT" $R1_MAC $R2_MAC
