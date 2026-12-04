#!/bin/sh
# Emulate the protected service's access-link capacity: finite tbf on the host-side veth of
# the victim pod (builder node). Usage: shape_victim.sh <host_ifindex> <rate> <latency>
set -eu
IDX="$1"; RATE="${2:-20mbit}"; LAT="${3:-50ms}"
DEV=$(ip -o link | awk -F': ' -v i="$IDX" '$1==i {sub(/@.*/,"",$2); print $2}')
[ -n "$DEV" ] || { echo "no veth with ifindex $IDX" >&2; exit 1; }
tc qdisc replace dev "$DEV" root tbf rate "$RATE" burst 32kbit latency "$LAT"
tc qdisc show dev "$DEV"
