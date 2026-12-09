#!/bin/bash
# Single-segment lab policy, not an ICCP implementation. Runs in each peer.
set -eu
exec >>/tmp/peer-guard.log 2>&1
case "$1" in leaf-3|leaf-4) ;; *) exit 2 ;; esac
fenced=yes
while sleep 0.1; do
    if [[ "$1" == leaf-4 ]]; then
        target=yes
        if grep -qx 1 /sys/class/net/peer0/carrier 2>/dev/null &&
           ip route show table 1099 192.0.2.103/32 | grep -q 'via 169.254.44.0.*proto bgp'; then
            target=no
        fi
        if [[ "$target" != "$fenced" ]] ||
           { [[ "$target" == yes ]] && ip link show eth3 | grep -qE '<([^>]*,)?UP[,>]'; }; then
            if [[ "$target" == yes ]]; then
                ip link set eth3 down
            else
                ip link set eth3 up
            fi
            fenced="$target"
            echo "$(date -u +%FT%TZ) secondary fenced=$fenced"
        fi
    fi
    # Local actor must forward. A synchronized collecting partner can receive
    # already, waiting for its later Distributing bit leaves the gateway down.
    if grep -qx 1 /sys/class/net/bond7/carrier 2>/dev/null &&
       awk '/^Slave Interface:/ { member = ($3 == "eth3") }
            /details actor/ { side = "actor" }
            /details partner/ { side = "partner" }
            member && /port state:/ { state[side] = int($3/4) }
            END { exit !(state["actor"] == 15 && (state["partner"] == 7 || state["partner"] == 15)) }' /proc/net/bonding/bond7; then
        if ! ip link show vlan220 | grep -qE '<([^>]*,)?UP[,>]'; then
            ip link set vlan220 up
            echo "$(date -u +%FT%TZ) SVI up"
        fi
    elif ip link show vlan220 | grep -qE '<([^>]*,)?UP[,>]'; then
        ip link set vlan220 down
        echo "$(date -u +%FT%TZ) SVI down"
    fi
done
