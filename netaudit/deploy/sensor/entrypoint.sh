#!/bin/bash
# Sensor entrypoint: mirror interface -> Suricata -> wazuh-netaudit-agent.
set -euo pipefail

: "${MIRROR_IF:=netaudit0}"
: "${MIRROR_LOCAL:?address of this host that the router sends the mirror to}"
: "${MIRROR_REMOTE:?address of the router}"
: "${HOME_NET:=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]}"
: "${EVE_MAX_MB:=512}"
# Rule sources of suricata-update. Once one is enabled the default (et/open) is
# no longer implied, so it is listed too.
: "${RULE_SOURCES:=et/open stamus/lateral ptrules/open echap/stalkerware}"
EVE=/var/log/suricata/eve.json

log() { echo "sensor: $*"; }

# GRETAP end of the mirror. The router encapsulates every mirrored frame to
# MIRROR_LOCAL; the kernel hands the inner Ethernet frames to MIRROR_IF.
if ! ip link show "$MIRROR_IF" >/dev/null 2>&1; then
    ip link add "$MIRROR_IF" type gretap local "$MIRROR_LOCAL" remote "$MIRROR_REMOTE"
fi
# No address of its own: the interface only receives (addrgenmode none keeps
# the kernel from assigning an IPv6 link-local address and announcing it).
ip link set "$MIRROR_IF" addrgenmode none
ip link set "$MIRROR_IF" arp off multicast off promisc on up
# The mirrored frames are copies of other hosts' traffic. Packet sockets
# (Suricata) see them before tc ingress does, so dropping everything here keeps
# the host's IP stack from forwarding or answering them.
tc qdisc replace dev "$MIRROR_IF" clsact
tc filter replace dev "$MIRROR_IF" ingress pref 1 matchall action drop

cleanup() {
    log "stopping"
    kill "${pids[@]}" 2>/dev/null || true
    wait || true
    ip link del "$MIRROR_IF" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 0' TERM INT
pids=()

CONF=/opt/netaudit/suricata.yaml
update_rules() {
    timeout 300 suricata-update --suricata-conf "$CONF" --disable-conf /opt/netaudit/disable.conf \
        --no-test --no-reload >/dev/null
}

enable_sources() {
    timeout 120 suricata-update update-sources >/dev/null 2>&1 || return 1
    for source in $RULE_SOURCES; do
        suricata-update enable-source "$source" >/dev/null 2>&1 || log "cannot enable rule source $source"
    done
}
enable_sources || log "rule source index not reachable, keeping the enabled sources"

# Rules: refreshed at every start and then daily. Without network access the
# sensor runs with the rules the volume already has.
log "updating rules"
update_rules || log "rule update failed, using the rules already downloaded"
touch /var/lib/suricata/rules/suricata.rules

suricata -c "$CONF" -i "$MIRROR_IF" -k none \
    --set "vars.address-groups.HOME_NET=${HOME_NET}" &
pids+=($!)
suricata_pid=$!

(
    while sleep 86400; do
        update_rules && kill -USR2 "$suricata_pid" || true
    done
) &
pids+=($!)

# Keep eve.json bounded. The agent follows the rename; Suricata reopens on HUP.
(
    while sleep 300; do
        size_mb=$(( $(stat -c %s "$EVE" 2>/dev/null || echo 0) / 1048576 ))
        if [ "$size_mb" -ge "$EVE_MAX_MB" ]; then
            mv -f "$EVE" "$EVE.1" && kill -HUP "$suricata_pid"
        fi
    done
) &
pids+=($!)

until [ -e "$EVE" ]; do
    kill -0 "$suricata_pid" 2>/dev/null || { log "suricata exited"; exit 1; }
    sleep 1
done

wazuh-netaudit-agent -config /etc/wazuh-netaudit/agent.json &
pids+=($!)

# Exit when either main process does, so the container restarts as a whole.
wait -n "$suricata_pid" "${pids[-1]}"
log "a process exited"
exit 1
