#!/bin/bash
# Load the centralized agent configuration (content/groups/<group>/agent.conf).
#
#   load-groups.sh check                    validate the files, change nothing
#   load-groups.sh apply                    validate, then activate; creates missing groups
#   load-groups.sh assign AGENT_ID GROUP    add an agent to a group
#   load-groups.sh status                   groups, their agents and files
#
# https://documentation.wazuh.com/5.0/user-manual/reference/centralized-configuration.html
# The OpenWrt and sensor agents of this project do not read agent.conf.
set -euo pipefail

MANAGER=${MANAGER:-netaudit-wazuh.manager}
CONTENT=$(cd "$(dirname "$0")/../content/groups" && pwd)
SHARED=/etc/wazuh-manager/shared
BIN=/var/wazuh-manager/bin

in_manager() { docker exec -i "$MANAGER" "$@"; }

groups() { find "$CONTENT" -mindepth 2 -maxdepth 2 -name agent.conf -printf '%h\n' | xargs -n1 basename | sort; }

# Upload next to the live files under a dot name, which the manager does not distribute.
upload() {
    in_manager sh -c "umask 007; cat > $SHARED/.$1.conf.tmp" < "$CONTENT/$1/agent.conf"
    echo -n "$1: "
    in_manager "$BIN/verify-agent-conf" -f "$SHARED/.$1.conf.tmp"
}

discard() { for g in $(groups); do in_manager rm -f "$SHARED/.$g.conf.tmp"; done; }

case ${1:-} in
check)
    trap discard EXIT
    for g in $(groups); do upload "$g"; done
    ;;
apply)
    trap discard EXIT
    for g in $(groups); do upload "$g"; done
    for g in $(groups); do
        in_manager test -d "$SHARED/$g" || in_manager "$BIN/agent_groups" -q -a -g "$g"
        in_manager sh -c "chown wazuh-manager:wazuh-manager $SHARED/.$g.conf.tmp &&
            chmod 660 $SHARED/.$g.conf.tmp && mv $SHARED/.$g.conf.tmp $SHARED/$g/agent.conf"
        echo "$g: active"
    done
    ;;
assign)
    [ $# -eq 3 ] || { echo "usage: $0 assign AGENT_ID GROUP" >&2; exit 2; }
    in_manager "$BIN/agent_groups" -q -a -i "$2" -g "$3"
    ;;
status)
    in_manager "$BIN/agent_groups" -l
    for g in $(groups); do in_manager "$BIN/agent_groups" -c -g "$g" || true; done
    ;;
*)
    sed -n '2,11s/^# \{0,1\}//p' "$0" >&2
    exit 2
    ;;
esac
