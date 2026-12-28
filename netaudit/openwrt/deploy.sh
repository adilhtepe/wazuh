#!/usr/bin/env bash
# Install the traffic mirror and wazuh-netaudit-agent on the OpenWrt router.
# Usage: deploy.sh [ssh-host]   (default: openwrt, from ~/.ssh/config)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
host="${1:-openwrt}"
deploy="$here/../deploy"
agent="$here/../netaudit-agent/dist/wazuh-netaudit-agent-linux-arm64"
ca="$deploy/secrets/root-ca.pem" # the CA certificate (public), exported from the manager
pass="$deploy/secrets/authd.pass"

ssh "$host" 'apk add kmod-gre >/dev/null 2>&1 || true; lsmod | grep -q "^ip_gre " || modprobe ip_gre'

# Dropbear has no sftp server: stream a tarball instead of scp.
# root owns the files on the router, whoever runs this script
tar -C "$here/files" --owner=0 --group=0 --mode=go-w -cf - . | ssh "$host" 'tar -C / -xf -'
ssh "$host" 'cat > /usr/bin/wazuh-netaudit-agent.new && chmod 755 /usr/bin/wazuh-netaudit-agent.new && mv /usr/bin/wazuh-netaudit-agent.new /usr/bin/wazuh-netaudit-agent' < "$agent"
ssh "$host" 'cat > /etc/wazuh-netaudit/root-ca.pem' < "$ca"
ssh "$host" '. /etc/openwrt_release; sed -i "s/@OS_VERSION@/$DISTRIB_RELEASE/" /etc/wazuh-netaudit/agent.json; chmod 700 /etc/wazuh-netaudit'

# Enroll once. The enrollment password only exists on the router for this step.
if ! ssh "$host" 'test -s /etc/wazuh-netaudit/identity.json'; then
    ssh "$host" 'umask 077; cat > /tmp/wazuh-netaudit-enroll.pass' < "$pass"
    ssh "$host" '/usr/bin/wazuh-netaudit-agent -enroll; rc=$?; rm -f /tmp/wazuh-netaudit-enroll.pass; exit $rc'
fi

ssh "$host" '/etc/init.d/netaudit-mirror enable; /etc/init.d/netaudit-mirror start
/etc/init.d/wazuh-netaudit-agent enable; /etc/init.d/wazuh-netaudit-agent restart
sleep 3; /usr/sbin/netaudit-mirror status | head -20; logread -e wazuh-netaudit-agent | tail -3'
