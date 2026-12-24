#!/usr/bin/env bash
# Regression samples for the custom OpenWrt decoders. Usage: logtest-openwrt.sh [space]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
space="${1:-test}"
while IFS= read -r line; do
  [ -n "$line" ] || continue
  "$here/logtest.sh" "$space" logread "$line" ASSET_ONLY | LINE="$line" python3 -c '
import json, os, sys
d = json.load(sys.stdin); m = d.get("message", d)
print(">>", os.environ["LINE"][16:])
if not isinstance(m, dict):
    print("   ERROR", str(m)[:400]); sys.exit()
o = m.get("output", {})
w = o.get("wazuh", {}).get("integration", {})
keep = {k: o[k] for k in ("source", "client", "user", "observer", "network") if k in o}
ev = {k: v for k, v in o.get("event", {}).items() if k not in ("original", "start", "kind")}
print("  ", w.get("name"), w.get("category"), w.get("decoders", [])[-1:], json.dumps(ev), json.dumps(keep))'
done <<'SAMPLES'
Dec 24 17:36:21 OpenWrt dropbear[14664]: Child connection from 192.168.2.100:45282
Dec 24 17:36:21 OpenWrt dropbear[14664]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA from 192.168.2.100:45282
Dec 24 17:36:21 OpenWrt dropbear[14664]: Password auth succeeded for 'root' from 192.168.2.50:40000
Dec 24 17:36:21 OpenWrt dropbear[14664]: Bad password attempt for 'root' from 192.168.2.50:40000
Dec 24 17:36:21 OpenWrt dropbear[14664]: Login attempt for nonexistent user from 192.168.2.50:40000
Dec 24 17:36:21 OpenWrt dropbear[14664]: Max auth tries reached - user 'root' from 192.168.2.50:40000
Dec 24 17:36:22 OpenWrt dropbear[14664]: Exit (root) from <192.168.2.100:45282>: Disconnect received
Dec 24 17:36:22 OpenWrt dropbear[14664]: Exit before auth from <192.168.2.50:40000>: (user 'root', 3 fails): Max auth tries reached - user 'root'
Dec 24 17:36:21 OpenWrt dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.2.143 02:00:5e:10:00:01 laptop
Dec 24 17:36:21 OpenWrt dnsmasq-dhcp[1]: DHCPREQUEST(br-lan) 192.168.2.143 02:00:5e:10:00:01
Dec 24 17:36:21 OpenWrt dnsmasq-dhcp[1]: DHCPDISCOVER(br-iot) 02:00:5e:10:00:01
Dec 24 17:36:21 OpenWrt dnsmasq-dhcp[1]: DHCPNAK(br-lan) 192.168.2.143 02:00:5e:10:00:01 wrong network
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: AP-STA-CONNECTED 02:00:5e:10:00:01 auth_alg=sae
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: AP-STA-DISCONNECTED 02:00:5e:10:00:01
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: AP-STA-POSSIBLE-PSK-MISMATCH 02:00:5e:10:00:01
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: STA 02:00:5e:10:00:01 IEEE 802.11: authenticated
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: STA 02:00:5e:10:00:01 IEEE 802.11: disassociated due to inactivity
Dec 24 17:36:21 OpenWrt hostapd: phy1-ap0: STA 02:00:5e:10:00:01 WPA: pairwise key handshake completed (RSN)
Dec 24 17:36:21 OpenWrt crond[11866]: USER root pid 14544 cmd /usr/bin/oci-tunnel-watchdog
{"timestamp":"2026-12-24T15:02:43.583209+0000","flow_id":1,"event_type":"dns","src_ip":"192.168.2.5","dest_ip":"1.1.1.1"}
SAMPLES
