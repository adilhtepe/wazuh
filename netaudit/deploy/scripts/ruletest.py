#!/usr/bin/env python3
"""Check the custom rules against sample events.

  ruletest.py [space]     space: test (default) or custom

Raw router log lines go through the engine and then the rules (POST /logtest).
Suricata, firewall and file cases are normalized events, evaluated by the rules alone
(POST /logtest/detection), because the standard decoders that produce them are
not part of the custom spaces. Each case names the rule titles that must match;
any other match of the integration under test is a failure.
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lc", HERE / "load-content.py")
lc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lc)

SSH_PUBLIC = "OpenWrt SSH login from a public address - {{source.ip}}"
SSH_PASSWORD = "OpenWrt SSH password login - {{user.name}} from {{source.ip}}"
SSH_FAILED = "OpenWrt SSH failed login - {{source.ip}}"
SSH_NOUSER = "OpenWrt SSH login attempt for a nonexistent user - {{source.ip}}"
WIFI_PSK = "OpenWrt Wi-Fi wrong passphrase - {{client.mac}}"
DHCP_NAK = "OpenWrt DHCP request refused - {{client.mac}}"
FW_OUT = "Router firewall blocked an outbound connection - {{source.ip}} to {{destination.ip}}"
FW_IN = "Router firewall blocked an inbound connection to a remote-access port - {{source.ip}}"
IOT_LAN = "IoT network device connected to the LAN - {{source.ip}} to {{destination.ip}}"
OUT_PROTO = "Outbound Telnet, FTP, SMB, RDP or VNC to the Internet - {{source.ip}} to {{destination.ip}}"
HTTP_EXE = "Executable or script downloaded over clear-text HTTP - {{url.domain}}"
HTTP_IP = "HTTP request to a public IP address without a host name - {{destination.ip}}"
TLS_OLD = "Deprecated TLS or SSL version negotiated - {{destination.ip}}"
MALWARE_HOST = "Traffic to a known malware host - {{destination.ip}}"
SSH_KEYS = "SSH authorized keys changed - {{file.path}}"
UNIT = "Systemd unit added or changed - {{file.path}}"
CRON = "Cron job added or changed - {{file.path}}"

P = "Dec 24 18:37:34 OpenWrt "
RAW = [  # (raw line, expected titles)
    (P + "dropbear[689]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:abc from 192.168.2.100:51350", []),
    (P + "dropbear[689]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:abc from 100.101.102.103:51350", []),
    (P + "dropbear[689]: Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:abc from 203.0.113.7:51350", [SSH_PUBLIC]),
    (P + "dropbear[689]: Password auth succeeded for 'root' from 192.168.2.50:40022", [SSH_PASSWORD]),
    (P + "dropbear[689]: Password auth succeeded for 'root' from 198.51.100.9:40022", [SSH_PASSWORD, SSH_PUBLIC]),
    (P + "dropbear[689]: Bad password attempt for 'root' from 192.168.2.50:40022", [SSH_FAILED]),
    (P + "dropbear[689]: Max auth tries reached - user 'root' from 192.168.2.50:40022", [SSH_FAILED]),
    (P + "dropbear[689]: Login attempt for nonexistent user from 192.168.2.50:40022", [SSH_NOUSER]),
    (P + "dropbear[689]: Exit (root) from <192.168.2.100:51350>: Disconnect received", []),
    (P + "hostapd: phy1-ap0: AP-STA-POSSIBLE-PSK-MISMATCH 02:00:5e:10:00:02", [WIFI_PSK]),
    (P + "hostapd: phy1-ap0: AP-STA-CONNECTED 02:00:5e:10:00:02 auth_alg=open", []),
    (P + "dnsmasq-dhcp[1]: DHCPNAK(br-lan) 192.168.9.20 02:00:5e:10:00:01 wrong network", [DHCP_NAK]),
    (P + "dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.2.100 02:00:5e:10:00:01 server", []),
]


def fw(inif, outif, src, dst, dport):
    return {"event": {"kind": "event", "category": ["network"], "type": ["connection", "denied"],
                      "action": "connection-denied", "outcome": "failure"},
            "wazuh": {"integration": {"name": "linux"}},
            "observer": {"ingress": {"interface": {"name": inif}}, **({"egress": {"interface": {"name": outif}}} if outif else {})},
            "source": {"ip": src, "port": 33486}, "destination": {"ip": dst, "port": dport},
            "network": {"transport": "tcp"}}


def suri(code, src, dst, dport, **extra):
    return {"event": {"kind": "event", "category": ["network"], "code": code},
            "wazuh": {"integration": {"name": "suricata"}},
            "source": {"ip": src, "port": 40000}, "destination": {"ip": dst, "port": dport},
            "network": {"transport": "tcp"}, **extra}


def intel(provider, kind="url_domain"):
    return suri("tls", "192.168.2.100", "203.0.113.7", 443, wazuh={
        "integration": {"name": "suricata"},
        "threat": {"enrichments": [{"indicator": {"type": kind, "provider": provider, "name": "bad.example"}}]}})


def http(dst, domain, path):
    return suri("http", "192.168.2.100", dst, 80, url={"domain": domain, "path": path, "original": path})


def check204(status=204, size=0, agent="Go-http-client/1.1"):
    event = http("203.0.113.7", "203.0.113.7", "/generate_204")
    event["http"] = {"request": {"method": "GET"}, "response": {"status_code": status, "body": {"bytes": size}}}
    event["user_agent"] = {"original": agent}
    return event


NORMALIZED = [  # (label, event, expected titles)
    ("fw LAN->WAN reject", fw("br-lan", "wan", "192.168.2.100", "203.0.113.7", 25), [FW_OUT]),
    ("fw server DNS over TLS fallback", fw("br-lan", "wan", "192.168.2.100", "1.0.0.1", 853), []),
    ("fw server DNS over TLS elsewhere", fw("br-lan", "wan", "192.168.2.100", "203.0.113.7", 853), [FW_OUT]),
    ("fw server other port of the resolver", fw("br-lan", "wan", "192.168.2.100", "1.1.1.1", 443), [FW_OUT]),
    ("fw other device DNS over TLS", fw("br-lan", "wan", "192.168.2.219", "1.1.1.1", 853), [FW_OUT]),
    ("fw WAN in to ssh", fw("wan", None, "198.51.100.9", "192.168.1.2", 22), [FW_IN]),
    ("fw WAN in to 8080", fw("wan", None, "198.51.100.9", "192.168.1.2", 8080), []),
    ("fw IoT->LAN reject", fw("br-iot", "br-lan", "192.168.3.20", "192.168.2.100", 445), []),
    ("flow IoT->LAN", suri("flow", "192.168.3.20", "192.168.2.100", 8123), [IOT_LAN]),
    ("flow LAN->IoT", suri("flow", "192.168.2.100", "192.168.3.20", 80), []),
    ("flow IoT->Internet 443", suri("flow", "192.168.3.20", "160.79.104.10", 443), []),
    ("flow LAN->Internet telnet", suri("flow", "192.168.2.100", "203.0.113.7", 23), [OUT_PROTO]),
    ("flow LAN->Internet smb", suri("flow", "192.168.2.100", "203.0.113.7", 445), [OUT_PROTO]),
    ("flow LAN->LAN smb", suri("flow", "192.168.2.100", "192.168.2.50", 445), []),
    ("flow LAN->tailnet rdp", suri("flow", "192.168.2.100", "100.101.102.103", 3389), []),
    ("flow Internet->LAN smb", suri("flow", "203.0.113.7", "192.168.2.100", 445), []),
    ("smb record (not flow) to Internet", suri("smb", "192.168.2.100", "203.0.113.7", 445), []),
    ("http named host", http("104.26.5.238", "checkonline.home-assistant.io", "/online.txt"), []),
    ("http .exe", http("104.26.5.238", "dl.example.org", "/tools/setup.exe"), [HTTP_EXE]),
    ("http .sh to raw public IP", http("203.0.113.7", "203.0.113.7", "/x/i.sh"), [HTTP_EXE, HTTP_IP]),
    ("http raw public IP:port", http("203.0.113.7", "203.0.113.7:8080", "/"), [HTTP_IP]),
    ("http connectivity check", check204(), []),
    ("http connectivity check with a body", check204(size=512), [HTTP_IP]),
    ("http connectivity check, status 200", check204(status=200), [HTTP_IP]),
    ("http connectivity check, other client", check204(agent="curl/8.0"), [HTTP_IP]),
    ("http raw private IP", http("192.168.2.1", "192.168.2.1", "/cgi-bin/luci"), []),
    ("http host starting with digits", http("203.0.113.7", "1.2.3.4.example.org", "/"), []),
    ("tls 1.3", suri("tls", "192.168.2.100", "160.79.104.10", 443, tls={"version": "1.3", "version_protocol": "tls"}), []),
    ("tls 1.0", suri("tls", "192.168.3.20", "203.0.113.7", 443, tls={"version": "1.0", "version_protocol": "tls"}), [TLS_OLD]),
    ("ssl 3.0", suri("tls", "192.168.3.20", "203.0.113.7", 443, tls={"version": "3.0", "version_protocol": "ssl"}), [TLS_OLD]),
    ("indicator of a malware feed", intel("threat-fox"), [MALWARE_HOST]),
    ("address of a malware feed", intel("threat-fox", "connection"), [MALWARE_HOST]),
    ("indicator of a general feed", intel("emerging-threats-open"), []),
]


def fim(action, path):
    return {"event": {"kind": "event", "category": ["file"], "action": action, "dataset": "wazuh.fim"},
            "wazuh": {"integration": {"name": "wazuh-fim"}}, "file": {"path": path}}


HOST = [  # (action, path, expected titles)
    ("modified", "/home/user/.ssh/authorized_keys", [SSH_KEYS]),
    ("created", "/root/.ssh/authorized_keys2", [SSH_KEYS]),
    ("deleted", "/home/user/.ssh/authorized_keys", []),
    ("modified", "/home/user/.ssh/config", []),
    ("modified", "/home/user/.ssh/authorized_keys.bak", []),
    ("created", "/etc/systemd/system/x.service", [UNIT]),
    ("created", "/etc/systemd/system/multi-user.target.wants/x.service", [UNIT]),
    ("modified", "/etc/systemd/system/x.service.d/override.conf", [UNIT]),
    ("created", "/home/user/.config/systemd/user/x.timer", [UNIT]),
    ("created", "/etc/systemd/system/.x.service.swp", []),
    ("deleted", "/etc/systemd/system/x.service", []),
    ("modified", "/etc/systemd/journald.conf", []),
    ("created", "/etc/cron.d/x", [CRON]),
    ("modified", "/etc/crontab", [CRON]),
    ("modified", "/var/spool/cron/crontabs/user", [CRON]),
    ("created", "/var/spool/cron/crontabs/tmp.Ab12Cd", []),
    ("modified", "/etc/nginx/nginx.conf", []),
]


def integration_id(title, space):
    doc = lc.find("wazuh-threatintel-integrations", "document.metadata.title", title, space)
    if not doc:
        sys.exit(f"integration {title} is not in space {space}")
    return doc["id"]


def titles(detection):
    if detection.get("status") != "success":
        return None
    return sorted(m["rule"]["title"] for m in detection.get("matches", []))


def main(space):
    lc.api("/wazuh-threatintel-*/_refresh", "POST")
    failed = 0

    def report(label, got, want, detail):
        nonlocal failed
        good = got == sorted(want)
        failed += not good
        print(f"{'ok  ' if good else 'FAIL'} {label[:78]}")
        if not good:
            print(f"       want {sorted(want)}\n       got  {got if got is not None else detail}")

    openwrt = integration_id("openwrt", space)
    for line, want in RAW:
        msg = lc.api(f"{lc.CM}/logtest", "POST", {"integration": openwrt, "space": space, "queue": 49,
                     "location": "logread", "event": line, "trace_level": "NONE", "metadata": {}}).get("message", {})
        det = msg.get("detection", {}) if isinstance(msg, dict) else {}
        report(line[len(P):], titles(det), want, str(msg)[:400])

    network = integration_id("netaudit-network", space)
    for label, event, want in NORMALIZED:
        msg = lc.api(f"{lc.CM}/logtest/detection", "POST",
                     {"space": space, "integration": network, "input": event}).get("message", {})
        report(label, titles(msg) if isinstance(msg, dict) else None, want, str(msg)[:400])

    host = integration_id("netaudit-host", space)
    for action, path, want in HOST:
        msg = lc.api(f"{lc.CM}/logtest/detection", "POST",
                     {"space": space, "integration": host, "input": fim(action, path)}).get("message", {})
        report(f"{action} {path}", titles(msg) if isinstance(msg, dict) else None, want, str(msg)[:400])

    total = len(RAW) + len(NORMALIZED) + len(HOST)
    print(f"{total - failed}/{total} cases passed in space {space}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "test"))
