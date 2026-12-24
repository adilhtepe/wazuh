#!/usr/bin/env python3
"""Adjust the packaged suricata.yaml for the network-audit sensor."""
import sys

import yaml

src, dst = sys.argv[1], sys.argv[2]
with open(src) as f:
    cfg = yaml.safe_load(f)

eve = next(o["eve-log"] for o in cfg["outputs"] if "eve-log" in o)
eve["enabled"] = True
eve["community-id"] = True  # correlate records of one flow across tools
eve["ethernet"] = True      # MAC addresses identify LAN devices behind DHCP changes
# The engine statistics record is not an audit event; it stays in stats.log.
eve["types"] = [t for t in eve["types"] if t != "stats" and not (isinstance(t, dict) and "stats" in t)]

# The mirror delivers copies of frames whose checksums may have been left to
# NIC offload on the router, so they cannot be validated here.
cfg.setdefault("stream", {})["checksum-validation"] = False

# One mirror interface does not need a capture thread per CPU of the host.
for iface in cfg["af-packet"]:
    iface["threads"] = 4

with open(dst, "w") as f:
    f.write("%YAML 1.1\n---\n")
    yaml.safe_dump(cfg, f, default_flow_style=False, sort_keys=False)
