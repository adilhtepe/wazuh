#!/usr/bin/env python3
"""End-to-end test of the active responses, from the event to the router.

  responsetest.py [ssh-host]   (default: openwrt; takes two to four minutes)

Cases for our own detection rules start as an event and go through the threat
detector; cases for Suricata alerts start as a finding. Each one is followed
through monitor and manager to the decision the router logs, then everything
written is deleted. Remote addresses come from the documentation range
203.0.113.0/24, so even an enforced response cuts off nobody.
"""
import datetime
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("load_responses", HERE / "load-responses.py")
lr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lr)
api = lr.api

WAIT = 270
MARK = "netaudit-ar-test"
LAN, IOT, ROUTER = "192.168.2.50", "192.168.3.50", "192.168.2.1"
ACCEPTED, REFUSED = ("dry-run", "applied"), ("refused",)


def remote(n):
    return f"203.0.113.{n}"


def event(dataset, category, src, dst, **fields):
    event_fields = {"kind": "event", "category": ["network"], **fields.pop("event", {})}
    return {"source": {"ip": src, "port": 40000}, "destination": {"ip": dst}, "event": event_fields,
            "wazuh": {"integration": {"name": dataset, "category": category}}, **fields}


def ssh(action, src, message):
    return "wazuh-events-v5-network-activity", event(
        "openwrt", "network-activity", src, ROUTER, message=message, event={"dataset": "openwrt-dropbear", "action": action})


def alert(src, dst, port=40000, **rule):
    return "wazuh-findings-v5-security", {
        "source": {"ip": src, "port": port}, "destination": {"ip": dst}, "rule": rule,
        "wazuh": {"rule": {"title": MARK, "level": "informational"}}}


def malware_host(provider, dst):
    doc = event("suricata", "security", LAN, dst, event={"code": "tls"})
    doc["wazuh"]["threat"] = {"enrichments": [{"indicator": {
        "type": "url_domain", "provider": provider, "name": "bad.example"}}]}
    return "wazuh-events-v5-security", doc


C2 = "Malware Command and Control Activity Detected"
DROP = "ET DROP Spamhaus DROP Listed Traffic Inbound group 1"
# (expected response or None, router decision, label, (index, document))
CASES = [
    ("router-ssh-login-public", ACCEPTED, "SSH login", ssh("logged-in", remote(1), "Pubkey auth succeeded for 'root'")),
    ("router-ssh-probe", ACCEPTED, "SSH failed login",
     ssh("authentication-failure", remote(2), "Bad password attempt for 'root'")),
    ("router-ssh-probe", ACCEPTED, "SSH unknown user",
     ssh("authentication-failure", remote(3), "Login attempt for nonexistent user")),
    ("malware-c2", ACCEPTED, "C2 alert", alert(LAN, remote(4), category=C2)),
    ("malware-traffic", ACCEPTED, "trojan alert", alert(LAN, remote(5), category="A Network Trojan was detected")),
    ("exploit-from-internet", ACCEPTED, "web attack", alert(remote(6), LAN, category="Web Application Attack")),
    ("hostile-network", ACCEPTED, "DROP list", alert(remote(7), LAN, name=DROP)),
    ("phishing-exploit-kit", ACCEPTED, "credential theft",
     alert(LAN, remote(8), category="Successful Credential Theft Detected")),
    ("threat-intel-match", ACCEPTED, "malware feed", malware_host("threat-fox", remote(9))),
    ("iot-isolation", ACCEPTED, "IoT to LAN", ("wazuh-events-v5-security",
     event("suricata", "security", IOT, LAN, event={"code": "flow"}))),
    # The router must refuse these.
    ("malware-c2", REFUSED, "C2 alert on a DNS query", alert(LAN, ROUTER, category=C2)),
    ("malware-c2", REFUSED, "C2 alert on a resolver", alert(LAN, "1.1.1.1", category=C2)),
    # No monitor may match these.
    (None, None, "SSH failed login, LAN", ssh("authentication-failure", "192.168.2.51", "Bad password attempt for 'root'")),
    (None, None, "SSH scan alert", alert(LAN, remote(20), category="Attempted Information Leak")),
    (None, None, "CINS list", alert(remote(21), LAN, name="ET CINS Active Threat Intelligence Poor Reputation IP group 1")),
    (None, None, "DROP list, web reply", alert(remote(22), LAN, port=443, name=DROP)),
    (None, None, "general feed", malware_host("emerging-threats-open", remote(23))),
]


def search(index, query):
    api(f"/{index}/_refresh", "POST")
    return api(f"/{index}/_search", "POST", {"size": 500, "query": query})["hits"]["hits"]


def findings(ids):
    """Finding id -> id of the document this test wrote."""
    made = search("wazuh-findings-v5-*", {"terms": {"event.doc_id": ids}})
    return {i: i for i in ids} | {h["_id"]: h["_source"]["event"]["doc_id"] for h in made}


def router_log(host):
    out = subprocess.run(["ssh", host, "logread -e active-response"], capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def decisions(host, before):
    found = {}
    for line in router_log(host):
        if line not in before and "result=" in line:
            f = dict(re.findall(r'(\w+)="?([^" ]*)', line))
            found[(f.get("response"), f.get("src"), f.get("dst"))] = f["result"]
    return found


def main(host):
    sensor, before = lr.agent_id("netaudit-sensor"), set(router_log(host))
    sent, failed = {}, 0
    try:
        for case in CASES:
            index, doc = case[3]
            doc["@timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
            doc["wazuh"]["agent"] = {"id": sensor, "name": "netaudit-sensor", "version": "v5.0.0"}
            res = api(f"/{index}/_doc?refresh=true", "POST", doc)
            if res.get("result") != "created":
                sys.exit(f"{case[2]}: not written: {json.dumps(res)[:600]}")
            sent[res["_id"]] = case
        want = {(lr.PREFIX + c[0], c[3][1]["source"]["ip"], c[3][1]["destination"]["ip"]) for c in CASES if c[0]}
        start = time.time()
        while time.time() - start < WAIT and not want <= decisions(host, before).keys():
            time.sleep(5)
        print(f"waited {time.time() - start:.0f}s")
        origin, logged = findings(list(sent)), decisions(host, before)
        fired = {}
        for h in search("wazuh-active-responses", {"terms": {"event.doc_id": list(origin)}}):
            name = h["_source"]["wazuh"]["active_response"]["name"].removeprefix(lr.PREFIX)
            fired.setdefault(origin[h["_source"]["event"]["doc_id"]], set()).add(name)
        for ident, (name, result, label, (_, doc)) in sent.items():
            src, dst = doc["source"]["ip"], doc["destination"]["ip"]
            got = fired.get(ident, set())
            decision = logged.get((f"{lr.PREFIX}{name}", src, dst), "none")
            good = got == ({name} if name else set()) and (name is None or decision in result)
            failed += not good
            print(f"{'ok  ' if good else 'FAIL'} {label:24} {src} -> {dst}: {', '.join(sorted(got)) or 'no response'}"
                  f"{' / ' + decision if name else ''}")
    finally:
        ids = list(findings(list(sent)))
        for index, field in (("wazuh-active-responses", "event.doc_id"), ("wazuh-findings-v5-*", "_id"),
                             ("wazuh-events-v5-*", "_id")):
            res = api(f"/{index}/_delete_by_query?refresh=true&conflicts=proceed", "POST",
                      {"query": {"terms": {field: ids}}})
            print(f"cleaned up {res.get('deleted')} test document(s) from {index}")
    print(f"{len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "openwrt"))
