#!/usr/bin/env python3
"""Load the custom-space content (content/) into the Wazuh indexer.

  load-content.py draft          create or update integrations, decoders and rules in the draft space
  load-content.py promote draft  promote draft -> test
  load-content.py promote test   promote test -> custom (the engine starts using it)
  load-content.py detectors      create or update the threat detectors of the custom rules
  load-content.py filters        create or update the engine filters of the standard space (live at once)

Standard integrations get their detector from the Content Manager. A custom
integration gets none: until a detector runs its rules, they pass logtest but
raise no finding. Run "detectors" after every promotion into custom that adds
or removes a rule.

Content is managed through the Content Manager plugin of the Wazuh indexer:
https://github.com/wazuh/wazuh-indexer-plugins/blob/main/docs/ref/modules/content-manager/api.md
"""
import json
import pathlib
import subprocess
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
CONTENT = HERE.parent / "content"
CM = "/_plugins/_content_manager"
AUTHOR = "Adil Hüsrev Tepe"


def api(path, method="GET", body=None):
    cmd = [str(HERE / "indexer-api.sh"), path, "-X", method]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", "@-"]
    out = subprocess.run(cmd, input=json.dumps(body) if body is not None else None,
                         capture_output=True, text=True, check=True).stdout
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        sys.exit(f"{method} {path}: {out[:500]}")


def ok(resp, what):
    if resp.get("status") not in (200, 201):
        sys.exit(f"{what}: {json.dumps(resp)[:1500]}")
    return resp["message"]


def find(index, field, value, space="draft"):
    hits = api(f"/{index}/_search", "POST", {"size": 1, "query": {"bool": {"filter": [
        {"term": {"space.name": space}}, {"term": {field: value}}]}}})["hits"]["hits"]
    return hits[0]["_source"]["document"] if hits else None


def load_draft():
    api("/wazuh-threatintel-*/_refresh", "POST")
    integrations = {}
    for item in yaml.safe_load((CONTENT / "integrations.yml").read_text()):
        title = item["title"]
        doc = find("wazuh-threatintel-integrations", "document.metadata.title", title)
        if doc:
            integrations[title] = doc["id"]
            print(f"integration {title}: exists ({doc['id']})")
            continue
        integrations[title] = ok(api(f"{CM}/integrations", "POST", {"resource": {
            "category": item["category"], "enabled": True,
            "metadata": {"title": title, "author": "Adil Hüsrev Tepe",
                         "description": " ".join(item["description"].split()),
                         "references": ["https://github.com/adilhtepe/wazuh"]}}}), f"integration {title}")
        print(f"integration {title}: created ({integrations[title]})")

    root = None
    for path in sorted((CONTENT / "decoders").glob("*.yml")):
        item = yaml.safe_load(path.read_text())
        res = item["resource"]
        res["metadata"]["description"] = " ".join(res["metadata"]["description"].split())
        api("/wazuh-threatintel-decoders/_refresh", "POST")
        doc = find("wazuh-threatintel-decoders", "document.name", res["name"])
        if doc:
            ident = ok(api(f"{CM}/decoders/{doc['id']}", "PUT", {"resource": res}), res["name"])
            print(f"decoder {res['name']}: updated")
        else:
            ident = ok(api(f"{CM}/decoders", "POST",
                           {"integration": integrations[item["integration"]], "resource": res}), res["name"])
            print(f"decoder {res['name']}: created ({ident})")
        if item.get("root"):
            root = ident

    load_rules(integrations)

    ok(api(f"{CM}/policy/draft", "PUT", {"resource": {
        "metadata": {"title": "Network audit policy", "author": "Adil Hüsrev Tepe",
                     "description": "Custom decoders for network auditing (OpenWrt router services).",
                     "documentation": "", "references": ["https://github.com/adilhtepe/wazuh"]},
        "root_decoder": root, "enabled": True,
        "index_unclassified_events": False, "index_discarded_events": False}}), "draft policy")
    print(f"draft policy: root decoder {root}")


def load_rules(integrations):
    for path in sorted((CONTENT / "rules").glob("*.yml")):
        item = yaml.safe_load(path.read_text())
        for res in item["rules"]:
            res["metadata"]["description"] = " ".join(res["metadata"]["description"].split())
            res["metadata"].setdefault("author", AUTHOR)
            res.setdefault("enabled", True)
            title = res["metadata"]["title"]
            api("/wazuh-threatintel-rules/_refresh", "POST")
            doc = find("wazuh-threatintel-rules", "document.metadata.title", title)
            if doc:
                ok(api(f"{CM}/rules/{doc['id']}", "PUT", {"resource": res}), title)
                print(f"rule {title}: updated")
            else:
                ident = ok(api(f"{CM}/rules", "POST",
                               {"integration": integrations[item["integration"]], "resource": res}), title)
                print(f"rule {title}: created ({ident})")


def promote(space):
    api("/wazuh-threatintel-*/_refresh", "POST")
    changes = api(f"{CM}/promote?space={space}")
    if "changes" not in changes:
        sys.exit(f"preview: {json.dumps(changes)[:1500]}")
    count = sum(len(v) for v in changes["changes"].values())
    if not count:
        print(f"{space}: nothing to promote")
        return
    resp = api(f"{CM}/promote", "POST", {"space": space, "changes": changes["changes"]})
    print(f"promoted {count} change(s) from {space}: {json.dumps(resp)[:600]}")


SA = "/_plugins/_security_analytics"
EVENTS = "wazuh-events-v5-"


def detectors():
    """One detector per custom integration that has rules, over the indices its events are in."""
    api("/.opensearch-sap-*,wazuh-threatintel-*/_refresh", "POST")
    rules = api(f"{SA}/rules/_search?pre_packaged=false", "POST",
                {"size": 1000, "query": {"match_all": {}}})["hits"]["hits"]
    existing = {h["_source"]["name"]: h["_id"] for h in api(
        f"{SA}/detectors/_search", "POST", {"size": 1000, "query": {"match_all": {}}})["hits"]["hits"]}
    for item in yaml.safe_load((CONTENT / "integrations.yml").read_text()):
        title = item["title"]
        # A detector names a rule by its Content Manager id, the same in every space.
        ids = sorted(h["_source"]["document"]["id"] for h in rules
                     if h["_source"].get("category") == title and h["_source"].get("space") == "custom")
        if not ids:
            continue
        body = {"type": "detector", "name": title, "detector_type": title, "enabled": True,
                "schedule": {"period": {"interval": 2, "unit": "MINUTES"}},
                "inputs": [{"detector_input": {
                    "description": f"Detector for the custom {title} integration",
                    "indices": [EVENTS + c for c in item.get("detector_indices", [item["category"]])],
                    "custom_rules": [{"id": i} for i in ids], "pre_packaged_rules": []}}],
                "triggers": []}
        if title in existing:
            resp = api(f"{SA}/detectors/{existing[title]}", "PUT", body)
        else:
            resp = api(f"{SA}/detectors", "POST", body)
        if "_id" not in resp:
            sys.exit(f"detector {title}: {json.dumps(resp)[:1500]}")
        print(f"detector {title}: {'updated' if title in existing else 'created'} with {len(ids)} rule(s)")


def load_filters():
    """Filters are not promoted: the events they drop pass through the standard space."""
    api("/wazuh-threatintel-*/_refresh", "POST")
    for path in sorted((CONTENT / "filters").glob("*.yml")):
        res = yaml.safe_load(path.read_text())
        name = res["name"]
        doc = find("wazuh-threatintel-filters", "document.name", name, "standard")
        target, method = (f"/{doc['id']}", "PUT") if doc else ("", "POST")
        ident = ok(api(f"{CM}/filters{target}", method, {"space": "standard", "resource": res}), name)
        print(f"filter {name}: {'updated' if doc else 'created'} ({ident})")


if __name__ == "__main__":
    if sys.argv[1:] == ["draft"]:
        load_draft()
    elif sys.argv[1:] == ["detectors"]:
        detectors()
    elif sys.argv[1:] == ["filters"]:
        load_filters()
    elif len(sys.argv) == 3 and sys.argv[1] == "promote" and sys.argv[2] in ("draft", "test"):
        promote(sys.argv[2])
    else:
        sys.exit(__doc__)
