#!/usr/bin/env python3
"""Load the active responses (content/responses/) into the Wazuh indexer.

  load-responses.py preview [hours]  how often each response would have fired (default 48 hours)
  load-responses.py apply            create or update the channels and monitors; repeat it after
                                     a detection rule was deleted and created again
  load-responses.py status           what is loaded, and what fired in the last 24 hours
  load-responses.py remove           delete the channels and monitors of this ruleset

Loading a response does not block anything by itself: the router decides which
ones it enforces (active_response.enforce in its agent.json).
"""
import importlib.util
import json
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("load_content", HERE / "load-content.py")
content = importlib.util.module_from_spec(spec)
spec.loader.exec_module(content)
api = content.api

PREFIX = "netaudit-"  # marks what this script owns; it touches nothing else
CONFIGS = "/_plugins/_notifications/configs"
MONITORS = "/_plugins/_alerting/monitors"


def ruleset():
    docs = [yaml.safe_load(p.read_text()) for p in sorted((HERE.parent / "content/responses").glob("*.yml"))]
    return [dict(r, agent=d["agent"]) for d in docs for r in d["responses"]]


def rule_ids():
    """Title up to the first {{field}} -> the wazuh.rule.id its findings carry."""
    # The findings of a custom rule carry the id of its Security Analytics copy,
    # not the Content Manager id that a detector is configured with.
    copies = {h["_source"]["document"]["id"]: h["_id"] for h in api(
        "/_plugins/_security_analytics/rules/_search?pre_packaged=false", "POST",
        {"size": 10000, "query": {"match_all": {}}})["hits"]["hits"] if h["_source"].get("space") == "custom"}
    ids = {}
    for h in api("/wazuh-threatintel-rules/_search", "POST", {
            "size": 10000, "_source": ["document.id", "document.metadata.title", "space.name"],
            "query": {"terms": {"space.name": ["standard", "custom"]}}})["hits"]["hits"]:
        doc, custom = h["_source"]["document"], h["_source"]["space"]["name"] == "custom"
        if custom and doc["id"] not in copies:
            continue
        ids.setdefault(fixed_part(doc["metadata"]["title"]), set()).add(copies[doc["id"]] if custom else doc["id"])
    return ids


def fixed_part(title):
    return title.split("{{")[0].rstrip(" -")


def query(resp, ids):
    when, either = resp["when"], []
    for title in when.get("rules", []):
        if title not in ids:
            sys.exit(f"{resp['name']}: no rule titled {title!r}")
        either += [f'wazuh.rule.id:"{i}"' for i in sorted(ids[title])]
    either += [f'rule.category:"{c}"' for c in when.get("categories", [])]
    parts = [f"({' OR '.join(either)})"] if either else []
    if "query" in when:
        parts.append(f"({' '.join(when['query'].split())})")
    if not parts:
        sys.exit(f"{resp['name']}: 'when' matches everything")
    return " AND ".join(parts)


def index(resp):
    return f"wazuh-findings-v5-{resp['index']}"


def agent_id(name):
    hits = api("/wazuh-events-v5-*/_search", "POST", {
        "size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["wazuh.agent.id"],
        "query": {"term": {"wazuh.agent.name": name}}})["hits"]["hits"]
    if not hits:
        sys.exit(f"agent {name!r} has sent no events")
    return hits[0]["_source"]["wazuh"]["agent"]["id"]


def loaded_channels():
    resp = api(f"{CONFIGS}?config_type=active_response&max_items=100")
    return {c["config"]["name"]: c["config_id"] for c in resp["config_list"]
            if c["config"]["name"].startswith(PREFIX)}


def loaded_monitors():
    hits = api(f"{MONITORS}/_search", "POST", {"size": 100, "query": {
        "term": {"monitor.monitor_type": "active_response_monitor"}}})["hits"]["hits"]
    return {h["_source"]["name"]: h["_id"] for h in hits if h["_source"]["name"].startswith(PREFIX)}


def preview(hours):
    ids = rule_ids()
    for resp in ruleset():
        body = {"size": 0, "track_total_hits": True,
                "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                                              {"query_string": {"query": query(resp, ids)}}]}},
                "aggs": {"pairs": {"multi_terms": {"size": 5, "terms": [
                    {"field": "source.ip"}, {"field": "destination.ip", "missing": "0.0.0.0"}]}}}}
        res = api(f"/{index(resp)}/_search", "POST", body)
        if "hits" not in res:
            sys.exit(f"{resp['name']}: {json.dumps(res)[:800]}")
        print(f"{res['hits']['total']['value']:6} {resp['name']} ({resp['executable']}, {resp['timeout']}s)")
        for b in res["aggregations"]["pairs"]["buckets"]:
            print(f"         {b['doc_count']} x {b['key'][0]} -> {b['key'][1]}")


def apply():
    ids, channels, monitors = rule_ids(), loaded_channels(), loaded_monitors()
    wanted = ruleset()
    agents = {name: agent_id(name) for name in {r["agent"] for r in wanted}}
    for resp in wanted:
        name = PREFIX + resp["name"]
        config = {"config": {
            "name": name, "description": resp["description"], "config_type": "active_response", "is_enabled": True,
            "active_response": {"type": "stateful", "stateful_timeout": resp["timeout"],
                                "executable": resp["executable"], "location": "defined-agent",
                                "agent_id": agents[resp["agent"]]}}}
        res = (api(f"{CONFIGS}/{channels[name]}", "PUT", config) if name in channels
               else api(CONFIGS, "POST", config))
        if "config_id" not in res:
            sys.exit(f"channel {name}: {json.dumps(res)[:800]}")
        monitor = {
            "type": "monitor", "name": name, "monitor_type": "active_response_monitor", "enabled": True,
            "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"doc_level_input": {
                "description": resp["description"], "indices": [index(resp)],
                "queries": [{"id": resp["name"], "name": resp["name"], "query": query(resp, ids),
                             "fields": [], "tags": []}]}}],
            "triggers": [{"document_level_trigger": {
                "name": resp["name"], "severity": "1",
                "condition": {"script": {"source": f"query[name={resp['name']}]", "lang": "painless"}},
                "actions": [{"name": resp["name"], "destination_id": res["config_id"],
                             "subject_template": {"source": name, "lang": "mustache"},
                             # An active_response channel takes "docId|index" as its message.
                             "message_template": {"source": "{{ctx.alerts.0.related_doc_ids}}", "lang": "mustache"},
                             "throttle_enabled": False,
                             "action_execution_policy": {"action_execution_scope": {
                                 "per_alert": {"actionable_alerts": []}}}}]}}]}
        res = (api(f"{MONITORS}/{monitors[name]}", "PUT", monitor) if name in monitors
               else api(MONITORS, "POST", monitor))
        if "_id" not in res:
            sys.exit(f"monitor {name}: {json.dumps(res)[:1500]}")
        print(f"{name}: {'updated' if name in monitors else 'created'}")
    stale = {PREFIX + r["name"] for r in wanted}
    delete({n: i for n, i in monitors.items() if n not in stale}, {n: i for n, i in channels.items() if n not in stale})


def delete(monitors, channels):
    for name, ident in monitors.items():  # first: a monitor must not outlive its channel
        print(f"monitor {name}: {api(f'{MONITORS}/{ident}', 'DELETE').get('_id') and 'deleted'}")
    for name, ident in channels.items():
        print(f"channel {name}: {api(f'{CONFIGS}/{ident}', 'DELETE').get('delete_response_list', {}).get(ident)}")


def status():
    channels, monitors = loaded_channels(), loaded_monitors()
    res = api("/wazuh-active-responses/_search", "POST", {
        "size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
        "aggs": {"n": {"terms": {"field": "wazuh.active_response.name", "size": 50}}}})
    fired = {b["key"]: b["doc_count"] for b in res["aggregations"]["n"]["buckets"]}
    for name in sorted(channels.keys() | monitors.keys()):
        state = "ok" if name in channels and name in monitors else "INCOMPLETE"
        print(f"{state:10} {fired.get(name, 0):6} fired in 24h  {name}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["preview"] and len(args) <= 2:
        preview(int(args[1]) if len(args) == 2 else 48)
    elif args == ["apply"]:
        apply()
    elif args == ["status"]:
        status()
    elif args == ["remove"]:
        delete(loaded_monitors(), loaded_channels())
    else:
        sys.exit(__doc__)
