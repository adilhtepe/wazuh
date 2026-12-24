#!/usr/bin/env python3
"""Remove false-positive indicators from the IoC content of the Wazuh indexer.

  ioc-exclude.py          delete the indicators listed in content/ioc-exclusions/
  ioc-exclude.py restore  put back the indicators saved in ioc-exclusions/backup.jsonl

Wazuh 5.0 has no exclusion list for indicators, so this edits the content index
itself and is not a supported interface. The manager copies the indicators of a
type when the hash of that type changes in the __ioc_type_hashes__ document, so
the hash is changed too; the manager then reloads the type within a few minutes.
The Content Manager owns both: an IoC update from CTI can bring an indicator
back, and then this has to be run again.
"""
import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lc", HERE / "load-content.py")
lc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lc)

INDEX = "wazuh-threatintel-enrichments"
HASHES = "__ioc_type_hashes__"
LISTS = lc.CONTENT / "ioc-exclusions"
BACKUP = LISTS / "backup.jsonl"


def bump(types):
    """Give each type a new hash, so that the manager loads it again."""
    hit = lc.api(f"/{INDEX}/_search", "POST", {"size": 1, "query": {"ids": {"values": [HASHES]}}})["hits"]["hits"][0]
    hashes = hit["_source"]["type_hashes"]
    for kind in types:
        old = hashes[kind]["hash"]["sha256"]
        hashes[kind]["hash"]["sha256"] = hashlib.sha256((old + "+local-exclusions").encode()).hexdigest()
    resp = lc.api(f"/{hit['_index']}/_doc/{HASHES}?refresh=true", "PUT", hit["_source"])
    if resp.get("result") != "updated":
        sys.exit(f"type hashes: {json.dumps(resp)[:600]}")
    print(f"changed the hash of: {', '.join(sorted(types))}")


def exclude():
    removed = set()
    for path in sorted(LISTS.glob("*.txt")):
        names = [l.strip() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")]
        hits = lc.api(f"/{INDEX}/_search", "POST", {"size": 1000, "query": {"bool": {"filter": [
            {"term": {"document.type": path.stem}}, {"terms": {"document.name": names}}]}}})["hits"]["hits"]
        for hit in hits:
            with BACKUP.open("a") as out:
                out.write(json.dumps({"_index": hit["_index"], "_id": hit["_id"], "_source": hit["_source"]}) + "\n")
            resp = lc.api(f"/{hit['_index']}/_doc/{hit['_id']}?refresh=true", "DELETE")
            if resp.get("result") != "deleted":
                sys.exit(f"{hit['_id']}: {json.dumps(resp)[:600]}")
            removed.add(path.stem)
            print(f"deleted {path.stem} {hit['_source']['document']['name']} ({hit['_id']})")
        missing = set(names) - {h["_source"]["document"]["name"] for h in hits}
        if missing:
            print(f"not in the index: {', '.join(sorted(missing))}")
    if removed:
        bump(removed)


def restore():
    types = set()
    for line in BACKUP.read_text().splitlines():
        doc = json.loads(line)
        lc.api(f"/{doc['_index']}/_doc/{doc['_id']}?refresh=true", "PUT", doc["_source"])
        types.add(doc["_source"]["document"]["type"])
        print(f"restored {doc['_source']['document']['name']}")
    bump(types)
    BACKUP.rename(BACKUP.with_suffix(".restored"))


if __name__ == "__main__":
    if sys.argv[1:] == []:
        exclude()
    elif sys.argv[1:] == ["restore"]:
        restore()
    else:
        sys.exit(__doc__)
