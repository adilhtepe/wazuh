#!/usr/bin/env python3
"""Create or update the "Ağ dünya haritası" dashboard in the Wazuh dashboard.

  load-dashboard.py [--home LON,LAT]   (default: 35,39, the middle of Türkiye)

The country outlines (Natural Earth, public domain, through world-atlas) are
embedded in the panel, so opening the map sends no request to a tile server.
"""
import argparse
import base64
import json
import pathlib
import ssl
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
CONTENT = HERE.parent / "content/dashboards"
ENV = HERE.parent / "wazuh-docker/single-node/config/credentials/indexer.env"
URL = "https://localhost:5601"
EVENTS = "wazuh-events-v5-security*"
FLOWS = "event.code: flow and destination.geo.location: *"


def password():
    for line in ENV.read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip("'\"")
    raise SystemExit(f"no admin password in {ENV}")


def save(kind, ident, attributes, references):
    # The certificate names the public host, not localhost; the connection stays on this machine.
    ctx = ssl._create_unverified_context()
    auth = base64.b64encode(f"admin:{password()}".encode()).decode()
    req = urllib.request.Request(
        f"{URL}/api/saved_objects/{kind}/{ident}?overwrite=true", method="POST",
        data=json.dumps({"attributes": attributes, "references": references}).encode(),
        headers={"Authorization": f"Basic {auth}", "osd-xsrf": "true", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        print(f"{kind} {json.load(resp)['id']}: saved")


def visualization(ident, title, kind, params, aggs=None):
    source, refs = {"query": {"query": "", "language": "kuery"}, "filter": []}, []
    if aggs:
        source["query"]["query"] = FLOWS
        source["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
        refs = [{"name": source["indexRefName"], "type": "index-pattern", "id": EVENTS}]
    save("visualization", ident, {
        "title": title, "description": "", "uiStateJSON": "{}", "version": 1,
        "visState": json.dumps({"title": title, "type": kind, "params": params, "aggs": aggs or []}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)}}, refs)


def table(ident, title, field, label):
    visualization(ident, title, "table", {
        "perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False,
        "totalFunc": "sum", "percentageCol": ""}, [
        {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Bağlantı"}},
        {"id": "3", "enabled": True, "type": "sum", "schema": "metric",
         "params": {"field": "network.bytes", "customLabel": "Veri (bayt)"}},
        {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {
            "field": field, "orderBy": "1", "order": "desc", "size": 50, "customLabel": label,
            "otherBucket": False, "missingBucket": False}}])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--home", default="35,39")
    home = [float(x) for x in parser.parse_args().home.split(",")]
    spec = (CONTENT / "world-map.vega.json").read_text()
    spec = spec.replace('"@WORLD@"', (CONTENT / "countries-110m.json").read_text()).replace("@HOME@", json.dumps(home))
    visualization("netaudit-world-map", "Bağlantıların dünya haritası", "vega", {"spec": spec})
    table("netaudit-map-countries", "Ülkeler", "destination.geo.country_name", "Ülke")
    table("netaudit-map-orgs", "Şirketler", "destination.as.organization.name", "Şirket")
    table("netaudit-map-devices", "Cihazlar", "source.ip", "Cihaz")
    layout = [("netaudit-world-map", 0, 0, 48, 24), ("netaudit-map-countries", 0, 24, 16, 16),
              ("netaudit-map-orgs", 16, 24, 16, 16), ("netaudit-map-devices", 32, 24, 16, 16)]
    panels, refs = [], []
    for i, (ident, x, y, w, h) in enumerate(layout, 1):
        panels.append({"version": "3.6.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                       "panelIndex": str(i), "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
        refs.append({"name": f"panel_{i}", "type": "visualization", "id": ident})
    save("dashboard", "netaudit-world-map", {
        "title": "Ağ dünya haritası", "description": "Ağdaki cihazların bağlandığı yerler (Suricata akış kayıtları).",
        "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 60000}, "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})}}, refs)


if __name__ == "__main__":
    main()
