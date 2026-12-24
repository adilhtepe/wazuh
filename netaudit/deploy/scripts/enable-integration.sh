#!/usr/bin/env bash
# Enable (or disable) standard-space integrations by title.
# Usage: enable-integration.sh [--disable] <title>...
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
state=true
if [ "${1:-}" = "--disable" ]; then state=false; shift; fi
for title in "$@"; do
  doc="$("$here/indexer-api.sh" "/wazuh-threatintel-integrations/_search" -H 'Content-Type: application/json' \
    -d "{\"size\":1,\"query\":{\"bool\":{\"filter\":[{\"term\":{\"space.name\":\"standard\"}},{\"term\":{\"document.metadata.title\":\"${title}\"}}]}}}")"
  body="$(printf '%s' "$doc" | STATE="$state" python3 -c '
import json, os, sys
hits = json.load(sys.stdin)["hits"]["hits"]
if not hits:
    sys.exit("not found")
d = hits[0]["_source"]["document"]
res = {k: d[k] for k in ("metadata", "category", "rules", "decoders", "kvdbs")}
res["enabled"] = os.environ["STATE"] == "true"
print(d["id"]); print(json.dumps({"resource": res}))')" || { echo "$title: not found in the standard space" >&2; exit 1; }
  id="$(printf '%s\n' "$body" | sed -n 1p)"
  printf '%s -> ' "$title"
  printf '%s\n' "$body" | sed -n 2p | "$here/indexer-api.sh" "/_plugins/_content_manager/integrations/${id}" \
    -X PUT -H 'Content-Type: application/json' -d @-
  echo
done
