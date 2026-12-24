#!/usr/bin/env bash
# Run one raw log line through the engine's normalization for a space.
# Usage: logtest.sh <space> <location> <event> [trace_level]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
SPACE="$1" LOCATION="$2" EVENT="$3" TRACE="${4:-NONE}" python3 -c '
import json, os
print(json.dumps({"space": os.environ["SPACE"], "queue": 49, "location": os.environ["LOCATION"],
                  "event": os.environ["EVENT"], "trace_level": os.environ["TRACE"], "metadata": {}}))' |
  "$here/indexer-api.sh" /_plugins/_content_manager/logtest/normalization -X POST -H 'Content-Type: application/json' -d @-
