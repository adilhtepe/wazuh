#!/usr/bin/env bash
# Thin wrapper: run curl against the Wazuh indexer as admin, from inside the indexer container.
# Usage: indexer-api.sh <path> [curl args...]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pass="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "$here/../wazuh-docker/single-node/config/credentials/indexer.env" | cut -d= -f2-)"
path="$1"; shift
exec docker exec -i netaudit-wazuh.indexer curl -sk -u "admin:${pass}" "https://localhost:9200${path}" "$@"
