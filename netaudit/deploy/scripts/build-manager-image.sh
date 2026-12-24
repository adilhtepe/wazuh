#!/usr/bin/env bash
# Build the manager package from the fork and the manager image from that package.
# Usage: build-manager-image.sh [git ref of ../../src]   (default: netaudit/5.0.0)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
top="$(cd "$here/../.." && pwd)"
ref="${1:-netaudit/5.0.0}"
build="$top/build-src"
out="$top/deploy/packages"
images="$top/deploy/wazuh-docker/build-docker-images"

# The package builder runs an older git that cannot read a partial clone, so it
# gets a plain snapshot of the ref with a one-commit history.
rm -rf "$build" && mkdir -p "$build" "$out"
git -C "$top/src" archive "$ref" | tar -x -C "$build"
git -C "$build" init -q -b build
git -C "$build" add -A
git -C "$build" -c user.name=build -c user.email=build@localhost commit -q \
    -m "Snapshot of $ref ($(git -C "$top/src" rev-parse --short "$ref"))"

rm -f "$out"/wazuh-manager*.rpm
"$build/packages/generate_package.sh" -t manager -a amd64 --system rpm -j "$(nproc)" -s "$out" --sources "$build"

rpm="$(ls "$out"/wazuh-manager_*x86_64*.rpm | grep -v debuginfo | head -n 1)"
cp "$rpm" "$images/wazuh-manager/wazuh-manager.rpm"
docker buildx build --load -t netaudit-wazuh-manager:local \
    --build-context shared="$images/shared" \
    --build-arg WAZUH_VERSION=5.0.0 \
    -f "$images/wazuh-manager/Dockerfile.local" "$images/wazuh-manager"
rm -f "$images/wazuh-manager/wazuh-manager.rpm"
echo "built netaudit-wazuh-manager:local from $rpm"
