#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export ARGUS_COMMIT=${ARGUS_COMMIT:-$(git rev-parse HEAD)}
export ARGUS_VERSION=${ARGUS_VERSION:-dev-${ARGUS_COMMIT:0:12}}
[[ $(git rev-parse HEAD) == "$ARGUS_COMMIT" ]]
[[ -z $(gofmt -l cmd internal web/*.go) ]]
for f in install.sh openwrt/argusctl scripts/{install-local,test_install_local}.sh; do sh -n "$f"; done
for f in scripts/{ci,release,setup-signing,package,test_release}.sh; do bash -n "$f"; done
(cd web; npm ci --ignore-scripts --no-audit --no-fund; npm test; npm run build)
go mod download
go mod verify
go vet ./...
go test -count=1 ./...
go test -race ./...
sh scripts/check_procd.sh
sh scripts/test_install_local.sh
bash scripts/test_release.sh
bash scripts/package.sh package
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
(cd build; sha256sum -c SHA256SUMS)
for arch in amd64 arm64; do
    name=argus-linux-$arch
    tar -xzf "build/$name.tar.gz" -C "$stage"
    (cd "$stage/$name"; sha256sum -c SHA256SUMS; cmp manifest.json "$OLDPWD/build/manifest.json")
done
bundle=$stage/argus-linux-amd64
"$bundle/argus" version | grep -F "Argus $ARGUS_VERSION channel=$(jq -r .channel build/manifest.json) commit=$ARGUS_COMMIT"
python3 scripts/integration_web.py "$bundle/argus"
python3 scripts/integration_loopback.py --argus "$bundle/argus" --xray "$bundle/xray"
python3 scripts/integration_loopback.py --services --argus "$bundle/argus" --xray "$bundle/xray"
