#!/usr/bin/env bash
# Real signing, verification, corruption and selection tests; no GitHub or device writes.
set -euo pipefail
umask 077
root=$PWD
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
export GITHUB_SHA=1234567890abcdef1234567890abcdef12345678
export GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/develop
policy() { bash "$root/scripts/release.sh" "$@"; }
reject() { if "$@" >"$t/rejected" 2>&1; then echo 'Expected rejection' >&2; exit 1; fi; }
cp install.sh "$t/install.sh"
cd "$t"
sed -i -E 's/^    (stable|dev)_key=.*/    \1_key=UNCONFIGURED/' install.sh
[[ $(policy info) == $'version=dev-1234567890ab\nchannel=dev\nconfigured=false' ]]
export GITHUB_EVENT_NAME=workflow_dispatch INPUT_VERSION=1.2.3
reject policy info
export GITHUB_REF=refs/heads/main
reject policy info
sed -i 's/_key=UNCONFIGURED/_key=test/' install.sh
[[ $(policy info) == $'version=v1.2.3\nchannel=stable\nconfigured=true' ]]
for INPUT_VERSION in 1.2.03 v1.2.3 '1.2.3;exit' '1.2.3-dev' ''; do reject policy info; done
export INPUT_VERSION=1.2.3
jq -n '[range(1;13)|{id:.,author:{login:"github-actions[bot]"},draft:false,prerelease:true,tag_name:("dev-"+(("000000000000"+tostring)[-12:]))}]+[{draft:false,prerelease:false,tag_name:"v1.2.3"}]' | policy expired > "$t/old"
[[ $(cat "$t/old") == $'dev-000000000002\ndev-000000000001' ]]
cd "$t"; mkdir build bin
for c in stable dev; do
    openssl genpkey -algorithm ED25519 -out "$c.pem"
    openssl pkey -in "$c.pem" -pubout -outform DER | openssl base64 -A > "$c.pub"
done
# Only substitute platform discovery, transport, keys and temporary root in this copy.
sed -e "s|^    PATH=.*|    PATH=$t/bin:\$PATH|" -e 's/^    \[ "$(id -u)".*/    :/' \
    -e "s@^    dev_key=.*@    dev_key=$(cat dev.pub)@" -e "s@^    stable_key=.*@    stable_key=$(cat stable.pub)@" \
    -e "s|^    base=.*|    base=$t/local|" -e "s|/tmp/argus-fetch|$t/argus-fetch|" "$root/install.sh" > install.sh
cat > bin/curl <<'SH'
#!/bin/sh
set -eu
while [ "$1" != --output ]; do shift; done
case $3 in
 */latest) echo '{"tag_name":"v1.2.3"}' > "$2";;
 *per_page*) echo '[{"tag_name":"v1.2.3"},{"tag_name":"dev-1234567890ab"}]' > "$2";;
 */download/*) cp "$ORIGIN/build/${3##*/}" "$2";;
 *) exit 1;;
esac
SH
cat > bin/jsonfilter <<'SH'
#!/bin/sh
case $4 in '@[*].tag_name') jq -r '.[].tag_name' "$2";; *) jq -r "${4#@}" "$2";; esac
SH
chmod +x bin/*; ln -s /bin/true bin/ubus; ln -s /bin/true bin/start-stop-daemon
export ORIGIN=$t
run() { sh install.sh "$@"; }
for channel in stable dev; do
    if [[ $channel == dev ]]; then export GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/develop; fi
    tag=$(policy info | sed -n 1p); tag=${tag#version=}
    jq -n --arg version "$tag" --arg channel "$channel" --arg commit "$GITHUB_SHA" '{$version,$channel,$commit}' > build/manifest.json
    bundle=argus-linux-amd64; mkdir -p "$bundle"; cp build/manifest.json "$bundle"
    printf '#!/bin/sh\nset -eu\n[ "$2:$3:$4" = "%s:%s:--dry-run" ]\n' "$tag" "$channel" > "$bundle/install-local.sh"
    (cd "$bundle"; sha256sum manifest.json install-local.sh > SHA256SUMS)
    tar czf "build/$bundle.tar.gz" "$bundle"
    (cd build; sha256sum manifest.json "$bundle.tar.gz" > SHA256SUMS)
    RELEASE_KEY=$(cat "$channel.pem") policy sign
    run --channel "$channel" --dry-run
    run --version "$tag" --check
    if [[ $channel == stable ]]; then run --check; else reject run --check; fi
    printf x >> "build/$bundle.tar.gz"; reject run --channel "$channel" --dry-run
    grep -q 'digest mismatch' "$t/rejected"
    printf x >> build/SHA256SUMS; reject run --channel "$channel" --check
    grep -q 'signature verification failed' "$t/rejected"
done
reject run --version '../v1.2.3'; reject run --version v0.1.1 --channel stable
printf 'PASS: manual and dev policy, retention, signed downloads, invalid signature and corrupt archive\n'
