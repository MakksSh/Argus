#!/usr/bin/env bash
# Shared release policy. Never take a ref or command from the form input.
set -euo pipefail
export LC_ALL=C
fail() { echo "release: $*" >&2; exit 1; }
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]] || fail 'invalid commit'
case "$GITHUB_EVENT_NAME:$GITHUB_REF" in
    push:refs/heads/develop)
        channel=dev; tag=dev-${GITHUB_SHA:0:12} ;;
    workflow_dispatch:refs/heads/main)
        channel=stable
        [[ ${INPUT_VERSION:-} =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ && ${#INPUT_VERSION} -le 63 ]] || fail 'expected X.Y.Z without v'
        tag=v$INPUT_VERSION ;;
    *) fail 'only develop pushes or manual main releases are allowed' ;;
esac
case ${1:-} in
  info)
    printf 'version=%s\nchannel=%s\n' "$tag" "$channel"
    [[ -s install.sh ]] || fail 'missing installer'
    if grep -q '^    .*_key=UNCONFIGURED$' install.sh; then
        [[ $channel == dev ]] || fail 'configure both signing pins before a stable release'
        echo 'Build only: unsigned bootstrap; run scripts/setup-signing.sh as owner.' >&2
        echo 'configured=false'
    else
        echo 'configured=true'
    fi ;;
  sign)
    [[ -n ${RELEASE_KEY:-} ]] || fail 'signing key missing: run scripts/setup-signing.sh as owner'
    umask 077
    key=$RELEASE_KEY; unset RELEASE_KEY
    pin=$(awk -F= -v key="${channel}_key" '$1=="    "key{sub(/^[^=]*=/,"");print}' install.sh)
    [[ -n $pin && $pin != UNCONFIGURED ]] || fail 'missing public key pin'
    cd build
    sha256sum -c SHA256SUMS
    jq -e --arg v "$tag" --arg c "$channel" --arg s "$GITHUB_SHA" \
        '.version==$v and .channel==$c and .commit==$s' manifest.json >/dev/null
    printf '%s\n' "$key" | openssl pkeyutl -sign -inkey /dev/stdin -rawin -in SHA256SUMS -out SHA256SUMS.sig
    printf '%s\n' '-----BEGIN PUBLIC KEY-----' "$pin" '-----END PUBLIC KEY-----' | \
        openssl pkeyutl -verify -rawin -pubin -inkey /dev/stdin -in SHA256SUMS -sigfile SHA256SUMS.sig ;;
  publish)
    repo=${GITHUB_REPOSITORY:?}
    [[ $repo == MakksSh/Argus ]] || fail 'unexpected repository'
    [[ -s build/SHA256SUMS.sig ]] || fail 'unsigned release'
    # Never promote an obsolete run or overwrite an existing tag.
    head=$(gh api "repos/$repo/commits/${GITHUB_REF#refs/heads/}" --jq .sha)
    [[ $head == "$GITHUB_SHA" ]] || fail 'branch advanced; refusing stale publication'
    matches=$(gh api "repos/$repo/git/matching-refs/tags/$tag" --jq '.[].ref')
    if grep -Fxq "refs/tags/$tag" <<< "$matches"; then fail "tag $tag already exists"; fi
    opts=(--latest --generate-notes)
    if [[ $channel == dev ]]; then opts=(--prerelease --latest=false --notes "Development build $GITHUB_SHA"); fi
    gh release create "$tag" -R "$repo" --target "$GITHUB_SHA" --title "Argus $tag" "${opts[@]}" \
        build/{argus-linux-amd64.tar.gz,argus-linux-arm64.tar.gz,SHA256SUMS,SHA256SUMS.sig,manifest.json}
    gh api "repos/$repo/releases/tags/$tag" | jq -e --arg c "$channel" \
        '(.draft==false) and (.prerelease==($c=="dev")) and ([.assets[]|select(.size>0)]|length==5)' >/dev/null
    [[ $(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha) == "$GITHUB_SHA" ]] || fail 'wrong release target'
    if [[ $channel == dev ]]; then
        # Match only this workflow's published dev prereleases, never stable/draft/manual tags.
        gh api --paginate "repos/$repo/releases?per_page=100" | bash scripts/release.sh expired > "$RUNNER_TEMP/argus-expired"
        while read -r old; do
            [[ $old =~ ^dev-[0-9a-f]{12}$ && $old != "$tag" ]] || fail 'bad retention selection'
            gh release delete "$old" -R "$repo" --yes --cleanup-tag
        done < "$RUNNER_TEMP/argus-expired"
    fi ;;
  expired)
    jq -sr 'add | map(select(.draft==false and .prerelease==true and .author.login=="github-actions[bot]" and (.tag_name|test("^dev-[a-f0-9]{12}$")))) | sort_by(.published_at,.id) | reverse | .[10:][].tag_name' ;;
  *) fail 'expected info, sign, publish or expired' ;;
esac
