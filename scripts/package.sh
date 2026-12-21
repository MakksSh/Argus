#!/usr/bin/env bash
set -euo pipefail
umask 022

fail() { printf '%s\n' "$*" >&2; exit 1; }
case ${1:-} in
    package|xray) target=$1 ;;
    *) fail 'Usage: package.sh {package|xray}' ;;
esac

cd -- "$(dirname -- "$0")/.."
root=$PWD
build=$root/build
go=${GO:-go}
xray_commit=676eaf66f8f05d4d558ee7a74b4736623d3feeb9 # v26.11.9
xray_url=https://github.com/XTLS/Xray-core.git
libxray_version=v1.261109.0
arches=(amd64 arm64)
version=${ARGUS_VERSION:-local}
commit=${ARGUS_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}
[[ $commit == unknown || $commit =~ ^[a-f0-9]{40}$ ]] || fail 'Invalid commit'
if [[ $version == local ]]; then channel=local
elif [[ $version =~ ^dev-[a-f0-9]{12}$ && $version == dev-${commit:0:12} ]]; then channel=dev
elif [[ $version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then channel=stable
else fail 'Invalid release tag'; fi
[[ $channel == local || $commit != unknown ]] || fail 'Release requires commit'

export LC_ALL=C TZ=UTC
export CGO_ENABLED=0 GOOS=linux GOAMD64=v1 GOARM64=v8.0
export GO111MODULE=on GOENV=off GOEXPERIMENT= GOFIPS140=off GOFLAGS= GOTOOLCHAIN=local GOWORK=off
unset TAR_OPTIONS GZIP
[[ $("$go" env GOVERSION) == go1.27.5 ]] || fail 'Go 1.27.5 is required (set GO or update PATH).'

mkdir -p -- "$build"
stage=$(mktemp -d -- "$build/.package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n ${XRAY_SRC:-} ]]; then
    xray_repo=$XRAY_SRC
    revision=HEAD
else
    xray_repo=$stage/xray.git
    git init --bare --quiet "$xray_repo"
    git -C "$xray_repo" fetch --quiet --depth=1 --no-tags "$xray_url" "$xray_commit"
    revision=FETCH_HEAD
fi
actual=$(git -C "$xray_repo" rev-parse --verify "$revision^{commit}")
[[ $actual == "$xray_commit" ]] || fail "Xray-core must be at $xray_commit (found $actual)."

# Build the pinned tree, never local edits or untracked/ignored files in XRAY_SRC.
xray_src=$stage/xray-src
mkdir -- "$xray_src"
git -C "$xray_repo" archive --format=tar "$xray_commit" | tar -xf - -C "$xray_src"

flags=(-mod=readonly -trimpath -buildvcs=false -pgo=off -buildmode=exe)
ldflags='-s -w -buildid='
if [[ $target == package ]]; then
    # Keep Go from writing new dependency sums to the repository.
    cp -- "$root/go.mod" "$stage/argus.mod"
    cp -- "$root/go.sum" "$stage/argus.sum"
fi

for arch in "${arches[@]}"; do
    bundle=$stage/argus-linux-$arch
    mkdir -- "$bundle"
    GOARCH=$arch "$go" -C "$xray_src" build "${flags[@]}" -gcflags='all=-l=4' \
        -ldflags="$ldflags -X github.com/xtls/xray-core/core.build=${xray_commit:0:7}" \
        -o "$bundle/xray" ./main
    if [[ $target == package ]]; then
        GOARCH=$arch "$go" -C "$root" build "${flags[@]}" -modfile="$stage/argus.mod" \
            -ldflags="$ldflags -X main.buildVersion=$version -X main.buildChannel=$channel -X main.buildCommit=$commit" -o "$bundle/argus" ./cmd/argus
    fi
done

if [[ $target == package ]]; then
    cmp -s -- "$root/go.sum" "$stage/argus.sum" || fail 'Committed go.sum must cover both release builds.'
    lib_dir=$("$go" -C "$root" list -mod=readonly -modfile="$stage/argus.mod" -m \
        -f "{{if and (not .Replace) (eq .Version \"$libxray_version\")}}{{.Dir}}{{end}}" github.com/xtls/libxray)
    [[ -n $lib_dir ]] || fail "Expected libXray $libxray_version without a module replacement."
    printf '{"version":"%s","channel":"%s","commit":"%s","xray_version":"26.11.9","xray_commit":"%s","storage_version":1,"min_storage_version":1,"supervisor_abi":1}\n' \
        "$version" "$channel" "$commit" "$xray_commit" > "$stage/manifest.json"
    archives=()
    for arch in "${arches[@]}"; do
        name=argus-linux-$arch
        bundle=$stage/$name
        install -m 0644 -- "$root/README.md" "$bundle/README.md"
        install -m 0644 -- "$xray_src/README.md" "$bundle/README.xray-core.md"
        install -m 0644 -- "$lib_dir/README.md" "$bundle/README.libxray.md"
        install -m 0644 -- "$xray_src/LICENSE" "$bundle/LICENSE.xray-core"
        install -m 0644 -- "$lib_dir/LICENSE" "$bundle/LICENSE.libxray"
        printf '\nUpstream source for the bundled build:\n\n- Xray-core: %s/tree/%s\n- libXray: https://github.com/XTLS/libXray/tree/%s\n' \
            "${xray_url%.git}" "$xray_commit" "$libxray_version" >> "$bundle/README.md"
        install -m 0644 web/node_modules/vue/LICENSE "$bundle/LICENSE.vue"
        install -d -m 0755 "$bundle/openwrt"
        install -m 0755 openwrt/argus openwrt/argus-xray "$bundle/openwrt/"
        install -m 0755 openwrt/argusctl install.sh scripts/install-local.sh "$bundle/"
        install -m 0644 "$stage/manifest.json" "$bundle/"
        chmod 0755 -- "$bundle/argus" "$bundle/xray"
        (cd -- "$bundle" && sha256sum -- argus xray argusctl install.sh install-local.sh manifest.json README.md README.xray-core.md README.libxray.md \
            LICENSE.xray-core LICENSE.libxray LICENSE.vue openwrt/argus openwrt/argus-xray > SHA256SUMS)
        tar --sort=name --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner \
            -C "$stage" -cf - -- "$name" | gzip -n -9 > "$stage/$name.tar.gz"
        archives+=("$name.tar.gz")
    done
    (cd -- "$stage" && sha256sum -- manifest.json "${archives[@]}" > SHA256SUMS)
fi

for arch in "${arches[@]}"; do
    bundle=$stage/argus-linux-$arch
    out=$build/linux-$arch
    mkdir -p -- "$out"
    mv -fT -- "$bundle/xray" "$out/xray"
    if [[ $target == package ]]; then
        mv -fT -- "$bundle/argus" "$out/argus"
    fi
done
if [[ $target == package ]]; then
    for archive in "${archives[@]}"; do
        mv -fT -- "$stage/$archive" "$build/$archive"
    done
    mv -fT -- "$stage/manifest.json" "$build/manifest.json"
    mv -fT -- "$stage/SHA256SUMS" "$build/SHA256SUMS"
fi
