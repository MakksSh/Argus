#!/bin/sh
# Bootstrap from the trusted main branch. Nothing runs until the complete function is read.
argus_install() (
    set -eu
    umask 077
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH LC_ALL=C
    repository=MakksSh/Argus
    base=/usr/libexec/argus
    # Ed25519 public key bodies, set by scripts/setup-signing.sh before publication.
    dev_key=MCowBQYDK2VwAyEACa51QqfmRz+F2mCDUmOftnqUFIZpbJ17fvlLl+NOVAs=
    stable_key=MCowBQYDK2VwAyEA9xNfH77dW5/UJAXz+iaGe8gGITDut0ZQz4j8eJW7He4=
    die() { printf 'argus: %s\n' "$*" >&2; exit 1; }
    usage() { echo 'install.sh [--channel stable|dev | --version TAG] [--check] [--dry-run] [--force] [--no-restart | --allow-xray-restart]'; }
    channel= tag= flags= check=0 no_restart=0 allow=0
    while [ "$#" -gt 0 ]; do
        case $1 in
            --help|-h) usage; exit 0 ;;
            --channel|--version)
                [ "$#" -ge 2 ] && [ -z "$channel$tag" ] && [ -n "$2" ] || die 'use a single release selector'
                if [ "$1" = --channel ]; then channel=$2; else tag=$2; fi; shift ;;
            --check) check=1 ;;
            --no-restart) no_restart=1; flags="$flags $1" ;;
            --allow-xray-restart) allow=1; flags="$flags $1" ;;
            --force|--dry-run) flags="$flags $1" ;;
            *) usage >&2; exit 1 ;;
        esac
        shift
    done
    [ "$no_restart$allow" != 11 ] || die 'conflicting restart options'
    case $tag in dev-*) channel=dev;; v*) channel=stable;; '') channel=${channel:-stable};; *) die 'bad tag';; esac
    case $channel in
        stable) key=$stable_key; pattern='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ;;
        dev) key=$dev_key; pattern='^dev-[a-f0-9]{12}$' ;;
        *) die 'unknown channel' ;;
    esac
    [ "$(id -u)" = 0 ] && [ -f /etc/openwrt_release ] || die 'requires OpenWrt and root'
    for c in curl sha256sum openssl jsonfilter tar awk flock ubus start-stop-daemon; do
        command -v "$c" >/dev/null || die "missing prerequisite: $c"
    done
    case $(uname -m) in aarch64|arm64) arch=arm64;; x86_64|amd64) arch=amd64;; *) die 'unsupported architecture';; esac
    [ "$key" != UNCONFIGURED ] || die "no pinned $channel signing key; release setup incomplete"
    tmp=$(mktemp -d /tmp/argus-fetch.XXXXXXXX)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    cd "$tmp"
    fetch() {
        curl -q --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
            --connect-timeout 15 --max-time 300 --retry 2 --max-filesize "$3" --output "$2" "$1"
    }
    api=https://api.github.com/repos/$repository/releases
    if [ -z "$tag" ]; then
        if [ "$channel" = stable ]; then
            fetch "$api/latest" releases.json 4194304 || die 'stable release unavailable (no dev fallback)'
            tag=$(jsonfilter -i releases.json -e '@.tag_name')
        else
            # GitHub orders its release list newest first. Ignore other projects' tag formats.
            page=1
            while [ -z "$tag" ]; do
                fetch "$api?per_page=30&page=$page" releases.json 8388608
                jsonfilter -i releases.json -e '@[*].tag_name' > tags || die 'no development release'
                tag=$(grep -E "$pattern" tags | head -n 1)
                [ -n "$tag" ] || [ "$(wc -l < tags)" -eq 30 ] || die 'no development release'
                page=$((page+1))
            done
        fi
    fi
    [ "${#tag}" -le 64 ] || die 'tag too long'
    case $tag in ''|*[!0-9a-fv.-]*) die 'invalid release tag';; esac
    printf '%s\n' "$tag" | grep -Eq "$pattern" || die 'invalid release tag for channel'
    url=https://github.com/$repository/releases/download/$tag
    bundle=argus-linux-$arch
    printf '%s\n' '-----BEGIN PUBLIC KEY-----' "$key" '-----END PUBLIC KEY-----' > release.pub
    fetch "$url/SHA256SUMS" SHA256SUMS 4096
    fetch "$url/SHA256SUMS.sig" SHA256SUMS.sig 256
    openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null || die 'signature verification failed'
    verified() {
        expected=$(awk -v file="$1" '$2==file {print $1; n++} END{if(n!=1)exit 1}' SHA256SUMS) || die "missing or duplicate digest: $1"
        fetch "$url/$1" "$1" "$2"
        actual=$(sha256sum "$1")
        [ "${actual%% *}" = "$expected" ] || die "digest mismatch: $1"
    }
    verified manifest.json 8192
    field() { jsonfilter -i manifest.json -e "@.$1"; }
    [ "$(field version)" = "$tag" ] && [ "$(field channel)" = "$channel" ] || die 'signed manifest is for another tag or channel'
    current=none
    if [ -f "$base/current/VERSION" ]; then current=$(cat "$base/current/VERSION"); elif [ -x "$base/argus" ]; then current=legacy; fi
    printf 'Installed: %s; selected: %s (%s, %s)\n' "$current" "$tag" "$channel" "$arch"
    [ "$check" = 0 ] || exit 0
    space() { df -Pk "$1" | awk 'END {if(NF<4 || $4+0<131072)exit 1}' || die "need 128 MiB free on $1"; }
    space /tmp; space /usr
    verified "$bundle.tar.gz" 100663296
    tar -xzf "$bundle.tar.gz"
    cmp manifest.json "$bundle/manifest.json" || die 'manifest mismatch'
    (cd "$bundle"; sha256sum -c SHA256SUMS >/dev/null)
    # Only the four literal flags accepted above can be word-split here.
    set -f
    /bin/sh "$tmp/$bundle/install-local.sh" "$tmp/$bundle" "$tag" "$channel" $flags
)
argus_install "$@"
