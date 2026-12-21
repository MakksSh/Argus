#!/bin/sh
# OpenWrt lifecycle only. The caller must supply a verified, privately extracted bundle.
# Requires OpenWrt procd/ubus/jshn and local flock, start-stop-daemon and tar utilities.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
root=
owner=0
base=$root/usr/libexec/argus
state=$root/opt/argus
init=$root/etc/init.d
releases=$base/releases
journal=$base/.transaction
pending=$base/.xray-pending
initial=$base/.first-activation
work= fresh_work=
locked=0

say() { printf 'argus-install: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }
usage() { die 'usage: install-local.sh {BUNDLE VERSION stable|dev|--previous} [--no-restart] [--allow-xray-restart] [--force] [--dry-run]'; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { [ ! -L "$1" ] && [ -f "$1" ]; }
valid_version() {
    case $2 in
        stable) printf '%s\n' "$1" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ;;
        dev) printf '%s\n' "$1" | grep -Eq '^dev-[0-9a-f]{12}$' ;;
        *) return 1 ;;
    esac
}
valid_tag() { [ "$1" = legacy ] || valid_version "$1" stable || valid_version "$1" dev; }
absolute() { case $1 in /*) ;; *) return 1;; esac; case $1/ in *//*|*/../*|*/./*|*'
'*) return 1;; esac; }
# System paths have trusted parents, so the checks cannot race an unprivileged
# writer. The test sets owner to its own uid in a disposable copy of this file.
# Minimal OpenWrt images lack stat. Inspect fixed system paths only.
if ! command -v stat >/dev/null; then
    stat() {
        ls -ldn "$3" | awk -v fmt="$2" '
        NR==1 && length($1)==10 {
            for(i=2;i<=10;i+=3){
                s=substr($1,i,3); if(s !~ /^[r-][w-][x-]$/)exit 1
                m=m (4*(substr(s,1,1)=="r")+2*(substr(s,2,1)=="w")+(substr(s,3,1)=="x"))
            }
            if(fmt=="%a") print m
            else if(fmt=="%u:%a") print $3 ":" m
            else if(fmt=="%u:%g:%a") print $3 ":" $4 ":" m
            else if(fmt=="%u:%g:%a:%h") print $3 ":" $4 ":" m ":" $2
            else exit 1
        }'
    }
fi
trusted_mode() {
    meta=$(stat -c '%u:%a' "$1") || return 1
    [ "${meta%:*}" = "$owner" ] || return 1
    case ${meta#*:} in ''|????|*[2367]?|*[2367]) return 1;; esac
}
trusted_file() { regular "$1" && trusted_mode "$1"; }
trusted_dir() { [ ! -L "$1" ] && [ -d "$1" ] && trusted_mode "$1"; }
check_dir() { trusted_dir "$1" || die "unsafe directory: $1"; }
check_optional_dir() { if exists "$1"; then check_dir "$1"; fi; }
plain_path() (
    p=$1
    while [ -n "$p" ]; do
        [ ! -L "$p" ] || exit 1
        p=${p%/*}
    done
)

source= requested= channel=
case ${1:-} in
    --previous) shift ;;
    /*) [ "$#" -ge 3 ] || usage; source=$1 requested=$2 channel=$3; shift 3
        absolute "$source" || die 'bundle path must be absolute and canonical'
        case $requested in *'
'*) die 'invalid version or channel';; esac
        valid_version "$requested" "$channel" || die 'invalid version or channel' ;;
    *) usage ;;
esac
no_restart=0 allow_xray=0 force=0 dry=0
for flag do
    case $flag in
        --no-restart) no_restart=1;;
        --allow-xray-restart) allow_xray=1;;
        --force) force=1;;
        --dry-run) dry=1;;
        *) usage;;
    esac
done
[ "$(id -u)" = "$owner" ] || die 'run this installer as root on OpenWrt'
for directory in "$root/" "$root/usr" "$root/usr/bin" "$root/etc" "$init" "$root/etc/rc.d"; do check_dir "$directory"; done
for directory in "$root/usr/libexec" "$root/opt" "$base" "$releases" "$base/backups"; do check_optional_dir "$directory"; done
if exists "$base/backups"; then [ "$(stat -c %a "$base/backups")" = 700 ] || die 'backup directory must be private (0700)'; fi
for utility in flock ubus start-stop-daemon; do command -v "$utility" >/dev/null || die "required utility unavailable: $utility"; done
trusted_file "$root/usr/share/libubox/jshn.sh" || die 'OpenWrt jshn is required'
plain_path "$root/usr/share/libubox" || die 'unsafe OpenWrt jshn path'
set +u # OpenWrt jshn's dynamic variables need not be initialized.
. "$root/usr/share/libubox/jshn.sh"
set -u

# Return the running procd main PID, or 0 for an absent service. A registered
# but non-running/respawning service is not safe to treat as administratively off.
service_pid() (
    set +u
    service_json=$(ubus call service list "{\"name\":\"$1\"}" 9<&-) || exit 1
    json_load "$service_json" || exit 1
    kind=
    json_get_type kind "$1" || :
    if [ -z "$kind" ]; then printf '0\n'; exit 0; fi
    [ "$kind" = object ] && json_select "$1" && json_select instances && json_select main || exit 1
    running= pid=
    json_get_var running running || exit 1
    if [ "$running" = 0 ] && [ "${2:-}" = downgrade ]; then
        printf 'failed\n'; exit 0
    fi
    [ "$running" = 1 ] || exit 1
    json_get_var pid pid || exit 1
    case $pid in ''|*[!0-9]*) exit 1;; esac
    [ "$pid" -gt 1 ] || exit 1
    printf '%s\n' "$pid"
)
service() { "$init/$1" "$2" 7<&- 8<&- 9<&-; }
wait_service() {
    for wait_try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22; do
        if observed=$(service_pid "$1"); then
            case $1:$2:$observed in
                *:off:0) return 0;;
                *:on:0) ;;
                argus-xray:on:*) [ ! -L "$state/runtime/xray.sock" ] && [ -S "$state/runtime/xray.sock" ] && return 0;;
                argus:on:*) [ -S "$state/argus.sock" ] && ARGUS_WORKDIR=$state "$base/argus" status >/dev/null 2>&1 9<&- && return 0;;
            esac
        fi
        sleep 1
    done
    say "$1 did not become $2"
    return 1
}
wait_lock() {
    attempt=0
    until flock -n "$1"; do
        [ "$attempt" -lt 25 ] || return 1
        attempt=$((attempt + 1))
        sleep 1
    done
}
drain_service() (
    # procd can remove an instance from ubus before it has exited. The same
    # leases that Argus holds protect that gap, including an in-flight RPC.
    case $1 in argus) lease=$state;; argus-xray) lease=$state/runtime;; esac
    [ ! -L "$lease" ] && [ -d "$lease" ] || exit 1
    exec 6< "$lease/."
    wait_lock 6
)
stop_service() { service "$1" stop && wait_service "$1" off && drain_service "$1"; }
start_service() { service "$1" start && wait_service "$1" on; }

# All replacements are same-filesystem renames. Never use ln -sfn with a
# symlink-to-directory destination; a wrong implementation could follow it.
link_at() (
    tmp=$(mktemp -d "${1%/*}/.argus-link.XXXXXXXX") || exit 1
    trap 'rm -rf "$tmp"' EXIT
    ln -s "$2" "$tmp/link" && mv -fT "$tmp/link" "$1"
)
set_ref() {
    if [ "$2" = - ]; then rm -f "$base/$1"; else link_at "$base/$1" "releases/$2"; fi
}
read_ref() (
    if ! exists "$base/$1"; then printf '%s\n' -; exit 0; fi
    [ -L "$base/$1" ] || exit 1
    ref=$(readlink "$base/$1" && printf '.') || exit 1
    # Keep readlink's terminating newline so a target ending in LF is rejected.
    ref=${ref%?}; ref=${ref%?}
    case $ref in releases/*) tag=${ref#releases/};; *) exit 1;; esac
    case $tag in *'
'*) exit 1;; esac
    valid_tag "$tag" && trusted_dir "$releases/$tag" || exit 1
    printf '%s\n' "$tag"
)
compat() {
    # Callback arguments: public path, expected link, matching file in legacy.
    "$1" "$base/argus" current/argus argus &&
    "$1" "$base/xray" current/xray xray &&
    "$1" "$root/usr/bin/argusctl" "$base/current/argusctl" argusctl &&
    "$1" "$init/argus" "$base/current/openwrt/argus" openwrt/argus &&
    "$1" "$init/argus-xray" "$base/current/openwrt/argus-xray" openwrt/argus-xray
}
exact_link() { [ -L "$1" ] && [ "$(readlink "$1" && printf '.')" = "$(printf '%s\n.' "$2")" ]; }
check_compat() {
    if exact_link "$1" "$2" || ! exists "$1"; then return 0; fi
    [ "$current" = legacy ] && trusted_file "$1" && trusted_file "$releases/legacy/$3" && cmp -s "$1" "$releases/legacy/$3"
}
validate_layout() {
    current=$(read_ref current) && previous=$(read_ref previous) || die 'unsafe current or previous release link'
    if exists "$pending"; then trusted_file "$pending" || die 'unsafe Xray pending marker'; fi
    if exists "$journal"; then trusted_file "$journal" || die 'unsafe transaction journal'; fi
    if [ "$current" = - ] && ! exists "$journal"; then
        [ "$previous" = - ] && ! exists "$pending" || die 'incomplete installed release layout'
        legacy_count=0; compat count_legacy || die 'unsafe legacy installation';
        case $legacy_count in 0|5) ;; *) die 'incomplete legacy installation';; esac
    else
        compat check_compat || die 'unsafe compatibility path'
        legacy_count=0
    fi
}
count_legacy() {
    if ! exists "$1"; then return 0; fi
    trusted_file "$1" && [ -x "$1" ] || return 1
    legacy_count=$((legacy_count + 1))
}
install_compat() { if ! exact_link "$1" "$2"; then link_at "$1" "$2"; fi; }
remove_compat() { if exact_link "$1" "$2"; then rm -f "$1"; else ! exists "$1"; fi; }

set_pending() {
    if [ "$1" = 1 ]; then
        if ! exists "$pending"; then (set -C; : > "$pending"); fi
    else
        rm -f "$pending"
    fi
}
# The private journal is published before stopping anything. A retry rolls an
# interrupted activation back before interpreting --previous or a new bundle.
recover() {
    say 'recovering interrupted or failed activation'
    IFS=' ' read -r old old_previous target change_manager change_xray was_manager was_xray old_pending first extra < "$journal" || return 1
    [ -z "$extra" ] && valid_tag "$target" &&
        { [ "$old" = - ] || valid_tag "$old"; } &&
        { [ "$old_previous" = - ] || valid_tag "$old_previous"; } || return 1
    case $change_manager$change_xray$was_manager$was_xray$old_pending$first in
        [01][01][012][012][01][01]) ;; *) return 1;;
    esac
    actual=$(read_ref current) || return 1
    case $actual in "$old"|"$target") ;; *) return 1;; esac
    if [ "$actual" = "$target" ]; then
        if [ "$change_manager" = 1 ]; then ensure_stopped argus || return 1; fi
        if [ "$change_xray" = 1 ]; then ensure_stopped argus-xray || return 1; fi
        if [ "$first" = 1 ] && [ "$change_manager" = 1 ]; then
            for name in argus argus-xray; do
                if exact_link "$init/$name" "$base/current/openwrt/$name"; then service "$name" disable || return 1; fi
            done
        fi
    fi
    if [ "$old" = - ]; then compat remove_compat || return 1; fi
    set_ref current "$old" && set_ref previous "$old_previous" && set_pending "$old_pending" && sync || return 1
    restore_service argus-xray "$change_xray$was_xray" || return 1
    restore_service argus "$change_manager$was_manager" || return 1
    rm -f "$journal" && sync
}
restore_service() {
    case $2 in
        11) ensure_started "$1" || return 1 ;;
        # A registered but already failing instance is not a healthy baseline.
        # Restore its registration best-effort without trapping future retries.
        12) if [ "$(service_pid "$1" downgrade)" = 0 ]; then
                service "$1" start || say "previously failing $1 remains unavailable"
            fi ;;
    esac
    return 0
}
ensure_stopped() {
    # A missing launcher is possible if interrupted before publishing it on a
    # first install; no service could have been started through it yet.
    if pid_now=$(service_pid "$1") && [ "$pid_now" = 0 ]; then drain_service "$1"; return $?; fi
    stop_service "$1"
}
ensure_started() {
    if pid_now=$(service_pid "$1") && [ "$pid_now" != 0 ]; then
        wait_service "$1" on
    else
        drain_service "$1" && start_service "$1"
    fi
}
cleanup() {
    rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    exec 7<&- 8<&-
    if [ "$locked" = 1 ] && [ "$dry" = 0 ] && [ "$rc" != 0 ] && trusted_file "$journal"; then
        recover || say "rollback incomplete; next invocation will retry $journal"
    fi
    if [ -n "$fresh_work" ]; then rm -rf "$fresh_work"; fi
    if [ -n "$work" ]; then rm -rf "$work"; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$dry" = 0 ]; then
    for directory in "$root/usr/libexec" "$base"; do
        if ! exists "$directory"; then mkdir -m 755 "$directory" 2>/dev/null || :; fi
        check_dir "$directory"
    done
fi
if exists "$base"; then
    check_dir "$base"
    exec 9< "$base"
    flock -n 9 || die 'another installation holds the lock'
    locked=1
fi
validate_layout
if exists "$journal"; then
    [ "$dry" = 0 ] || die 'unfinished activation; run without --dry-run to recover'
    recover || { locked=0; die 'automatic rollback incomplete'; }
    validate_layout
fi

bundle_files='argus xray argusctl install.sh install-local.sh openwrt/argus openwrt/argus-xray manifest.json SHA256SUMS'
manifest_abi() (
    set +u
    json_load "$(cat "$1")" || exit 1
    for field in storage_version min_storage_version supervisor_abi; do
        kind= value=
        json_get_type kind "$field" && [ "$kind" = int ] && json_get_var value "$field" || exit 1
        case $field:$value in
            storage_version:1|min_storage_version:1) ;;
            supervisor_abi:*)
                case $value in ''|0*|*[!0-9]*) exit 1;; esac
                printf '%s\n' "$value" ;;
            *) exit 1;;
        esac
    done
)
check_bundle() {
    [ -d "$1/openwrt" ] && [ ! -L "$1/openwrt" ] || die 'invalid bundle openwrt directory'
    for item in $bundle_files; do regular "$1/$item" || die "missing or unsafe bundle file: $item"; done
    find_result=$(find "$1" ! -type f ! -type d -print) || die 'cannot inspect bundle'
    [ -z "$find_result" ] || die 'bundle contains a symlink or special file'
    for meta in CHANNEL VERSION; do ! exists "$1/$meta" || die "reserved bundle path: $meta"; done
    bundle_abi=$(manifest_abi "$1/manifest.json") || die 'unsupported storage version or invalid supervisor ABI'
}
release_abi() (
    trusted_dir "$releases/$1" && trusted_dir "$releases/$1/openwrt" || exit 1
    for executable in argus xray argusctl openwrt/argus openwrt/argus-xray; do
        trusted_file "$releases/$1/$executable" && [ -x "$releases/$1/$executable" ] || exit 1
    done
    for meta in VERSION CHANNEL; do trusted_file "$releases/$1/$meta" || exit 1; done
    [ "$(cat "$releases/$1/VERSION")" = "$1" ] || exit 1
    installed_channel=$(cat "$releases/$1/CHANNEL") || exit 1
    if [ "$1" = legacy ]; then
        [ "$installed_channel" = legacy ] && printf '1\n'
    else
        valid_version "$1" "$installed_channel" && trusted_file "$releases/$1/manifest.json" && manifest_abi "$releases/$1/manifest.json"
    fi
)
if [ -n "$source" ]; then
    plain_path "$source" || die 'bundle path uses a symlink'
    check_bundle "$source"
    target=$requested target_abi=$bundle_abi target_files=$source
    if exists "$releases/$target"; then
        release_abi "$target" >/dev/null || die 'invalid retained release'
        for item in $bundle_files; do
            trusted_file "$releases/$target/$item" && cmp -s "$source/$item" "$releases/$target/$item" ||
                die 'release tag already exists with different contents; use a new version'
        done
    fi
else
    [ "$previous" != - ] && [ "$previous" != "$current" ] || die 'no previous release'
    target=$previous target_files=$releases/$previous
    target_abi=$(release_abi "$target") || die 'invalid previous release'
fi
old=$current old_previous=$previous old_abi= old_files=$releases/$current
if [ "$current" != - ]; then old_abi=$(release_abi "$current") || die 'invalid current release'; fi
if [ "$legacy_count" = 5 ]; then old=legacy old_abi=1 old_files=$base; fi
same_release=0
if [ "$old" = "$target" ] && [ "$force" = 0 ]; then
    # An explicit allowance can activate a previously deferred same-tag core.
    if ! { exists "$pending" && [ "$allow_xray$no_restart" = 10 ]; }; then same_release=1; fi
fi

mode=update
if [ -z "$source" ] && [ "$no_restart" = 0 ]; then mode=downgrade; fi
manager_pid=$(service_pid argus "$mode") && xray_pid=$(service_pid argus-xray "$mode") || die 'cannot establish procd service state'
was_manager=0 was_xray=0 old_pending=0 first=0 changed=0 change_manager=0 change_xray=0
[ "$manager_pid" = 0 ] || was_manager=1
[ "$xray_pid" = 0 ] || was_xray=1
if [ "$xray_pid" = failed ]; then changed=1; fi
if exists "$pending"; then old_pending=1; changed=1; fi
if exists "$initial"; then
    trusted_file "$initial" || die 'invalid activation marker'
    if [ "$no_restart" = 0 ]; then same_release=0; fi
fi
if [ "$old" = - ] || { exists "$initial" && [ "$was_manager$was_xray" = 00 ]; }; then
    first=1
    [ "$was_manager$was_xray" = 00 ] || die 'unexpected active Argus service during first install'
    for boot in "$root"/etc/rc.d/[SK][0-9][0-9]argus "$root"/etc/rc.d/[SK][0-9][0-9]argus-xray; do
        ! exists "$boot" || die 'unexpected Argus boot link during first install'
    done
else
    old_xray_init=$old_files/openwrt/argus-xray
    if [ "$legacy_count" = 5 ]; then old_xray_init=$init/argus-xray; fi
    if [ "$old_abi" != "$target_abi" ] || ! cmp -s "$old_files/xray" "$target_files/xray" ||
        ! cmp -s "$old_xray_init" "$target_files/openwrt/argus-xray"; then changed=1; fi
fi
if [ "$same_release" = 0 ] && [ "$changed" = 1 ] && [ "$no_restart$allow_xray" = 00 ]; then
    die 'Xray core, service, or ABI changed (or restart deferred); use --allow-xray-restart or --no-restart'
fi
if [ "$no_restart" = 0 ]; then
    if [ "$first" = 1 ] || [ "$was_manager" = 1 ]; then change_manager=1; fi
    if [ "$first" = 1 ] || { [ "$changed" = 1 ] && [ "$was_xray" = 1 ]; }; then change_xray=1; fi
fi

# Never adopt an unmarked (standalone or partially initialized) data tree or
# re-own it. A new tree is initialized under the service uid off to the side.
account_ids() (
    awk -F: '$1 == "argus" { g=$3; n++ } { gids[$3]++ }
        $1 != "argus" && $4 ~ /(^|,)argus(,|$)/ { extra=1 }
        END { if (n != 1 || g !~ /^[1-9][0-9]*$/ || gids[g] != 1 || extra) exit 1; print g }' "$root/etc/group" || exit 1
    awk -F: '$1 == "argus" { u=$3; g=$4; s=$7; n++ } { uids[$3]++ }
        END { if (n != 1 || u !~ /^[1-9][0-9]*$/ || uids[u] != 1 || s !~ /^\/(bin\/false|sbin\/nologin|usr\/sbin\/nologin)$/) exit 1; print u ":" g }' "$root/etc/passwd"
)
load_account() {
    ids=$(account_ids) || return 1
    gid=${ids%%
*}
    uid_gid=${ids#*
}
    uid=${uid_gid%:*}
    [ "${uid_gid#*:}" = "$gid" ]
}
account_exists() { grep -q '^argus:' "$root/etc/passwd"; }
as_argus() (
    executable=$(command -v "$1") || exit 1
    shift
    start-stop-daemon -S -p /var/run/argus-oneshot.pid -c argus:argus -x "$executable" -- "$@" 7<&- 8<&- 9<&-
)
check_state() {
    [ ! -L "$state" ] && [ -d "$state" ] && [ "$(stat -c '%u:%g:%a' "$state")" = "$uid:$gid:700" ] &&
        regular "$state/.supervised" && [ "$(stat -c '%u:%g:%a:%h' "$state/.supervised")" = "$uid:$gid:600:1" ] &&
        [ "$(as_argus head -c 15 "$state/.supervised")" = argus-xray-v1 ] &&
        [ ! -L "$state/runtime" ] && [ -d "$state/runtime" ] &&
        [ "$(stat -c '%u:%g:%a' "$state/runtime")" = "$uid:$gid:700" ]
}
trusted_file "$root/etc/passwd" && trusted_file "$root/etc/group" || die 'unsafe account database'
new_state=1
if exists "$state"; then
    load_account && check_state || die 'existing state is not a private initialized supervised root; refusing to modify it'
    new_state=0
else
    [ "$old" = - ] || die 'installed release has no supervised state root'
    if account_exists; then load_account || die 'unsafe existing argus account'; fi
fi
if [ "$same_release" = 1 ]; then
    compat exact_link || die 'installation links are incomplete; retry with --force'
    say "$target already installed"
    exit 0
fi
say "$old -> $target; restart manager=$change_manager Xray=$change_xray"
[ "$dry" = 0 ] || exit 0

if ! exists "$releases"; then mkdir -m 755 "$releases"; fi
work=$(mktemp -d "$base/.work.XXXXXXXX")
if [ -n "$source" ] && ! exists "$releases/$target"; then
    mkdir "$work/release"
    cp -R "$source/." "$work/release/"
    # Normalize even documentation permissions before the release is reachable.
    failed_modes=$(find "$work/release" \( -type d ! -exec chmod 755 {} \; -o -type f ! -exec chmod 644 {} \; \) -print)
    [ -z "$failed_modes" ] || die 'could not set permissions on the staged release'
    for item in argus xray argusctl install.sh install-local.sh openwrt/argus openwrt/argus-xray; do chmod 755 "$work/release/$item"; done
    (umask 022; printf '%s\n' "$channel" > "$work/release/CHANNEL"; printf '%s\n' "$target" > "$work/release/VERSION")
    mv -T "$work/release" "$releases/$target"
fi
release_abi "$target" >/dev/null || die 'invalid staged release'

if [ "$new_state" = 1 ]; then
    if ! account_exists; then
        if [ -z "$root" ]; then
            (
                set +u
                unset IPKG_INSTROOT
                . /lib/functions.sh
                if group_exists argus; then
                    group_id=$(awk -F: '$1=="argus" {print $3}' /etc/group)
                else
                    group_id=$(group_add_next argus)
                fi
                [ "$group_id" -gt 0 ] || exit 1
                user_add argus '' "$group_id" Argus /opt/argus /bin/false
            )
        else
        if ! grep -q '^argus:' "$root/etc/group"; then
            if command -v addgroup >/dev/null; then addgroup -S argus; else groupadd -r argus; fi
        fi
        if command -v adduser >/dev/null; then
            adduser -S -D -H -h /opt/argus -s /bin/false -G argus argus
        else
            useradd -r -M -d /opt/argus -g argus -s /bin/false argus
        fi
        fi
    fi
    load_account || die 'unable to establish dedicated non-root argus account'
    if ! exists "$root/opt"; then mkdir -m 755 "$root/opt"; fi
    check_dir "$root/opt"
    fresh_work=$(mktemp -d "$root/opt/.argus-init.XXXXXXXX")
    chown "$uid:$gid" "$fresh_work"
    as_argus env "ARGUS_WORKDIR=$fresh_work" "ARGUS_XRAY=$releases/$target/xray" "$releases/$target/argus" service-init
    ! exists "$state" || die 'state root appeared during initialization'
    mv -T "$fresh_work" "$state"
    fresh_work=
    check_state || die 'service-init did not establish a private supervised state root'
fi

copy_legacy() { cp -p "$1" "$work/legacy/$3"; }
verify_legacy() { cmp -s "$1" "$releases/legacy/$3"; }
if [ "$legacy_count" = 5 ]; then
    if ! exists "$releases/legacy"; then
        mkdir -m 755 "$work/legacy" "$work/legacy/openwrt"
        compat copy_legacy
        (umask 022; printf 'legacy\n' > "$work/legacy/VERSION"; printf 'legacy\n' > "$work/legacy/CHANNEL")
        mv -T "$work/legacy" "$releases/legacy"
    fi
    release_abi legacy >/dev/null && compat verify_legacy || die 'legacy snapshot does not match installed files'
    sync
    set_ref current legacy
fi
# Finish legacy conversion (including an interruption halfway through). Before
# switching releases, paths now all resolve to identical known legacy bytes.
if [ "$old" != - ]; then compat install_compat; fi

prior_manager=$was_manager prior_xray=$was_xray
if [ "$manager_pid" = failed ]; then prior_manager=2; fi
if [ "$xray_pid" = failed ]; then prior_xray=2; fi
printf '%s %s %s %s %s %s %s %s %s\n' "$old" "$old_previous" "$target" "$change_manager" "$change_xray" \
    "$prior_manager" "$prior_xray" "$old_pending" "$first" > "$work/journal"
mv -fT "$work/journal" "$journal"
sync
if [ "$change_manager$was_manager" = 11 ]; then stop_service argus || die 'could not stop manager'; fi
# Hold the storage lease across backup and publication until procd can start
# the new manager. Do not claim a consistent backup with a live writer.
snapshot=0
if [ "$first" = 0 ] && [ "$no_restart$was_manager" != 11 ]; then
    exec 8< "$state"
    wait_lock 8 || die 'Argus storage writer did not quiesce'
    snapshot=1
fi
if [ "$change_xray$was_xray" = 11 ]; then
    stop_service argus-xray || die 'could not stop Xray'
    exec 7< "$state/runtime/."
    wait_lock 7 || die 'Xray supervisor did not quiesce'
fi

backup_state() (
    if ! exists "$base/backups"; then mkdir -m 700 "$base/backups" || exit 1; fi
    [ "$(stat -c %a "$base/backups")" = 700 ] || exit 1
    # The pipe must be owned by the service user, not root.
    as_argus /bin/sh -c 'printf "%s\n" ./argus.sock ./runtime/xray.sock | tar -cf - -X /dev/stdin -C "$1" .' sh "$state" > "$work/state.tar" || exit 1
    # The work directory is private and the archive was opened by root, not by
    # the service user. Retain all backups for explicit operator recovery.
    save=$base/backups/$old.${work##*.}.tar
    ! exists "$save" && mv -T "$work/state.tar" "$save"
)
if [ "$snapshot" = 1 ]; then
    backup_state || die 'could not make private quiescent state backup'
elif [ "$first" = 0 ]; then
    say 'no quiescent state backup: --no-restart leaves the manager running'
fi

if [ "$first$no_restart" = 11 ]; then : > "$initial"; fi
set_ref current "$target"
compat install_compat
next_pending=0
if [ "$no_restart$changed" = 11 ] && { [ "$was_xray" = 1 ] || [ "$old_pending" = 1 ]; }; then next_pending=1; fi
set_pending "$next_pending"
sync
exec 7<&- 8<&-
if [ "$change_xray" = 1 ]; then start_service argus-xray || die 'Xray failed startup check'; fi
if [ "$change_manager" = 1 ]; then start_service argus || die 'manager failed startup check'; fi
if [ "$no_restart" = 0 ] && [ "$change_xray$was_xray" = 01 ]; then
    [ "$(service_pid argus-xray)" = "$xray_pid" ] || die 'Xray did not stay running at the original PID'
fi
if [ "$first$no_restart" = 10 ]; then
    for name in argus-xray argus; do service "$name" enable && service "$name" enabled || die "could not enable $name"; done
fi
if [ "$old" != "$target" ]; then set_ref previous "$old"; fi
sync
rm -f "$journal"
if [ "$no_restart" = 0 ]; then rm -f "$initial"; fi
sync
if [ "$no_restart" = 1 ]; then say 'services not restarted or enabled; running processes may still use the old release'; fi
say "installed $target"
