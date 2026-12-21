#!/bin/sh
# Hermetic lifecycle tests. Only fixed system constants are rewritten in the
# disposable copy; release publication, locks and shell control flow are real.
set -eu
umask 077
cd "$(dirname "$0")/.."
installer=$PWD/scripts/install-local.sh
[ -f "$installer" ] || { echo 'FAIL: local installation entry point is missing' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/argus-install-test.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
export TEST_WORK=$work
mkdir "$work/bin"
export TEST_PATH="$work/bin:$PATH"
sed 's/^root=$/root=${TEST_ROOT:?}/;s/^owner=0$/owner=$(id -u)/;s|^PATH=.*|PATH=$TEST_PATH|' \
    "$installer" > "$work/body.sh"
# BusyBox standalone ash can otherwise prefer built-in applets over PATH mocks.
cat > "$work/install-local.sh" <<'EOF'
stat() { "$TEST_WORK/bin/stat" "$@"; }
chown() { "$TEST_WORK/bin/chown" "$@"; }
addgroup() { "$TEST_WORK/bin/addgroup" "$@"; }
adduser() { "$TEST_WORK/bin/adduser" "$@"; }
sync() { "$TEST_WORK/bin/sync" "$@"; }
EOF
sed 's@start-stop-daemon -S@"$TEST_WORK/bin/start-stop-daemon" -S@' "$work/body.sh" >> "$work/install-local.sh"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_equal() { [ "$1" = "$2" ] || fail "expected '$2', got '$1'"; }
run() { "${TEST_SHELL:-sh}" "$work/install-local.sh" "$@"; }
reject() {
    diagnostic=$1; shift
    if run "$@" > "$work/out" 2>&1; then fail "unexpected success: $*"; fi
    grep -F "$diagnostic" "$work/out" >/dev/null || { more "$work/out"; fail "missing diagnostic: $diagnostic"; }
}

# jshn's shell interface over Python's JSON parser; the service API is mocked
# separately below. Numeric strings must not be reported as JSON integers.
cat > "$work/jshn.sh" <<'EOF'
json_load() { mock_json=$1; mock_key=; }
json_select() {
    candidate=$mock_key/$1
    mock_value "$candidate" >/dev/null || return 1
    mock_key=$candidate
}
mock_value() {
    python3 -c 'import json, os, sys
try:
    value = json.loads(sys.argv[1]); keys = sys.argv[2].split("/")[1:]
    for key in keys: value = value[key]
except (ValueError, KeyError, TypeError): sys.exit(1)
kind = {bool: "boolean", int: "int", float: "double", str: "string", dict: "object"}[type(value)]
print(kind if sys.argv[3] else (int(value) if type(value) is bool else value))' "$mock_json" "$1" "${2:-}"
}
json_get_var() { value=$(mock_value "$mock_key/$2") || return 1; export "$1=$value"; }
json_get_type() { value=$(mock_value "$mock_key/$2" type) || return 1; export "$1=$value"; }
EOF
cat > "$work/bin/mock" <<'EOF'
#!/bin/sh
set -eu
r=$TEST_ROOT
cmd=${0##*/}
log() { printf '%s\n' "$*" >> "$r/log"; }
case $cmd in
  ubus)
    case $4 in *argus-xray*) name=argus-xray;; *) name=argus;; esac
    if [ -f "$r/$name.failed" ]; then
        printf '{"%s":{"instances":{"main":{"running":false}}}}\n' "$name"
    elif [ -f "$r/$name.pid" ]; then
        printf '{"%s":{"instances":{"main":{"running":true,"pid":%s}}}}\n' "$name" "$(cat "$r/$name.pid")"
    else
        printf '{}\n'
    fi ;;
  addgroup)
    log addgroup
    printf 'argus:x:4242:\n' >> "$r/etc/group" ;;
  adduser)
    log adduser
    printf 'argus:x:4242:4242::/opt/argus:/bin/false\n' >> "$r/etc/passwd" ;;
  start-stop-daemon)
    [ "$1 $2 $3 $4 $5 $6" = '-S -p /var/run/argus-oneshot.pid -c argus:argus -x' ] || exit 99
    exe=$7; shift 8
    MOCK_SERVICE_UID=4242 exec "$exe" "$@" ;;
  stat)
    # Model ownership by the dedicated UID only inside the private state tree.
    case "$*" in
        *"$r/opt/"*)
            mode=$(/usr/bin/stat -c %a "$3")
            case "$2" in
                '%u:%g:%a') printf '4242:4242:%s\n' "$mode" ;;
                '%u:%g:%a:%h') printf '4242:4242:%s:%s\n' "$mode" "$(/usr/bin/stat -c %h "$3")" ;;
                *) exec /usr/bin/stat "$@" ;;
            esac ;;
        *) exec /usr/bin/stat "$@" ;;
    esac ;;
  chown)
    [ "$1" = 4242:4242 ] && [ -d "$2" ] ;;
  tar)
    [ "${MOCK_SERVICE_UID:-}" = 4242 ] || exit 99
    if flock -sn "$r/opt/argus" true; then exit 99; fi
    exec /usr/bin/tar "$@" ;;
  sync) : ;; # Tests process interruption, not filesystem hardware persistence.
  *) exit 99 ;;
esac
EOF
chmod +x "$work/bin/mock"
for cmd in ubus addgroup adduser start-stop-daemon stat chown tar sync; do ln -s mock "$work/bin/$cmd"; done

bundle() {
    dir=$work/$1
    mkdir -p "$dir/openwrt"
    cat > "$dir/argus" <<'EOF'
#!/bin/sh
set -eu
case $1 in
    service-init)
        [ "${MOCK_SERVICE_UID:-}" = 4242 ] || exit 99
        printf 'service-init\n' >> "$TEST_ROOT/log"
        mkdir -m 700 "$ARGUS_WORKDIR/config" "$ARGUS_WORKDIR/runtime" "$ARGUS_WORKDIR/backup" "$ARGUS_WORKDIR/data"
        umask 077
        printf 'synthetic secret\n' > "$ARGUS_WORKDIR/config/secrets.json"
        printf 'argus-xray-v1\n' > "$ARGUS_WORKDIR/.supervised" ;;
    status) [ -f "$TEST_ROOT/argus.pid" ] ;;
    *) exit 99 ;;
esac
EOF
    printf '# version %s\n' "$1" >> "$dir/argus"
    printf '#!/bin/sh\n# core %s\n' "$2" > "$dir/xray"
    for item in argusctl install.sh install-local.sh; do printf '#!/bin/sh\n' > "$dir/$item"; done
    for name in argus argus-xray; do
        cat > "$dir/openwrt/$name" <<'EOF'
#!/bin/sh
set -eu
r=$TEST_ROOT
name=${0##*/}
case $1 in
    start|stop|enable|disable) printf '%s %s\n' "$name" "$1" >> "$r/log" ;;
esac
case $1 in
    start)
        version=$(cat "$r/usr/libexec/argus/current/VERSION")
        if [ -f "$r/broken" ] && [ "$(cat "$r/broken")" = "$name:$version" ]; then touch "$r/$name.failed"; exit 1; fi
        if [ -f "$r/fail-start" ] && [ "$(cat "$r/fail-start")" = "$name:$version" ]; then exit 1; fi
        if [ -f "$r/interrupt" ] && [ "$(cat "$r/interrupt")" = "$name:$version" ]; then kill -KILL "$PPID"; exit 1; fi
        seq=$(cat "$r/seq"); seq=$((seq + 1)); printf '%s\n' "$seq" > "$r/seq"
        printf '%s\n' "$seq" > "$r/$name.pid"
        if [ "$name" = argus-xray ]; then
            python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$r/opt/argus/runtime/xray.sock"
        else
            python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$r/opt/argus/argus.sock"
        fi ;;
    stop)
        rm -f "$r/$name.pid" "$r/$name.failed"
        if [ "$name" = argus-xray ]; then rm -f "$r/opt/argus/runtime/xray.sock"; else rm -f "$r/opt/argus/argus.sock"; fi ;;
    enable) touch "$r/$name.enabled" ;;
    enabled) [ -f "$r/$name.enabled" ] ;;
    disable) rm -f "$r/$name.enabled" ;;
    *) exit 99 ;;
esac
EOF
    done
    printf '{\n  "storage_version": 1, "min_storage_version": 1, "supervisor_abi": %s\n}\n' "${3:-1}" > "$dir/manifest.json"
    printf 'docs\n' > "$dir/README.md"
    chmod +x "$dir/argus" "$dir/xray" "$dir/argusctl" "$dir/openwrt/argus" "$dir/openwrt/argus-xray"
    (cd "$dir" && sha256sum argus xray argusctl install.sh install-local.sh openwrt/argus openwrt/argus-xray manifest.json README.md > SHA256SUMS)
}
new_root() {
    export TEST_ROOT="$work/$1"
    mkdir -p "$TEST_ROOT/usr/libexec" "$TEST_ROOT/usr/bin" "$TEST_ROOT/usr/share/libubox" \
        "$TEST_ROOT/etc/init.d" "$TEST_ROOT/etc/rc.d" "$TEST_ROOT/opt"
    cp "$work/jshn.sh" "$TEST_ROOT/usr/share/libubox/jshn.sh"
    : > "$TEST_ROOT/etc/passwd"; : > "$TEST_ROOT/etc/group"; : > "$TEST_ROOT/log"
    printf '1000\n' > "$TEST_ROOT/seq"
    base=$TEST_ROOT/usr/libexec/argus
}
version() { cat "$base/current/VERSION"; }
previous() { cat "$base/previous/VERSION"; }

bundle a one
new_root fresh
run "$work/a" v1.2.3 stable --dry-run
[ ! -e "$base" ] && [ ! -e "$TEST_ROOT/opt/argus" ] && [ ! -s "$TEST_ROOT/log" ] || fail 'dry run mutated the root'
run "$work/a" v1.2.3 stable
expect_equal "$(version)" v1.2.3
expect_equal "$(cat "$base/current/CHANNEL")" stable
expect_equal "$(readlink "$base/argus")" current/argus
expect_equal "$(readlink "$base/xray")" current/xray
cmp "$TEST_ROOT/usr/bin/argusctl" "$work/a/argusctl"
cmp "$TEST_ROOT/etc/init.d/argus" "$work/a/openwrt/argus"
expect_equal "$(cat "$TEST_ROOT/log")" 'addgroup
adduser
service-init
argus-xray start
argus start
argus-xray enable
argus enable'
[ -f "$TEST_ROOT/argus.enabled" ] && [ -f "$TEST_ROOT/argus-xray.enabled" ]
printf 'PASS: fresh installation and dry run\n'

bundle b one
bundle c two
bundle d two 2
bundle e two
xray_pid=$(cat "$TEST_ROOT/argus-xray.pid")
old_manager=$(cat "$TEST_ROOT/argus.pid")
state=$TEST_ROOT/opt/argus
printf 'kept on upgrade\n' > "$state/config/secrets.json"
: > "$TEST_ROOT/log"
run "$work/b" v1.2.4 stable
expect_equal "$(version):$(previous)" v1.2.4:v1.2.3
expect_equal "$(cat "$TEST_ROOT/log")" 'argus stop
argus start'
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$xray_pid"
[ "$(cat "$TEST_ROOT/argus.pid")" != "$old_manager" ] || fail 'manager PID did not change'
set -- "$base"/backups/v1.2.3.*
[ "$#" = 1 ] && [ -f "$1" ] || fail 'missing backup'
expect_equal "$(stat -c %a "$base/backups"):$(stat -c %a "$1")" 700:600
expect_equal "$(tar -xOf "$1" ./config/secrets.json)" 'kept on upgrade'
if tar -tf "$1" | grep -q '\.sock$'; then fail 'backup contained a socket'; fi
expect_equal "$(cat "$state/config/secrets.json")" 'kept on upgrade'
: > "$TEST_ROOT/log"
run "$work/b" v1.2.4 stable
[ ! -s "$TEST_ROOT/log" ] || fail 'idempotent install touched services'
run "$work/b" v1.2.4 stable --force
expect_equal "$(cat "$TEST_ROOT/log")" 'argus stop
argus start'
printf 'PASS: manager-only activation, backup and idempotency\n'

: > "$TEST_ROOT/log"
reject 'Xray core' "$work/c" dev-abcdef123456 dev
expect_equal "$(version):$(previous)" v1.2.4:v1.2.3
[ ! -s "$TEST_ROOT/log" ] || fail 'rejected core change touched services'
run "$work/c" dev-abcdef123456 dev --no-restart
expect_equal "$(version):$(previous)" dev-abcdef123456:v1.2.4
expect_equal "$(cat "$base/current/CHANNEL")" dev
[ ! -s "$TEST_ROOT/log" ] || fail '--no-restart touched services'
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$xray_pid"
reject 'restart deferred' "$work/e" v1.2.8 stable
reject 'restart deferred' --previous
run "$work/e" v1.2.8 stable --allow-xray-restart
expect_equal "$(cat "$TEST_ROOT/log")" 'argus stop
argus-xray stop
argus-xray start
argus start'
[ "$(cat "$TEST_ROOT/argus-xray.pid")" != "$xray_pid" ] || fail 'Xray PID did not change'
: > "$TEST_ROOT/log"
reject 'ABI changed' "$work/d" v1.2.5 stable
[ ! -s "$TEST_ROOT/log" ] || fail 'ABI rejection touched services'
run --previous
expect_equal "$(version):$(previous)" dev-abcdef123456:v1.2.8
printf 'PASS: core and ABI gates, deferred activation and offline rollback\n'

: > "$TEST_ROOT/log"
xray_pid=$(cat "$TEST_ROOT/argus-xray.pid")
printf 'argus:v1.2.8\n' > "$TEST_ROOT/fail-start"
reject 'manager failed startup check' --previous
expect_equal "$(version):$(previous)" dev-abcdef123456:v1.2.8
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$xray_pid"
[ -f "$TEST_ROOT/argus.pid" ] && [ ! -e "$base/.transaction" ] || fail 'normal failure did not restore manager'
rm "$TEST_ROOT/fail-start"
expect_equal "$(cat "$state/config/secrets.json")" 'kept on upgrade'
printf 'argus:v1.2.8\n' > "$TEST_ROOT/interrupt"
if run --previous > "$work/out" 2>&1; then fail 'unexpected success after interruption'; fi
[ -f "$base/.transaction" ] && [ ! -f "$TEST_ROOT/argus.pid" ] || fail 'injection missed publication boundary'
expect_equal "$(version)" v1.2.8
rm "$TEST_ROOT/interrupt"
reject 'unfinished activation' --previous --dry-run
# A subsequent invalid bundle still recovers A before validating that bundle.
reject 'invalid bundle' "$work/missing" v1.2.9 stable
expect_equal "$(version):$(previous)" dev-abcdef123456:v1.2.8
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$xray_pid"
[ -f "$TEST_ROOT/argus.pid" ] && [ ! -e "$base/.transaction" ] || fail 'retry did not recover interrupted install'
printf 'PASS: startup failure and SIGKILL rollback preserve Xray\n'

: > "$TEST_ROOT/log"
(exec 6< "$base"; flock -n 6; reject 'holds the lock' --previous)
reject 'different contents' "$work/c" v1.2.8 stable --force
reject 'invalid version' "$work/a" v01.2.3 stable
bundle bad two '"1"'
reject 'invalid supervisor ABI' "$work/bad" v1.2.9 stable
ln -s "$work/a" "$work/symlink-bundle"
reject 'uses a symlink' "$work/symlink-bundle" v1.2.9 stable
unlink "$base/previous"
ln -s "$work/a" "$base/previous"
reject 'unsafe current or previous' --previous
[ ! -s "$TEST_ROOT/log" ] || fail 'rejected operations touched services'
printf 'PASS: lock contention, tag collisions and malformed input\n'

new_root legacy
mkdir -m 755 "$base"
cp -p "$work/a/argus" "$work/a/xray" "$base/"
cp -p "$work/a/argusctl" "$TEST_ROOT/usr/bin/"
cp -p "$work/a/openwrt/argus" "$work/a/openwrt/argus-xray" "$TEST_ROOT/etc/init.d/"
printf 'argus:x:4242:4242::/opt/argus:/bin/false\n' >> "$TEST_ROOT/etc/passwd"
printf 'argus:x:4242:\n' >> "$TEST_ROOT/etc/group"
mkdir -m 700 "$TEST_ROOT/opt/argus"
MOCK_SERVICE_UID=4242 ARGUS_WORKDIR=$TEST_ROOT/opt/argus "$work/a/argus" service-init
: > "$TEST_ROOT/log"
printf '1234\n' > "$TEST_ROOT/argus.pid"
printf '1235\n' > "$TEST_ROOT/argus-xray.pid"
run "$work/b" v1.2.4 stable
expect_equal "$(version):$(previous)" v1.2.4:legacy
cmp "$base/previous/argus" "$work/a/argus"
cmp "$base/previous/openwrt/argus" "$work/a/openwrt/argus"
run --previous
expect_equal "$(version):$(previous)" legacy:v1.2.4
expect_equal "$(cat "$TEST_ROOT/log")" 'argus stop
argus start
argus stop
argus start'
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" 1235
expect_equal "$(cat "$TEST_ROOT/opt/argus/config/secrets.json")" 'synthetic secret'
printf 'PASS: legacy adoption does not reinitialize state or restart Xray\n'

new_root unsafe-state
mkdir -m 700 "$TEST_ROOT/opt/argus"
printf 'my data\n' > "$TEST_ROOT/opt/argus/catalog.json"
reject 'refusing to modify it' "$work/a" v1.2.3 stable
expect_equal "$(cat "$TEST_ROOT/opt/argus/catalog.json")" 'my data'
[ ! -s "$TEST_ROOT/log" ] || fail 'unmarked state triggered account or service changes'
rmdir "$TEST_ROOT/usr/bin"
ln -s "$work/a" "$TEST_ROOT/usr/bin"
reject 'unsafe directory' "$work/a" v1.2.3 stable
printf 'PASS: state and system symlink guards\n'

new_root first-failure
printf 'argus:v1.2.3\n' > "$TEST_ROOT/fail-start"
reject 'manager failed startup check' "$work/a" v1.2.3 stable
[ ! -L "$base/current" ] && [ ! -L "$base/argus" ] && [ ! -L "$TEST_ROOT/etc/init.d/argus" ] || fail 'fresh rollback left active links'
[ ! -e "$TEST_ROOT/argus-xray.pid" ] && [ ! -e "$base/.transaction" ] || fail 'fresh rollback left Xray or journal'
[ -f "$TEST_ROOT/opt/argus/.supervised" ] || fail 'fresh rollback erased initialized state'
rm "$TEST_ROOT/fail-start"
: > "$TEST_ROOT/log"
run "$work/a" v1.2.3 stable --no-restart
expect_equal "$(version)" v1.2.3
[ ! -s "$TEST_ROOT/log" ] || fail 'retry restarted services or reinitialized state'
[ ! -e "$TEST_ROOT/argus.enabled" ] && [ ! -e "$TEST_ROOT/argus-xray.enabled" ]
printf 'PASS: failed fresh activation rolls back; retry stages without touching services\n'

run "$work/a" v1.2.3 stable
[ -f "$TEST_ROOT/argus.enabled" ] && [ -f "$TEST_ROOT/argus-xray.enabled" ] || fail 'staged first installation was not activated'
[ -f "$TEST_ROOT/argus.pid" ] && [ -f "$TEST_ROOT/argus-xray.pid" ] || fail 'missing startup'
printf 'PASS: staged first install activates on normal retry\n'
run "$work/b" v1.2.4 stable
old_core=$(cat "$TEST_ROOT/argus-xray.pid")
touch "$TEST_ROOT/argus.failed"
run --previous
expect_equal "$(version)" v1.2.3
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$old_core"
[ ! -f "$TEST_ROOT/argus.failed" ] && [ -f "$TEST_ROOT/argus.pid" ] || fail 'manager recovery failed'
printf 'PASS: offline downgrade recovers a registered failing manager\n'

run "$work/b" v1.2.4 stable
touch "$TEST_ROOT/argus.failed"
printf 'argus:v1.2.4\n' > "$TEST_ROOT/broken"
printf 'argus:v1.2.3\n' > "$TEST_ROOT/fail-start"
reject 'manager failed startup check' --previous
[ ! -e "$base/.transaction" ] || fail 'pre-existing crash loop blocks future recovery'
expect_equal "$(version):$(previous)" v1.2.4:v1.2.3
rm "$TEST_ROOT/fail-start"
run --previous
expect_equal "$(version)" v1.2.3
expect_equal "$(cat "$TEST_ROOT/argus-xray.pid")" "$old_core"
printf 'PASS: failed downgrade to unhealthy baseline can be retried\n'
