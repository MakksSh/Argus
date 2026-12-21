#!/bin/sh
# Validate the rc.common declarations without modifying a running system.
set -eu
cd "$(dirname "$0")/.."
check() (
    procd_open_instance() { printf 'open %s\n' "$*"; }
    procd_set_param() { printf '%s\n' "$*"; }
    procd_close_instance() { printf 'close\n'; }
    . "./openwrt/$1"
    test "$USE_PROCD:$START:$STOP" = "1:$2:$3"
    actual=$(start_service)
    expected="open main
command /usr/libexec/argus/argus $4
env ARGUS_WORKDIR=/opt/argus ARGUS_XRAY=/usr/libexec/argus/xray
user argus
group argus
respawn 3600 5 5
term_timeout 20
close"
    test "$actual" = "$expected"
)
check argus-xray 95 11 xray-service
check argus 96 10 'daemon --supervised'
printf 'PASS: both procd declarations\n'
