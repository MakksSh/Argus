# Argus — Linux alpha

Named SOCKS5 listeners with explicit nodes, one shared Xray process and no direct fallback. Run as an ordinary user on Linux with procfs, pidfd support and system CA certificates. Use a trusted directory not writable by other users. The binaries do not install services or change the firewall. All local users can reach a no-auth loopback proxy.

Status: `active` · Linux CLI alpha · Maintainer: [MakksSh](https://github.com/MakksSh). Operational and build instructions are below.

## Releases and OpenWrt

Read [release operations](docs/releases.md) before first publication. Only use the
installer after the maintainer has pinned both release keys and published the
selected channel. No build or router credentials are required on the device.

```sh
url=https://raw.githubusercontent.com/MakksSh/Argus/main/install.sh
curl -fsSL "$url" | sh                         # newest stable
curl -fsSL "$url" | sh -s -- --channel dev     # newest development prerelease
curl -fsSL "$url" | sh -s -- --version v0.1.0 # example exact tag
argusctl version
argusctl update --check
argusctl update --dry-run
argusctl update --no-restart
argusctl downgrade --previous                 # software, NOT route rollback
```

## Run from the extracted bundle

```sh
sha256sum -c SHA256SUMS
umask 077
export ARGUS_WORKDIR="$HOME/.local/state/argus"
./argus subscription import --file /path/to/subscription.snapshot
./argus nodes list
# Copy the complete ID from column one. Other columns: protocol, transport, security, name.
read -r NODE
./argus config generate --node "$NODE" --out "$ARGUS_WORKDIR/preview.json"
./argus config validate --file "$ARGUS_WORKDIR/preview.json"
```

Use a new preview filename each time. This is a standalone secret Xray JSON. Validation invokes `xray run -test -config` without starting traffic. To fetch instead of importing, use `./argus subscription fetch --url-file /private/provider.url` (owner-only regular file, HTTPS port 443, User-Agent `Argus/XrayManager/github.com/MakksSh/Argus`, no redirects, 4 MiB limit). No automatic refresh. Never publish the URL, source, state folder or exports. Use only a trusted provider. The catalog is replaced on a successful, even partial, import; zero valid entries preserve it. Review per-line errors. IDs ignore display names; credential or connection changes can require a new selection. Entries with the same computed ID count as skipped. VMess with omitted encryption and explicit `encryption=auto` now share an ID. Only supported link options are accepted; raw provider configs, unsupported masks, legacy XHTTP scMaxConcurrentPosts and unrecognized options are rejected.

LAN opt-in: pass both `--listen 192.168.10.1 --udp-address 192.168.10.1` with your own local RFC1918 address on generate and apply. This exposes an unauthenticated proxy to every client allowed by existing network policy. No firewall changes.

## Start real traffic only after selecting the node

```sh
./argus apply --node "$NODE" --port 2081
./argus status
./argus test
# point your client at socks5h://127.0.0.1:2081
./argus stop
```

Apply regenerates from the catalog, not the preview. It starts the sibling `xray` (override: `ARGUS_XRAY`), then checks verified HTTPS via SOCKS5h to https://api.ipify.org and UDP ASSOCIATE with an A query for example.com via 1.1.1.1:53. These third parties see the exit address. `latency` is combined check time, not ping. Both checks must pass within 15 seconds per connection. A blocked target or DNS interception can also fail the check. Override with `ARGUS_CHECK_URL` (HTTPS returning a plain IP), `ARGUS_CHECK_CA` (PEM path) and `ARGUS_CHECK_DNS` (IPv4:port); keep overrides consistent between commands. Listener 127.0.0.1 and separate `--udp-address 127.0.0.1` by default. Explicitly repeat non-default endpoint options with `--node`; bare `apply` reuses the saved endpoints.

`start` and `restart` use the last confirmed snapshot without the catalog. `rollback` switches to the preceding confirmed snapshot. Identical live apply skips restart; use `test` to check again. A switch interrupts connections. A failed candidate restores and rechecks the previously running configuration once; a failed first start leaves the port off. Check exit code and `status`, not just IP output (it may be from recovery). If recovery fails, check targets and use `start` after fixing the issue. `status` only reports pending recovery; `stop` cancels it. No reboot service, watchdog or guaranteed power-loss recovery. Stop before replacing binaries or removing state. Do not mix with other managers.

## Core and storage v1

`internal/core` owns the catalog, desired settings, selection and complete revisions. `internal/storage` journals file replacement. `internal/engine` controls one Linux process, validating and checking **all** listeners before confirmation. `cmd/argus` owns the workspace lock. Each standalone invocation or long-running manager acquires an exclusive nonblocking directory flock; never run two managers or edit state concurrently.

```sh
# On a fresh workspace after import, read two full IDs from nodes list.
read -r FIRST SECOND
./argus select --name west --port 2081 --node "$FIRST"
./argus select --name east --port 2082 --node "$SECOND"
./argus connections
# Replace N with the settings revision printed above, or omit --revision N.
./argus apply --revision N
./argus test
./argus connections
```

Names use 1–48 ASCII letters, digits, `_` or `-`. Without `--name` the slot is `default`. `select` changes only desired settings. `apply --node ...` selects and applies **all** desired connections, including previously failed choices. `--revision` guards the desired settings, not the import timestamp or process generation. Duplicate sockets and unavailable selections fail closed. `config generate` remains a single-node preview. `status` keeps the first sorted connection for CLI compatibility; `connections` shows desired and confirmed mappings. Automatic restoration and manual rollback affect the **entire** configuration, not the desired choices. Correct failed choices before applying again. `start` only uses confirmed state. The CLI imports into `default`. The web UI supports multiple named subscriptions and manual refresh; no scheduled refresh yet.

Private `ARGUS_WORKDIR` (0700, no symlinks, 0600 files):

- `config/argus.json`: desired connections and subscription metadata. `config/secrets.json`: URL saved only on successful HTTPS fetch; never serve these files. Web and persisted probe settings are reserved; probe overrides currently use environment variables.
- `data/catalog.json`: available nodes and still-referenced missing nodes. `data/state.json`: process lease, generation, last import summary, change outcome and exact confirmed/previous bytes for recovery. These four documents use version 1, document kind and a payload checksum (accidental damage detection, not encryption or authentication).
- `runtime/active.json` and `previous.json`: standalone Xray JSON, rematerialized from valid state on open. `pending.json` only during a switch. Per-process launch files are leases, not confirmation. Never point a service at a pending file.
- `backup/`: original migration files and a transient, versioned checksummed redo journal. The 32 MiB transaction limit applies to changed JSON in aggregate. The journal is synced before publishing target files by same-directory rename and directory sync. If publication is interrupted, reopen under lock to finish replay; do not assume an I/O error means rollback. Raw readers can see intermediate files. `status` replays storage but does not signal processes. A runtime interruption is recovered on the next runtime mutation or test. No guarantee of physical power-loss safety without device tests.

**Upgrade from CLI 369f4d1:** preserve the private root and back it up while quiescent. Use the same `ARGUS_WORKDIR` (do not change it to the binary directory). First `status` adopts the old top-level `catalog.json` and/or `runtime.json` and copies them into `backup/` without deleting the originals. Unknown formats fail closed. Do not mix versions: legacy files are frozen, not live mirrors. On corruption, preserve the entire directory; never delete the journal or use `pending.json` as a fallback. Recover a damaged manager state from a consistent external backup, not by splicing files. To downgrade, stop the new instance, restore the pre-upgrade directory and binaries together and verify before starting. Never use an old copy to signal a running process.

## Build and reproduce

## Pinned inputs

- Go toolchain: 1.27.5 (libXray v26.11.9 requires Go 1.27.3; the Xray-core dependency is pinned to the v26.11.9 source commit).
- libXray source tag: `v26.11.9`, commit `5a0f7d8d1c28b34afb5727b04b26a10f6dbac7e3`, Go module version `v1.261109.0`.
- Xray-core source tag: `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

Use Go 1.27.5, Node 26.12.1 and npm 12.2.2 (build host only), Git, Make, Bash, GNU tar/coreutils and gzip. Python 3 and OpenSSL are only needed for the loopback integration.

```sh
make ui  # npm ci from web/package-lock.json, vue-tsc, Vite; required before go build/test
(cd web && npm test)
go mod download && go mod verify
go test -count=1 ./... && go vet ./...
go test -race ./...  # native, CGO + C compiler
make package  # or XRAY_SRC=/path/to/pinned/Xray-core make package
(cd build && sha256sum -c SHA256SUMS)
python3 scripts/integration_web.py build/linux-amd64/argus
python3 scripts/integration_loopback.py --argus build/linux-amd64/argus --xray build/linux-amd64/xray
```

Optional: append `--legacy-argus /path/to/369f4d1/argus` to the integration command to adopt a running two-revision fixture, assert PID continuity, and test rollback. The suite also checks two concurrent listeners and failure of the second route.

Packages in build/ contain static Linux binaries and upstream notices. The integration uses two isolated VLESS exits with distinct synthetic HTTPS responses, a local TLS trust root, real DNS datagrams, a closed upstream and the production CLI. It does not establish provider reachability or NanoPi compatibility. Test on a separate port, not on live infrastructure.

## Runtime services (Linux alpha)

Standalone mode is still the default for an unmarked root. `daemon` serializes CLI
commands on `$ARGUS_WORKDIR/argus.sock`, holding the writer lock for its lifetime.
`daemon --supervised` additionally requires initialization. The second service,
`xray-service`, owns one foreground Xray and no application documents. Linux
requires procfs, pidfd, openat2, Unix peer credentials and sealed memfd support.
Both services run as **the same dedicated non-root UID**, not as a security
boundary between each other. Use a private, trusted, absolute root with no symlinks.

For a **fresh** lab root, use the same environment in three terminals as that UID:

```sh
export ARGUS_WORKDIR="$HOME/argus-lab"
export ARGUS_XRAY="$PWD/xray"
# First terminal (initialize once, then stay in foreground):
./argus service-init
./argus xray-service
# Second terminal:
./argus daemon --supervised
# Third terminal: normal CLI commands; no socket flag needed.
./argus status
```

`service-init` marks `.supervised` permanently. Before converting any existing
root, back it up privately and stop the standalone runtime with its own CLI.
Do not switch roots, delete the marker, run old binaries or mix writers.
With no confirmed file the supervisor stays idle until an explicit apply.
Otherwise each supervisor boot loads `runtime/active.json` **only**, without
provider access, metadata or online health checks. `stop` does not erase it;
use service disablement to keep it down across boots. An unexpected confirmed
child exit fails the supervisor for bounded procd respawn.

Both sockets are 0600. Use the same UID for normal operations. Root may call
the manager at an explicitly trusted service root. The CLI reads subscription
inputs locally. Neither service accepts a shell, executable or arbitrary file
path via RPC. Configure check targets in the manager environment. The manager
uses `runtime/xray.sock` for status, sync after redo, stop, stage, launch and
confirmation. Xray receives a sealed snapshot via `stdin:`. Losing the manager
mid-switch stops the unconfirmed child and restores active if previously running.
A completed redo can advance that file; manager startup and runtime commands
reconcile a running child's digest with the recovered confirmed bytes.

If a request loses its reply, inspect status before retrying. No automatic
standalone retry. For emergency maintenance stop **only the manager**, then
use `./argus --offline status` or `./argus --offline test` as the service UID.
Offline uses the same exclusive lock and still needs xray-service for runtime
operations. `config generate` and `config validate` are local-only maintenance
commands. The data plane can survive a missing catalog even when the manager
cannot open the store. Preserve the journal and backups for repair.

### OpenWrt templates (not automatically installed)

`openwrt/argus-xray` and `openwrt/argus` are rc.common scripts for procd.
They expect a pre-existing non-login `argus:argus` account, root-owned binaries
under `/usr/libexec/argus/`, and initialized `/opt/argus` owned by `argus:argus`
(mode 0700). These are **template paths**, not an upgrade of a prototype install.
Ensure the root is mounted and any explicit LAN address ready. Stage the two
scripts as root-owned executable files in `/etc/init.d/` only during an approved
cutover. Start the Xray service first, then the manager; stop in reverse order.
Do not give either account sudo, global ubus access or firewall privileges.
Test actual respawn, interface readiness, power recovery and service isolation
on the target before routing clients. The scripts do not install packages,
change routes or enable themselves.

Local validation (from source after building):

```sh
sh scripts/check_procd.sh
python3 scripts/integration_loopback.py --services \
  --argus build/linux-amd64/argus --xray build/linux-amd64/xray
```

The shell check inspects the declarations with a test harness, not a live
procd. The Linux integration uses real processes, HTTPS and UDP on loopback.

## Embedded admin panel and HTTP API

Run as the non-root service account with the same `ARGUS_WORKDIR` as the
manager. With the manager stopped, provision or replace the password **locally**.
Use one UTF-8 line (12–72 bytes) from a 0600 file or a password manager pipe:

```sh
./argus web-password < /path/to/private-password-file
./argus daemon  # use daemon --supervised for a service-init workspace
```

No default password. Without a hash the panel is disabled. A bcrypt hash (cost
12) goes in `config/secrets.json`; changing it requires the exclusive writer
lock. A restart revokes all in-memory sessions. `ARGUS_WEB=off` keeps only Unix
control. Default: `http://127.0.0.1:8090/`. Prefer SSH forwarding to that exact
numeric origin. To persist a different listener, stop the manager and run
`./argus web-listen 192.168.1.1:8090` as its service account, then start it.
`ARGUS_WEB` overrides the stored address. Only numeric loopback, RFC1918 and
IPv6 ULA addresses with a nonzero port are accepted, not wildcards or public IPs.
Choose an assigned IP and free port. Use the same command with `127.0.0.1:8090`
to revert. LAN mode is plaintext HTTP, including credentials and subscription
URLs. Restrict access to trusted clients; binding alone does not filter routed
traffic. Argus never changes the firewall or terminates TLS itself.

Optional HTTPS reverse proxy (disabled by default): with the manager stopped,
use the same service account and `ARGUS_WORKDIR` as above:

```sh
./argus web-proxy https://panel.example 192.168.1.2
# To remove the proxy allowance: ./argus web-proxy off
```

Start the manager again. This replaces `public_url` and `trusted_proxies` but
leaves `web_listen` intact. Use a single HTTPS domain (optional port, no path)
and exact space-separated proxy source IPs (private or loopback, not CIDRs).
Use the TCP peer seen by Argus, not the browser address or an entire NAT gateway.
Preserve the public Host and original Origin. The proxy must terminate TLS,
redirect HTTP to HTTPS and **overwrite** `X-Forwarded-Proto` with one `https`
value. Client-IP and forwarded-host headers are not trusted. Proxy sessions
use Secure cookies and cannot be used over direct HTTP. Direct numeric access
remains enabled; restrict it and the plaintext upstream link using network policy.
Disable proxy mode before reverting to a version without these settings.
Use a trusted workstation/browser: cookies are not port-isolated. Do not share
this host with untrusted local HTTP servers. Never share credentials in logs.

The embedded Vue 3 app uses same-origin JSON under `/api/v1`. The static sign-in
shell is public. POST `/login` with `password`, GET `/status` for a fresh `csrf`,
`revision` and `generation`. The session cookie is HttpOnly and SameSite Strict,
expires after eight hours, and is Secure on TLS. Mutations need JSON, exact
Origin and `X-CSRF-Token` plus both numeric counters (logout only needs CSRF).
Concurrent work may return 503; stale views return 409. Refresh before deciding
whether to retry. HTTP operations use the daemon's writer lock, never an
arbitrary executable or command supplied by the browser.

- GET `/nodes`, `/subscriptions`, `/inbounds`, `/revisions` for projected data;
  the last endpoint is a summary, not an audit history. Filtering is client-side.
- PUT `/subscriptions/{id}` with `url` (HTTPS) or `text` (file content), POST
  `/subscriptions/{id}/refresh` for remote sources, DELETE `/subscriptions/{id}`.
  HTTPS accepts `userAgent` (up to 256 printable ASCII bytes; blank resets to
  `Argus/XrayManager/github.com/MakksSh/Argus`). PUT with just `userAgent` plus counters updates the existing HTTPS
  source without sending its URL or fetching until the next refresh.
  PUT with a URL or text replaces the source type; the legacy CLI file import keeps a saved URL.
  Shared IDs survive removal of one provider. Removal cannot strand a desired,
  confirmed or previous route. Partial refresh preserves missing references.
- PUT `/routes/{name}` with `name,node,listen,relay,port`; DELETE the same path
  to remove a desired entry. Empty configurations cannot be applied; once a
  confirmed configuration exists, stop Xray before deleting the last desired
  route. Start still uses the confirmed snapshot; recreate and apply to replace it. Review changes before applying them to every listener.
- POST `/runtime/{apply|rollback|test|start|stop|restart}`; POST `/logout`.
  Check summaries are in memory. Refresh manually to see CLI activity.

The package includes the Vue runtime license. Node, npm, source maps and build
caches are not required on the device. Back up the entire private root before
upgrading: older binaries do not understand multi-source membership fields.
