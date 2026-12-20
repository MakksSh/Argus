# Argus CLI — Linux alpha

One explicit node, one local SOCKS5 listener, no direct fallback. Run as an ordinary user on Linux with procfs, pidfd support and system CA certificates. Use a trusted directory not writable by other users. No system service or firewall changes. All local users can reach a no-auth loopback proxy.

Status: `active` · Linux CLI alpha · Maintainer: [MakksSh](https://github.com/MakksSh). Operational and build instructions are below.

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

Use a new preview filename each time. This is a standalone secret Xray JSON. Validation invokes `xray run -test -config` without starting traffic. To fetch instead of importing, use `./argus subscription fetch --url-file /private/provider.url` (owner-only regular file, HTTPS port 443, User-Agent Argus, no redirects, 4 MiB limit). No automatic refresh. Never publish the URL, source, state folder or exports. Use only a trusted provider. The catalog is replaced on a successful, even partial, import; zero valid entries preserve it. Review per-line errors. IDs ignore display names; credential or connection changes can require a new selection. Entries with the same computed ID count as skipped. This is not semantic deduplication: VMess with omitted encryption and explicit `encryption=auto` currently produce distinct IDs. Only supported link options are accepted; raw provider configs, unsupported masks, legacy XHTTP scMaxConcurrentPosts and unrecognized options are rejected.

LAN opt-in: pass both `--listen 192.168.10.1 --udp-address 192.168.10.1` with your own local RFC1918 address on generate and apply. This exposes an unauthenticated proxy to every client allowed by existing network policy. No firewall changes.

## Start real traffic only after selecting the node

```sh
./argus apply --node "$NODE" --port 2081
./argus status
./argus test
# point your client at socks5h://127.0.0.1:2081
./argus stop
```

Apply regenerates from the catalog, not the preview. It starts the sibling `xray` (override: `ARGUS_XRAY`), then checks verified HTTPS via SOCKS5h to https://api.ipify.org and UDP ASSOCIATE with an A query for example.com via 1.1.1.1:53. These third parties see the exit address. `latency` is combined check time, not ping. Both checks must pass within 15 seconds. A blocked target or DNS interception can also fail the check. Override with `ARGUS_CHECK_URL` (HTTPS returning a plain IP), `ARGUS_CHECK_CA` (PEM path) and `ARGUS_CHECK_DNS` (IPv4:port); keep overrides consistent between commands. Listener 127.0.0.1 and separate `--udp-address 127.0.0.1` by default. Explicitly repeat any non-default port and relay on each apply.

`start` and `restart` use the last confirmed snapshot without the catalog. `rollback` switches to the preceding confirmed snapshot. Identical live apply skips restart; use `test` to check again. A switch interrupts connections. A failed candidate restores and rechecks the previously running configuration once; a failed first start leaves the port off. Check exit code and `status`, not just IP output (it may be from recovery). If recovery fails, check targets and use `start` after fixing the issue. `status` only reports pending recovery; `stop` cancels it. No reboot service, watchdog or guaranteed power-loss recovery. Stop before replacing binaries or removing state. Do not mix with other managers.

## Build and reproduce

## Pinned inputs

- Go toolchain: 1.27.5 (libXray v26.11.9 requires Go 1.27.3; the Xray-core dependency is pinned to the v26.11.9 source commit).
- libXray source tag: `v26.11.9`, commit `5a0f7d8d1c28b34afb5727b04b26a10f6dbac7e3`, Go module version `v1.261109.0`.
- Xray-core source tag: `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

Use Go 1.27.5, Git, Make, Bash, GNU tar/coreutils and gzip. Python 3 and OpenSSL are only needed for the loopback integration.

```sh
go mod download && go mod verify
go test -count=1 ./... && go vet ./...
go test -race ./...  # native, CGO + C compiler
make package  # or XRAY_SRC=/path/to/pinned/Xray-core make package
(cd build && sha256sum -c SHA256SUMS)
python3 scripts/integration_loopback.py --argus build/linux-amd64/argus --xray build/linux-amd64/xray
```

Packages in build/ contain static Linux binaries and upstream notices. The integration uses two isolated VLESS exits with distinct synthetic HTTPS responses, a local TLS trust root, real DNS datagrams, a closed upstream and the production CLI. It does not establish provider reachability or NanoPi compatibility. Test on a separate port, not on live infrastructure.
