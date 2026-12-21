# Release operations

## Maintainer bootstrap (once)

GitHub Actions must be enabled. An authorized publisher needs workflow write
access to push the workflow. Use a clean **develop** checkout as the owner with
`gh` logged into GitHub.com, Python 3, jq and OpenSSL 3. Use a private workstation,
not an Actions runner. Do not send key material over chat or paste it into Git.

```bash
bash scripts/setup-signing.sh
git diff -- install.sh
git add install.sh
git commit -m 'build: pin public release keys'
git push origin develop
```

The setup creates separate `argus-dev` and `argus-stable` GitHub environments,
restricts deployments to the respective branch (`develop`, `main`), and uploads
each Ed25519 PEM key to its environment's `ARGUS_SIGNING_KEY` secret via stdin.
It requires administrator access to create environments. It refuses to overwrite
pre-existing environments on initial setup. Back up the local keys under
`${XDG_CONFIG_HOME:-$HOME/.config}/argus-release` securely. On partial failure,
inspect policy first; rerun from the same directory with the original keys.
Review both public key pins before committing. Do not use repository-wide secrets
as a fallback. Protect both branches and require review for release scripts and
workflow changes. Restrict tag creation/deletion appropriately. Dev binaries run
as trusted system code; never install unreviewed forks. Rotation requires a trusted
out-of-band installer update. Do not accept unsigned assets on failure.

After the first successful prerelease, promote the tested code and pins to
`main` via the repository's review process. This installs the bootstrap script
and registers the manual workflow on the default branch. Pushing main alone does
not release. For stable: **Actions → Argus release → Run workflow → main**,
enter e.g. `0.1.0`. No `v` prefix. Do not reuse or move tags. Only advance stable
versions. Until a stable release exists the stable install command will fail;
use `--channel dev` explicitly. Build jobs have read access only. The publish
job signs in the appropriate environment and uses the ephemeral `GITHUB_TOKEN`
with contents write to publish. Workflow runs without configured keys must not
publish. Before key provisioning, dev builds run checks but skip publication;
manual stable builds reject missing pins. No job connects to a router.

Every develop push runs the checks. The current head publishes `dev-` plus the
first 12 lowercase commit hex digits; obsolete builds do not replace newer ones.
The newest ten workflow-created dev prereleases are retained; older ones and
their tags are deleted, not stable releases. Actions build artifacts are unsigned
intermediates, not an installation source. A release supplies two architecture
archives, `manifest.json`, `SHA256SUMS` and `SHA256SUMS.sig`. Signature covers
checksums for both archives and the manifest; both channel and tag are checked.
To verify externally, obtain the trusted public PEM independently, then run:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c SHA256SUMS
```

Run `bash scripts/ci.sh` on Linux amd64 as non-root with the toolchain in the
README plus jq and OpenSSL 3. It builds unsigned test artifacts. Use a clean
checkout; `XRAY_SRC` can point at an already verified pinned Xray repository.
`supervisor_abi` must be bumped before publishing any incompatible change to
supervisor IPC or startup semantics. This installer supports storage schema 1
only; do not lower or bypass version checks to force a downgrade.

## Router operation

Target OpenWrt with BusyBox ash, `mv -T`, `start-stop-daemon`, procd, ubus,
flock, jshn/jsonfilter, CA certificates, curl, tar/gzip, sha256sum and OpenSSL 3
CLI with Ed25519 support. Architecture: aarch64 or x86_64. Run as root.
The bootstrap trusts GitHub main over HTTPS. Prefer downloading and inspecting
or using a separately trusted copy for initial installation:

```sh
curl -fsSL https://raw.githubusercontent.com/MakksSh/Argus/main/install.sh -o /tmp/argus-install.sh
less /tmp/argus-install.sh
sh /tmp/argus-install.sh --channel dev --dry-run
sh /tmp/argus-install.sh --channel dev
argusctl passwd
```

`--check` verifies signed metadata only. `--dry-run` also downloads and checks
the package and local plan, without activating. `--version dev-0123456789ab` or
`--version v0.1.0` pins a single installation. Use one selector at a time.
`argusctl update` uses the installed channel, not a permanent version pin;
`--channel stable` or `--channel dev` switches it. `--force` reactivates the
same verified version, not a license to bypass trust or replace a tag.

First install initializes a dedicated unprivileged user, supervised state and
both boot services. No inbound firewall changes, default password, subscription
or traffic route. Use `argusctl web-listen IP:PORT` and `argusctl web-proxy`
as described for the offline CLI; these wrappers briefly stop the manager.
A pre-existing supervised flat install is adopted as `legacy`. Partial or
standalone layouts are rejected. Keep `/opt/argus` private; no automatic
restoration of archived credentials or data. Before upgrading keep a separate
secure backup. Successful manager updates retain Xray. A different core, init
script or supervisor ABI requires `--allow-xray-restart` for immediate activation
(interrupts traffic) or `--no-restart` to stage the change without restarting
or enabling services. After a staged first install, rerun normally to activate
and enable both services. On existing installs staged binaries take effect on
restart or reboot. When
staging over a live writer there is no consistent automatic data backup. For a
deferred core change rerun with the same tag and `--allow-xray-restart`.

On normal updates the quiescent state backup is stored in the private
`/usr/libexec/argus/backups` directory. Release directories and backups are
retained locally; monitor disk usage. `current` selects files on disk, not
necessarily the running version. Check the UI for the running manager version.
A failed activation attempts to restore the previous programs and services.
After interruption rerun the installer for recovery. `argusctl downgrade
--previous` selects the preceding local release offline (same core gate).
A rollback to the old flat wrapper also reverts its commands; bootstrap again
for subsequent updates. `argusctl rollback` changes routes, not software.
