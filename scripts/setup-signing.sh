#!/usr/bin/env bash
# One-time bootstrap in the owner's trusted, clean develop checkout; never run in CI.
set -euo pipefail
set +x
umask 077
cd "$(dirname "$0")/.."
repo=MakksSh/Argus
[[ $(git branch --show-current) == develop && -z $(git status --porcelain) ]] || { echo 'Use a clean develop checkout.' >&2; exit 1; }
[[ $(gh api "repos/$repo" --jq .permissions.admin) == true ]] || { echo 'Repository admin gh login required.' >&2; exit 1; }
[[ $(grep -c '^    .*_key=UNCONFIGURED$' install.sh) == 2 ]] || { echo 'Already configured; refusing rotation.' >&2; exit 1; }
keys=${XDG_CONFIG_HOME:-$HOME/.config}/argus-release
mkdir -p "$(dirname "$keys")"
if ! mkdir -m 700 "$keys"; then
    [[ -d $keys && ! -L $keys && -O $keys && -f $keys/setup-incomplete ]] || exit 1
    chmod 700 "$keys"
fi
touch "$keys/setup-incomplete"
for channel in stable dev; do
    environment=argus-$channel
    branch=main; if [[ $channel == dev ]]; then branch=develop; fi
    api=repos/$repo/environments/$environment
    if [[ ! -s $keys/$channel.pem ]]; then
        if gh api "$api" --silent 2>/dev/null; then echo "Refusing to replace existing $environment" >&2; exit 1; fi
        openssl genpkey -algorithm ED25519 -out "$keys/$channel.pem"
    fi
    if ! gh api "$api" --silent 2>/dev/null; then
        gh api --method PUT "$api" --silent --input - <<'JSON'
{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
JSON
    fi
    gh api "$api" | jq -e '.deployment_branch_policy.custom_branch_policies == true' >/dev/null
    policies=$(gh api "$api/deployment-branch-policies")
    if [[ $(jq .total_count <<< "$policies") == 0 ]]; then
        gh api --method POST "$api/deployment-branch-policies" -f name="$branch" -f type=branch --silent
    fi
    gh api "$api/deployment-branch-policies" | jq -e --arg b "$branch" '.total_count==1 and .branch_policies[0].name==$b and .branch_policies[0].type=="branch"' >/dev/null
    gh secret set ARGUS_SIGNING_KEY -R "$repo" --env "$environment" < "$keys/$channel.pem"
    gh api "$api/secrets/ARGUS_SIGNING_KEY" --jq .name | grep -qx ARGUS_SIGNING_KEY
    openssl pkey -in "$keys/$channel.pem" -pubout -outform DER | openssl base64 -A > "$keys/$channel.pub"
done
python3 - "$keys" <<'PY'
import pathlib, sys
p = pathlib.Path('install.sh')
s = p.read_text()
for channel in ('stable', 'dev'):
    public = (pathlib.Path(sys.argv[1]) / (channel+'.pub')).read_text().strip()
    assert len(public)==60 and public.startswith('MCowBQYDK2VwAyEA')
    s = s.replace(channel+'_key=UNCONFIGURED', channel+'_key='+public)
p.write_text(s)
PY
rm "$keys/setup-incomplete"
echo "Back up $keys securely. Review and commit ONLY install.sh; push develop, then promote the same pins to main."
