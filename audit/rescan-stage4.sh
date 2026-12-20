#!/usr/bin/env bash
# Run in Git Bash from repository root, AFTER the fix commit.
# Uses committed nodegoat sources only: no .env, private TLS key, or baseline evidence.
set -euo pipefail
repo="$(pwd)"
[[ -d nodegoat && -d audit/before ]] || { echo "Run from repository root"; exit 1; }
snapshot="$(mktemp -d)"
trap 'rm -rf "$snapshot"' EXIT
git archive HEAD nodegoat | tar -xf - -C "$snapshot"
mkdir -p audit/after/{sast,sca,secrets}
if [[ -e "$snapshot/nodegoat/.env" || -d "$snapshot/nodegoat/artifacts/local-tls" || -e "$snapshot/nodegoat/artifacts/cert/server.key" ]]; then
    echo "STOP: committed snapshot contains a private configuration or old key."
    exit 1
fi
src="$(cd "$snapshot/nodegoat" && pwd -W)"
out="$(cd audit/after/secrets && pwd -W)"
export MSYS_NO_PATHCONV=1
# Match baseline versions. If your stage 2 rules/config differed, use that same config here.
docker run --rm -v "$src:/src:ro" semgrep/semgrep:1.189.0 semgrep scan --config auto --json /src \
    > audit/after/sast/semgrep.json 2> audit/after/sast/semgrep.log
printf '1.189.0\n' > audit/after/sast/version.txt
set +e
(cd "$snapshot/nodegoat" && npm audit --json) > audit/after/sca/npm-audit.json 2> audit/after/sca/npm-audit.log
sca_status=$?
docker run --rm -v "$src:/src:ro" -v "$out:/out" zricethezav/gitleaks:v8.30.1 detect \
    --no-git --source /src --redact --report-format json --report-path /out/gitleaks.json \
    > audit/after/secrets/gitleaks.log 2>&1
secrets_status=$?
set -e
npm --version > audit/after/sca/version.txt
printf 'v8.30.1\n' > audit/after/secrets/version.txt
# A status of 1 can mean findings, not execution failure; validate reports next.
if [[ $sca_status -gt 1 || $secrets_status -gt 1 ]]; then
    echo "Scanner execution failed; check logs."
    exit 1
fi
node audit/compare-scans.cjs | tee audit/after/comparison.txt
