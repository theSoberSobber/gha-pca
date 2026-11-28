#!/usr/bin/env bash
# Usage: pca-request.sh <server|client|mitm-ca> <common-name> [-s DNS:x|IP:y]... [-d days] [-o outdir]
# Requires: openssl >=1.1.1, gh (authenticated, repo set via GH_REPO or cwd).
set -euo pipefail
umask 077
profile="${1:?profile}"; cn="${2:?common name}"; shift 2
days=""; out="./pca-out"; sans=()
while getopts 'd:o:s:' o; do
  case "$o" in d) days="$OPTARG" ;; o) out="$OPTARG" ;; s) sans+=("$OPTARG") ;; *) exit 2 ;; esac
done
if [ "$profile" = server ] && [ "${#sans[@]}" -eq 0 ]; then echo "server needs at least one -s SAN" >&2; exit 2; fi
mkdir -p "$out"
key="$out/$cn.key"; csr="$out/$cn.csr"
[ ! -e "$key" ] || { echo "refusing to overwrite $key" >&2; exit 1; }
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
args=(-new -key "$key" -subj "/CN=$cn" -out "$csr")
if [ "${#sans[@]}" -gt 0 ]; then san="$(IFS=,; echo "${sans[*]}")"; args+=(-addext "subjectAltName=$san"); fi
openssl req "${args[@]}"

rid="$(openssl rand -hex 12)"
flags=(-f "request_id=$rid" -f "csr_b64=$(base64 < "$csr" | tr -d '\n')" -f "profile=$profile")
[ -z "$days" ] || flags+=(-f "days=$days")
gh workflow run issue-cert.yml --ref main "${flags[@]}"

run_id=""
for _ in $(seq 1 30); do
  run_id="$(gh run list --workflow issue-cert.yml --limit 30 --json databaseId,displayTitle --jq ".[] | select(.displayTitle | endswith(\"$rid\")) | .databaseId" | head -n1)"
  [ -z "$run_id" ] || break
  sleep 2
done
[ -n "$run_id" ] || { echo "run for $rid not found" >&2; exit 1; }
gh run watch "$run_id" --exit-status
gh run download "$run_id" -n "signed-cert-$rid" -D "$out/dl"
mv "$out/dl/cert.crt" "$out/$cn.crt"; mv "$out/dl/fullchain.pem" "$out/$cn.fullchain.pem"; rm -rf "$out/dl"

# key/cert match check
[ "$(openssl pkey -in "$key" -pubout)" = "$(openssl x509 -in "$out/$cn.crt" -noout -pubkey)" ] || { echo "cert does not match key" >&2; exit 1; }
# mitmproxy wants key+cert in one PEM
if [ "$profile" = mitm-ca ]; then
  cat "$key" "$out/$cn.crt" > "$out/mitmproxy-ca.pem"
  cp "$out/$cn.crt" "$out/mitmproxy-ca-cert.pem"
fi
echo "OK: $out/$cn.crt (chain: $out/$cn.fullchain.pem)"
