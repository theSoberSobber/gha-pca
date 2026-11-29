#!/usr/bin/env bash
# Source from workflows:  . scripts/ca-lib.sh ; pca_select <root|svc>
set -euo pipefail
umask 077
# config/openssl.cnf is expanded eagerly, so every $ENV::* it references must exist.
# issue-cert.sh overrides REQ_SAN with the parsed, allow-listed SAN.
export REQ_SAN="${REQ_SAN:-}"
WORK=/dev/shm/work
mkdir -p "$WORK" /dev/shm/issued
pca_cleanup() { shred -u "$WORK"/*.key 2>/dev/null || true; }
trap pca_cleanup EXIT

# Base URL embedded in the CRL distribution points of newly issued certs.
# GitHub Pages force-redirects http://<owner>.github.io to https://, and some
# clients refuse the cross-scheme redirect while fetching a CRL, so the default
# is a plain-HTTP host. Override per repository with the PKI_CRL_BASE_URL
# Actions variable (Settings -> Secrets and variables -> Actions -> Variables),
# or per run with the same env var. Only newly signed certs pick up a change:
# existing certs keep the URL they were issued with.
pca_crl_base() {
  local base="${PKI_CRL_BASE_URL:-http://pki.1110777.xyz}"
  printf '%s' "${base%/}"
}

# Selects the CA and exports variables used by config/openssl.cnf.
# Key comes from $CA_KEY_PEM, or from a pre-placed $WORK/<ca>.key (init only).
pca_select() {
  local ca="$1" base
  base="$(pca_crl_base)"
  case "$ca" in
    root) CA_CERT_PATH="$PWD/certs/root.crt"; CRL_NAME=root ;;
    svc)  CA_CERT_PATH="$PWD/certs/svc-int.crt"; CRL_NAME=svc-int ;;
    *) echo "unknown CA: $ca" >&2; return 1 ;;
  esac
  export CA_CERT_PATH CRL_NAME
  export DB_PATH="$PWD/db/${ca}-index.txt" SERIAL_PATH="$PWD/db/${ca}-serial" CRLNUM_PATH="$PWD/db/${ca}-crlnumber"
  export CRL_URL="${base}/${CRL_NAME}.crl" CA_KEY_PATH="$WORK/${ca}.key"
  if [ -n "${CA_KEY_PEM:-}" ]; then printf '%s\n' "$CA_KEY_PEM" > "$CA_KEY_PATH"; fi
  [ -s "$CA_KEY_PATH" ] || { echo "no key available for $ca" >&2; return 1; }
}

# pca_sign <ext-section> <days> <csr> <out.pem>
pca_sign() {
  local start
  start="$(date -u -d '-5 minutes' +%Y%m%d%H%M%SZ)"
  openssl ca -batch -notext -rand_serial -config config/openssl.cnf -extensions "$1" -startdate "$start" -days "$2" -in "$3" -out "$4"
}

# pca_gencrl <out.der>  (marks expired entries, then signs a fresh DER CRL)
pca_gencrl() {
  openssl ca -config config/openssl.cnf -updatedb
  openssl ca -config config/openssl.cnf -gencrl -crlexts crl_ext -out "$WORK/crl.pem"
  openssl crl -in "$WORK/crl.pem" -outform DER -out "$1"
}
