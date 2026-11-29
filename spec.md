gha-pca: Final Specification (audited v2)
0. Instructions to the implementer
• Implement exactly as written. Output every file in full, with no placeholders or elisions.
• Do not weaken any validation, least-privilege or concurrency rule in this spec.
• Target OpenSSL 3.x (ubuntu-latest). Pin every third-party action to a full commit SHA (keep the tag as a comment).
• Never use ${{ inputs.* }} inside a run: script. Pass inputs via env: and validate them.
1. Audit findings (all fixed below)
Critical
1.  Script injection. csr_b64, days, serial, reason were interpolated into shell scripts that also hold CA keys. Fixed: env vars plus strict regex validation.
2.  PAT leak. bootstrap_pat as a workflow input is visible in run payloads and the UI. Fixed: stored as environment secret BOOTSTRAP_PAT, deleted by the workflow at the end.
3.  Unbounded days. A caller could request a 10-year Root-signed mitm-ca. Fixed: per-profile caps and a check that a cert never outlives its issuer.
4.  copy_extensions = copy. Let CSRs inject arbitrary extensions. Fixed: none; the SAN is parsed, allow-listed and injected by the workflow.
5.  Ledger race. Concurrent runs could corrupt db/ or collide on serials. Fixed: global concurrency group plus random serials (-rand_serial).
6.  Spec truncated and corrupted. refresh-crl.yml was cut off, pca-request.sh was never specified, and shell continuations were lost. Fixed: all files below are complete.
High
7.  Pages prerequisite order was impossible (gh-pages does not exist before init). Now done after init.
8.  keyEncipherment is invalid for ECDSA keys. Removed.
9.  Both CA keys were exposed to every job. Now only the needed key is loaded per step.
10.  Missing -notext (text dump in cert files) and -updatedb (expired entries never marked).
11.  Scheduled workflows are auto-disabled after 60 days without repo activity, which would let CRLs expire. Added a heartbeat commit.
12.  Sequential serials restart at 1000 after OVERWRITE (Firefox rejects reused issuer+serial). Random serials fix this.
13.  publish_dir outside the workspace is unreliable, and .git inside pages-dir must not be published.
14.  Run correlation for gh run download was undefined. Added request_id and run-name.
15.  CSR policy was only a signature check. Added: ECDSA P-256 only, SAN allow-list, CA-profile CN check.
16.  Revoke script: no input validation, no serial normalisation (index serials are uppercase, even-length hex).
Verify after first deploy (cannot be guaranteed by spec)
• GitHub Pages usually 301-redirects http:// to https://. Run curl -sI http://<owner>.github.io/<repo>/root.crl. The "circular TLS" rationale is wrong (GitHub's cert is WebPKI, not your CA), but plain http is kept per design. If a redirect occurs, some clients (e.g. Windows CryptoAPI) will fail to fetch CRLs. Addressed: CRL distribution points are built by pca_crl_base, defaulting to http://pki.1110777.xyz and overridable with the PKI_CRL_BASE_URL repository variable. Only newly issued certs change; the Root CA certificate has no CRL distribution point.
• Pages on private repos needs a paid plan, and the published CRLs, certs and db/index.txt (subjects) are public.
Residual risks (accepted, document in README)
• Anyone with write access can dispatch workflows; anyone who can edit workflows on main can exfiltrate keys. Use branch protection and CODEOWNERS on .github/ and scripts/.
• Root trust on devices plus an unconstrained svc-int / mitm-ca means a key compromise allows MITM of any domain. Optional hardening: add nameConstraints to ext_svc_int.
• "No human sees the keys" holds, but GitHub (and anyone with admin plus workflow edit rights) is in the trust base.
2. Architecture (unchanged intent)
• Root (10y, pathlen:1) and Services Intermediate (5y, pathlen:0) keys are generated in /dev/shm by init-pki.yml and sealed into environment secrets ROOT_CA_KEY and SVC_INT_KEY.
• Consumers generate ECDSA P-256 keys locally, submit only CSRs via gh workflow run, and download certs via gh run download.
• svc-int signs server and client leaves (default 90d, max 398d). Root signs mitm-ca (default 7d, max 14d, pathlen:0).
• Pure openssl ca with a flat-file ledger (db/) committed to main.
• DER CRLs (root.crl, svc-int.crl) published to gh-pages over http, refreshed on every revocation and weekly (14-day validity).
3. Repository layout
.github/workflows/{init-pki,issue-cert,revoke-cert,refresh-crl}.yml
config/openssl.cnf
scripts/ca-lib.sh          # shared helpers (sourced by workflows)
scripts/pca-request.sh     # consumer CLI
certs/.gitkeep             # + root.crt svc-int.crt svc-chain.pem after init
db/.gitkeep                # + {root,svc}-{index.txt,serial,crlnumber}, *.attr, *.old, last-refresh
.gitignore                 # *.key, out/, pages-out/, pages-dir/
README.md
4. Repository prerequisites (in this order)
1.  Settings > Environments: create pca-signer; deployment branches = main only. Optionally add required reviewers.
2.  Create a fine-grained PAT (Secrets: read/write, Metadata: read, this repo only, 1-day expiry). Add it as an environment secret BOOTSTRAP_PAT in pca-signer.
3.  Settings > Actions > General: Workflow permissions = Read and write. If main is branch-protected, allow github-actions[bot] to bypass (workflows push to main).
4.  Run init-pki.yml from main. It deletes BOOTSTRAP_PAT; then revoke the PAT itself.
5.  After init: Settings > Pages > Deploy from branch gh-pages / (root). Then run the http redirect check from section 1.
5. Files
5.1 config/openssl.cnf
[ req ]
distinguished_name = req_dn
[ req_dn ]
CN = Common Name

[ ca ]
default_ca = CA_default

[ CA_default ]
database         = $ENV::DB_PATH
new_certs_dir    = /dev/shm/issued
certificate      = $ENV::CA_CERT_PATH
serial           = $ENV::SERIAL_PATH
crlnumber        = $ENV::CRLNUM_PATH
private_key      = $ENV::CA_KEY_PATH
default_md       = sha256
preserve         = no
policy           = policy_loose
unique_subject   = no
copy_extensions  = none
default_crl_days = 14

[ policy_loose ]
countryName            = optional
stateOrProvinceName    = optional
localityName           = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional

[ ext_root_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
basicConstraints       = critical, CA:true, pathlen:1
keyUsage               = critical, keyCertSign, cRLSign

[ ext_svc_int ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
crlDistributionPoints  = URI:$ENV::CRL_URL

[ ext_mitm_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
crlDistributionPoints  = URI:$ENV::CRL_URL

[ ext_server ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = serverAuth
subjectAltName         = $ENV::REQ_SAN
crlDistributionPoints  = URI:$ENV::CRL_URL

[ ext_client ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
crlDistributionPoints  = URI:$ENV::CRL_URL

[ crl_ext ]
authorityKeyIdentifier = keyid:always
5.2 scripts/ca-lib.sh
#!/usr/bin/env bash
# Source from workflows:  . scripts/ca-lib.sh ; pca_select <root|svc>
set -euo pipefail
umask 077
WORK=/dev/shm/work
mkdir -p "$WORK" /dev/shm/issued
pca_cleanup() { shred -u "$WORK"/*.key 2>/dev/null || true; }
trap pca_cleanup EXIT

# Base URL embedded in CRL distribution points of newly issued certs.
# Configurable via the PKI_CRL_BASE_URL Actions variable; existing certs keep
# the URL they were issued with.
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
5.3 .github/workflows/init-pki.yml
name: 1. Init PKI (One-Time Bootstrap)
on:
  workflow_dispatch:
    inputs:
      root_cn:
        description: 'Common Name for Root CA'
        required: true
        default: 'GHA Private Root CA'
        type: string
      svc_int_cn:
        description: 'Common Name for Services Intermediate CA'
        required: true
        default: 'GHA Services Intermediate CA'
        type: string
      force_reinit:
        description: 'Type OVERWRITE to re-initialize (invalidates ALL existing certs)'
        required: false
        default: ''
        type: string
permissions:
  contents: write
concurrency:
  group: pca-ledger
  cancel-in-progress: false
jobs:
  bootstrap:
    runs-on: ubuntu-latest
    environment: pca-signer
    steps:
      - uses: actions/checkout@v4
      - name: Guard
        env:
          FORCE: ${{ inputs.force_reinit }}
          BOOTSTRAP_PAT: ${{ secrets.BOOTSTRAP_PAT }}
        run: |
          [ -n "$BOOTSTRAP_PAT" ] || { echo "::error::environment secret BOOTSTRAP_PAT missing"; exit 1; }
          if [ -f certs/root.crt ] && [ "$FORCE" != "OVERWRITE" ]; then
            echo "::error::certs/root.crt exists; set force_reinit=OVERWRITE to replace"; exit 1
          fi
      - name: Generate CAs in RAM and seal keys
        env:
          GH_TOKEN: ${{ secrets.BOOTSTRAP_PAT }}
          ROOT_CN: ${{ inputs.root_cn }}
          SVC_CN: ${{ inputs.svc_int_cn }}
        run: |
          set -euo pipefail
          . scripts/ca-lib.sh
          re='^[A-Za-z0-9._-][A-Za-z0-9 ._-]{0,63}$'
          [[ "$ROOT_CN" =~ $re ]] && [[ "$SVC_CN" =~ $re ]] || { echo "::error::invalid CN"; exit 1; }
          mkdir -p certs db pages-out
          for ca in root svc; do : > "db/${ca}-index.txt"; echo 1000 > "db/${ca}-serial"; echo 1000 > "db/${ca}-crlnumber"; done

          openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/root.key"
          openssl req -new -x509 -sha256 -key "$WORK/root.key" -out certs/root.crt -days 3650 -subj "/CN=${ROOT_CN}" -config config/openssl.cnf -extensions ext_root_ca

          openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/svc.key"
          openssl req -new -sha256 -key "$WORK/svc.key" -out "$WORK/svc-int.csr" -subj "/CN=${SVC_CN}" -config config/openssl.cnf

          pca_select root
          pca_sign ext_svc_int 1825 "$WORK/svc-int.csr" certs/svc-int.crt
          cat certs/svc-int.crt certs/root.crt > certs/svc-chain.pem
          openssl verify -CAfile certs/root.crt certs/svc-int.crt

          pca_select root; pca_gencrl pages-out/root.crl
          pca_select svc;  pca_gencrl pages-out/svc-int.crl
          cp certs/root.crt certs/svc-int.crt certs/svc-chain.pem pages-out/

          gh secret set ROOT_CA_KEY --env pca-signer --repo "$GITHUB_REPOSITORY" < "$WORK/root.key"
          gh secret set SVC_INT_KEY --env pca-signer --repo "$GITHUB_REPOSITORY" < "$WORK/svc.key"
          pca_cleanup
      - name: Commit public certs and ledger to main
        run: |
          git config user.name gha-pca-bot
          git config user.email gha-pca-bot@users.noreply.github.com
          git add certs db
          git commit -m 'chore(pki): initialize Root and Services Intermediate CAs'
          git push
      - name: Publish CRLs and public certs to gh-pages
        uses: peaceiris/actions-gh-pages@v4  # pin to SHA
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: ./pages-out
          publish_branch: gh-pages
          force_orphan: true
      - name: Delete bootstrap PAT secret
        if: always()
        env:
          GH_TOKEN: ${{ secrets.BOOTSTRAP_PAT }}
        run: gh secret delete BOOTSTRAP_PAT --env pca-signer --repo "$GITHUB_REPOSITORY" || true
5.4 .github/workflows/issue-cert.yml
name: 2. Issue Certificate (CSR)
run-name: issue ${{ inputs.profile }} ${{ inputs.request_id }}
on:
  workflow_dispatch:
    inputs:
      request_id:
        description: 'Unique request id (8-32 lowercase hex)'
        required: true
        type: string
      csr_b64:
        description: 'Base64 PEM CSR (single line)'
        required: true
        type: string
      profile:
        description: 'Certificate profile'
        required: true
        default: server
        type: choice
        options: [server, client, mitm-ca]
      days:
        description: 'Validity days (default 90 server/client, 7 mitm-ca; max 398 / 14)'
        required: false
        default: ''
        type: string
permissions:
  contents: write
concurrency:
  group: pca-ledger
  cancel-in-progress: false
jobs:
  sign:
    runs-on: ubuntu-latest
    environment: pca-signer
    steps:
      - uses: actions/checkout@v4
      - name: Validate CSR and sign
        id: sign
        env:
          CA_KEY_PEM: ${{ inputs.profile == 'mitm-ca' && secrets.ROOT_CA_KEY || secrets.SVC_INT_KEY }}
          CSR_B64: ${{ inputs.csr_b64 }}
          PROFILE: ${{ inputs.profile }}
          DAYS_IN: ${{ inputs.days }}
          REQUEST_ID: ${{ inputs.request_id }}
        run: |
          set -euo pipefail
          . scripts/ca-lib.sh
          fail() { echo "::error::$*"; exit 1; }
          [[ "$REQUEST_ID" =~ ^[0-9a-f]{8,32}$ ]] || fail "bad request_id"
          [ "${#CSR_B64}" -le 8192 ] || fail "CSR too large"
          [[ "$CSR_B64" =~ ^[A-Za-z0-9+/=]+$ ]] || fail "csr_b64 must be single-line base64"
          CSR="$WORK/request.csr"
          printf '%s' "$CSR_B64" | base64 -d > "$CSR" || fail "base64 decode failed"
          head -n1 "$CSR" | grep -q '^-----BEGIN CERTIFICATE REQUEST-----$' || fail "not a PEM CSR"
          openssl req -in "$CSR" -noout -verify || fail "CSR signature invalid"

          KEYTXT="$(openssl req -in "$CSR" -noout -pubkey | openssl pkey -pubin -noout -text)"
          grep -q 'ASN1 OID: prime256v1' <<<"$KEYTXT" || fail "ECDSA P-256 key required"

          case "$PROFILE" in
            server|client) CA=svc;  EXT="ext_${PROFILE}"; DEF=90; MAX=398 ;;
            mitm-ca)       CA=root; EXT=ext_mitm_ca;      DEF=7;  MAX=14 ;;
            *) fail "unknown profile" ;;
          esac
          DAYS="${DAYS_IN:-$DEF}"
          [[ "$DAYS" =~ ^[0-9]{1,3}$ ]] || fail "days must be an integer"
          DAYS=$((10#$DAYS))
          [ "$DAYS" -ge 1 ] && [ "$DAYS" -le "$MAX" ] || fail "days must be 1..$MAX for $PROFILE"

          export REQ_SAN=""
          if [ "$PROFILE" = server ]; then
            SAN="$(openssl req -in "$CSR" -noout -ext subjectAltName | grep -E '^[[:space:]]+(DNS|IP Address):' | sed -e 's/^[[:space:]]*//' -e 's/IP Address:/IP:/g' | tr -d '\n' || true)"
            item='(DNS:[A-Za-z0-9.*-]{1,253}|IP:[0-9A-Fa-f:.]{2,45})'
            re="^${item}(, ${item}){0,19}$"
            [[ "$SAN" =~ $re ]] || fail "server CSR needs a SAN of 1-20 DNS/IP entries"
            export REQ_SAN="$SAN"
          fi
          if [ "$PROFILE" = mitm-ca ]; then
            SUBJ="$(openssl req -in "$CSR" -noout -subject -nameopt RFC2253)"
            re='^subject=CN=[A-Za-z0-9._ -]{1,64}$'
            [[ "$SUBJ" =~ $re ]] || fail "mitm-ca subject must be exactly CN=<simple name>"
          fi

          pca_select "$CA"
          ISS_END="$(date -u -d "$(openssl x509 -in "$CA_CERT_PATH" -noout -enddate | cut -d= -f2)" +%s)"
          [ $(( $(date -u +%s) + DAYS * 86400 )) -le "$ISS_END" ] || fail "certificate would outlive its issuing CA"

          mkdir -p out
          pca_sign "$EXT" "$DAYS" "$CSR" out/cert.crt
          if [ "$CA" = root ]; then cat out/cert.crt certs/root.crt > out/fullchain.pem
          else cat out/cert.crt certs/svc-int.crt certs/root.crt > out/fullchain.pem; fi
          openssl verify -CAfile certs/root.crt -untrusted certs/svc-int.crt out/cert.crt

          SERIAL="$(openssl x509 -in out/cert.crt -noout -serial | cut -d= -f2)"
          echo "$SERIAL" > out/serial.txt
          echo "serial=$SERIAL" >> "$GITHUB_OUTPUT"
          echo "Issued $PROFILE serial \`$SERIAL\` (CA: $CA, days: $DAYS)" >> "$GITHUB_STEP_SUMMARY"
      - name: Commit ledger
        env:
          PROFILE: ${{ inputs.profile }}
          SERIAL: ${{ steps.sign.outputs.serial }}
        run: |
          git config user.name gha-pca-bot
          git config user.email gha-pca-bot@users.noreply.github.com
          git add db
          git commit -m "chore(pki): issue ${PROFILE} cert (serial ${SERIAL})"
          git push
      - uses: actions/upload-artifact@v4  # pin to SHA
        with:
          name: signed-cert-${{ inputs.request_id }}
          path: |
            out/cert.crt
            out/fullchain.pem
            out/serial.txt
          retention-days: 1
5.5 .github/workflows/revoke-cert.yml
name: 3. Revoke Certificate & Publish CRL
on:
  workflow_dispatch:
    inputs:
      ca:
        description: 'Issuing CA'
        required: true
        default: svc
        type: choice
        options: [svc, root]
      serial:
        description: 'Hex serial of the certificate (from issue summary / serial.txt)'
        required: true
        type: string
      reason:
        description: 'RFC 5280 reason'
        required: true
        default: superseded
        type: choice
        options: [unspecified, keyCompromise, CACompromise, affiliationChanged, superseded, cessationOfOperation]
permissions:
  contents: write
concurrency:
  group: pca-ledger
  cancel-in-progress: false
jobs:
  revoke:
    runs-on: ubuntu-latest
    environment: pca-signer
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          ref: gh-pages
          path: pages-dir
      - name: Revoke and regenerate CRL
        env:
          CA_KEY_PEM: ${{ inputs.ca == 'root' && secrets.ROOT_CA_KEY || secrets.SVC_INT_KEY }}
          CA_CHOICE: ${{ inputs.ca }}
          SERIAL_IN: ${{ inputs.serial }}
          REASON: ${{ inputs.reason }}
        run: |
          set -euo pipefail
          . scripts/ca-lib.sh
          fail() { echo "::error::$*"; exit 1; }
          [[ "$SERIAL_IN" =~ ^[0-9A-Fa-f]{1,40}$ ]] || fail "serial must be 1-40 hex chars"
          SERIAL="$(echo "$SERIAL_IN" | tr 'a-f' 'A-F')"
          if [ $(( ${#SERIAL} % 2 )) -eq 1 ]; then SERIAL="0${SERIAL}"; fi
          pca_select "$CA_CHOICE"
          STATUS="$(awk -F'\t' -v s="$SERIAL" '$4 == s {print $1}' "$DB_PATH")"
          [ "$STATUS" = V ] || fail "serial $SERIAL not found or not valid (status: ${STATUS:-none})"
          REV="$(date -u +%y%m%d%H%M%SZ),${REASON}"
          awk -F'\t' -v OFS='\t' -v s="$SERIAL" -v rd="$REV" '$4 == s && $1 == "V" { $1 = "R"; $3 = rd } { print }' "$DB_PATH" > "$WORK/db.tmp"
          cat "$WORK/db.tmp" > "$DB_PATH"
          pca_gencrl "pages-dir/${CRL_NAME}.crl"
          openssl crl -inform DER -in "pages-dir/${CRL_NAME}.crl" -noout -text | grep -q "$SERIAL" || fail "serial missing from new CRL"
      - name: Commit ledger
        env:
          CA_CHOICE: ${{ inputs.ca }}
          REASON: ${{ inputs.reason }}
        run: |
          git config user.name gha-pca-bot
          git config user.email gha-pca-bot@users.noreply.github.com
          git add db
          git commit -m "chore(pki): revoke ${CA_CHOICE} serial (${REASON})"
          git push
      - run: rm -rf pages-dir/.git
      - uses: peaceiris/actions-gh-pages@v4  # pin to SHA
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: ./pages-dir
          publish_branch: gh-pages
5.6 .github/workflows/refresh-crl.yml
name: 4. Refresh CRLs (Weekly Cron)
on:
  schedule:
    - cron: '0 0 * * 0'
  workflow_dispatch:
permissions:
  contents: write
concurrency:
  group: pca-ledger
  cancel-in-progress: false
jobs:
  refresh:
    runs-on: ubuntu-latest
    environment: pca-signer
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          ref: gh-pages
          path: pages-dir
      - name: Re-sign Root CRL
        env:
          CA_KEY_PEM: ${{ secrets.ROOT_CA_KEY }}
        run: |
          set -euo pipefail
          . scripts/ca-lib.sh
          pca_select root
          pca_gencrl pages-dir/root.crl
      - name: Re-sign Services Intermediate CRL
        env:
          CA_KEY_PEM: ${{ secrets.SVC_INT_KEY }}
        run: |
          set -euo pipefail
          . scripts/ca-lib.sh
          pca_select svc
          pca_gencrl pages-dir/svc-int.crl
      - name: Commit ledger and heartbeat (keeps the schedule alive)
        run: |
          date -u +%FT%TZ > db/last-refresh
          git config user.name gha-pca-bot
          git config user.email gha-pca-bot@users.noreply.github.com
          git add db
          git commit -m 'chore(pki): weekly CRL refresh'
          git push
      - run: rm -rf pages-dir/.git
      - uses: peaceiris/actions-gh-pages@v4  # pin to SHA
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          publish_dir: ./pages-dir
          publish_branch: gh-pages
5.7 scripts/pca-request.sh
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
5.8 README.md must cover
Prerequisites (section 4), the Pages http redirect check, how to request/revoke/renew, the CA renewal runbook (svc-int expires in 5 years, Root in 10; plan re-issue at least 1 year ahead), the residual risks in section 1, and a warning that the repo is public-facing data (db/*-index.txt lists subjects).
6. Acceptance tests
1.  Init: openssl verify -CAfile certs/root.crt certs/svc-int.crt passes; openssl x509 -text shows pathlen:1 / pathlen:0; both CRLs parse with openssl crl -inform DER.
2.  No secret value or PAT appears in logs, artifacts or the repo; BOOTSTRAP_PAT is gone after init.
3.  Server cert: has SAN, EKU serverAuth, no keyEncipherment, 90d, verifies via chain. A CSR with an RSA key, no SAN, or extra extensions (e.g. CA:true) is rejected or those extensions ignored.
4.  days=3650 for any profile is rejected; mitm-ca with days=15 is rejected.
5.  Revoke a server cert: openssl verify -crl_check -CAfile root.crt -untrusted svc-int.crt -CRLfile <(openssl crl -inform DER -in svc-int.crl -outform PEM) cert.crt fails with "certificate revoked".
6.  Dispatch two issues simultaneously: both succeed sequentially, distinct serials, clean db/ history.
7.  Weekly refresh bumps thisUpdate/nextUpdate and commits db/last-refresh.
8.  Re-run init without OVERWRITE fails; with it, new certs get different serials than before.
