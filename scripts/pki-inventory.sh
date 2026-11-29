#!/usr/bin/env bash
# pki-inventory.sh [--html]
#
# Pretty-prints the certificate ledgers (db/root-index.txt, db/svc-index.txt).
# OpenSSL writes them as tab-separated lines: status, expiry, revocation
# (optional), serial, filename, subject. Status is V (valid), R (revoked) or
# E (expired).
set -euo pipefail
cd "$(dirname "$0")/.."

html=0
[ "${1:-}" = "--html" ] || [ -z "${1:-}" ] || { echo "usage: $0 [--html]" >&2; exit 2; }
[ "${1:-}" = "--html" ] && html=1

# yymmddhhmmssZ -> unix epoch
ts() {
  local d="${1%Z}"
  date -u -d "20${d:0:2}-${d:2:2}-${d:4:2} ${d:6:2}:${d:8:2}:${d:10:2}" +%s
}

iso() {
  date -u -d "@$(ts "$1")" +%Y-%m-%d
}

ca_name() {
  openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null |
    sed -e 's/^subject=//' -e 's/^CN=//'
}

esc() {
  local s="$1"
  if [ "$html" = 1 ]; then
    s="${s//&/&amp;}"; s="${s//</&lt;}"; s="${s//>/&gt;}"
  fi
  printf '%s' "$s"
}

rows() {
  local ca db cert name line status expiry rev serial subj state days
  for ca in root svc; do
    db="db/${ca}-index.txt"
    cert="certs/${ca}.crt"
    [ "$ca" = svc ] && cert="certs/svc-int.crt"
    [ -s "$db" ] || continue
    name="$(ca_name "$cert")"
    # index.txt has empty fields (revocation date, filename); awk keeps them,
    # whereas read with a tab IFS would collapse consecutive delimiters.
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      IFS='|' read -r status expiry rev serial subj <<< "$line"
      state="valid"
      local revoked=""
      case "$status" in
        V) state="valid" ;;
        R) state="revoked"
           revoked="$(iso "${rev%%,*}")"
           [ -n "${rev#*,}" ] && [ "${rev#*,}" != "$rev" ] && revoked="$revoked (${rev#*,})"
           ;;
        E) state="expired" ;;
        *) state="$status" ;;
      esac
      days=$(( ( $(ts "$expiry") - $(date -u +%s) ) / 86400 ))
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$name" "$state" "${subj#/}" "$serial" "$(iso "$expiry")" "$days" "$revoked"
    done < <(awk -F'\t' '{ printf "%s|%s|%s|%s|%s\n", $1, $2, $3, $4, $6 }' "$db")
  done
}

if [ "$html" = 0 ]; then
  printf '%-28s %-8s %-40s %-42s %-12s %6s  %s\n' \
    ISSUING_CA STATUS SUBJECT SERIAL EXPIRES DAYS REVOKED
  rows | while IFS=$'\t' read -r ca state subj serial exp days rev; do
    printf '%-28s %-8s %-40s %-42s %-12s %6s  %s\n' \
      "$ca" "$state" "$subj" "$serial" "$exp" "$days" "$rev"
  done
  exit 0
fi

cat <<'HEAD'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>gha-pca — certificate inventory</title>
<style>
  :root { color-scheme: dark light; }
  body { margin: 0 auto; max-width: 72rem; padding: 3rem 1.25rem 4rem;
         font: 15px/1.6 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
         background: #0f1115; color: #e6e6e6; }
  h1 { font-size: 1.5rem; margin: 0 0 .25rem; letter-spacing: -.01em; }
  p.lede { color: #9aa0a6; margin-top: 0; }
  table { width: 100%; border-collapse: collapse; margin-top: 1.5rem; }
  th, td { text-align: left; padding: .55rem .6rem; border-top: 1px solid #23262d;
           vertical-align: top; }
  th { font-size: .72rem; text-transform: uppercase; letter-spacing: .08em;
       color: #9aa0a6; border-top: 0; }
  td.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
  code { font-size: .85em; color: #cfd3da; word-break: break-all; }
  .valid { color: #6ee7a8; } .revoked { color: #ff8f8f; } .expired { color: #c8a96a; }
  a { color: #7fb2ff; }
</style>
</head>
<body>
<h1>Certificate inventory</h1>
<p class="lede">Generated from the CA ledgers. Status, expiry and revocation as recorded
by <code>openssl ca</code>. Public material: <a href="svc-chain.pem">svc-chain.pem</a>,
<a href="root.crt">root.crt</a>, CRLs <a href="root.crl">root.crl</a> /
<a href="svc-int.crl">svc-int.crl</a>.</p>
<table>
<thead><tr><th>Issuing CA</th><th>Status</th><th>Subject</th><th>Serial</th>
<th>Expires</th><th>Days</th><th>Revoked</th></tr></thead>
<tbody>
HEAD
rows | while IFS=$'\t' read -r ca state subj serial exp days rev; do
  printf '<tr><td>%s</td><td class="%s">%s</td><td>%s</td><td><code>%s</code></td>' \
    "$(esc "$ca")" "$state" "$state" "$(esc "$subj")" "$serial"
  printf '<td class="num">%s</td><td class="num">%s</td><td class="num">%s</td></tr>\n' \
    "$exp" "$days" "$(esc "$rev")"
done
cat <<'FOOT'
</tbody>
</table>
</body>
</html>
FOOT
