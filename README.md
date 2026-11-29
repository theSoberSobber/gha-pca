# gha-pca — a private PKI that lives in GitHub Actions

A small, fully automated private certificate authority. Root and intermediate CA
keys are generated inside a workflow runner, sealed into **environment secrets**,
and never touch the repository or a log. Consumers generate keys locally and only
ever send certificate signing requests (CSRs). Signing, revocation and CRL
publication all happen in GitHub Actions.

> **This repository is public-facing data.** After the one-time init,
> `certs/root.crt`, `certs/svc-int.crt`, the DER CRLs, and `db/*-index.txt`
> (which lists every certificate **subject**, serial and validity date) are
> published and readable by anyone. Never put secrets in a CSR subject or in
> `-s` SAN values, and treat the whole repository plus the `gh-pages` branch as
> public.

## What you get

| Item | Details |
| --- | --- |
| Root CA | ECDSA P-256, 10 years, `pathlen:1` |
| Services Intermediate CA | ECDSA P-256, 5 years, `pathlen:0`, signed by Root |
| `server` certs | signed by Services Intermediate, default 90 days, max 398 |
| `client` certs | signed by Services Intermediate, default 90 days, max 398 |
| `mitm-ca` certs | signed by Root, default 7 days, max 14, `pathlen:0` |
| CRLs | `root.crl`, `svc-int.crl` (DER), 14-day validity, republished on every revocation and weekly |
| Ledger | flat-file OpenSSL `ca` database committed to `main` |

Workflows:

1. `init-pki.yml` — one-time bootstrap (create CAs, seal keys, publish CRLs).
2. `issue-cert.yml` — validate a CSR, sign it, commit the ledger, upload artifacts.
3. `revoke-cert.yml` — revoke by serial and republish the affected CRL.
4. `refresh-crl.yml` — weekly CRL re-sign plus a heartbeat commit.

Every job that touches a CA key runs in the `pca-signer` environment, and every
workflow shares the `pca-ledger` concurrency group so `db/` is never written
concurrently.

## Where the CA keys live (environment secrets as a poor man's HSM)

There is no HSM and no key file in the repository. Instead, GitHub environment
secrets stand in for one:

- **Generated in RAM, never on disk.** `init-pki.yml` runs `openssl genpkey` into
  `/dev/shm/work` (tmpfs). The key exists only in memory-backed storage, never
  in the workspace, an artifact, a cache, a log, or a commit.
- **Sealed immediately.** The key is piped straight into
  `gh secret set ROOT_CA_KEY --env pca-signer`, which encrypts it with the
  environment's public key and uploads the ciphertext. GitHub stores it
  encrypted and **never returns it**: environment secrets are write-only through
  the UI, the API and the CLI, and are masked in logs.
- **Used, then shredded.** Signing jobs pull `secrets.ROOT_CA_KEY` back into the
  runner's tmpfs, write it to `/dev/shm/work`, sign, and a `trap ... EXIT`
  handler `shred`s it. A fresh ephemeral runner is used for every run, so
  nothing survives the job.
- **Not a real HSM.** There is no tamper resistance, no non-exportable key, no
  rate limit, and no hardware boundary: anyone who can edit workflows on `main`
  can read the secret out, and GitHub (plus repository admins) sits inside the
  trust base. It buys you "no human and no repository ever sees the private
  key", which is a lot, but it is not "the key cannot be stolen".

The one-time bootstrap needs a short-lived PAT because the workflow itself has
to write an environment secret; `init-pki.yml` deletes `BOOTSTRAP_PAT` at the end
of the run, and there is no bootstrap path that avoids handing the workflow that
capability for one run.

## What is published on `gh-pages`

| File | What it is | Signed by |
| --- | --- | --- |
| `root.crt` | Root CA certificate | itself (self-signed) |
| `svc-int.crt` | Services Intermediate CA — the CA that actually issues your `server` and `client` certs | Root |
| `svc-chain.pem` | `svc-int.crt` followed by `root.crt`, i.e. the chain a server should send so clients can build a path | — |
| `root.crl` | DER CRL for everything the Root issued (the Intermediate, `mitm-ca` certs) | Root |
| `svc-int.crl` | DER CRL for everything the Intermediate issued (`server`, `client`) | Services Intermediate |
| `index.html` | Human-readable landing page listing the files above | — |

`svc-int` is shorthand for **services intermediate**: after init there are exactly
two CAs, the Root and that single Intermediate. `svc-chain.pem` is not a third
CA — it is the same Intermediate plus the Root concatenated, for convenience.
The `mitm-ca` profile is different again: those sub-CAs are signed by the **Root**
and are never published here.

## Prerequisites (do these in order, before the first run)

1. **Create the environment.** *Settings → Environments → New environment* →
   `pca-signer`. Set **Deployment branches** to *main only*. Optionally add
   required reviewers (this pauses every signing run until approved).
2. **Create a short-lived bootstrap PAT.** Fine-grained PAT, **this repository
   only**, permissions **Secrets: read/write** and **Metadata: read**, expiry
   **1 day**. Add it as an **environment secret** named `BOOTSTRAP_PAT` in
   `pca-signer`. (An environment secret is not visible in workflow run payloads
   or the UI, unlike a workflow input.)
3. **Allow the bot to push.** *Settings → Actions → General → Workflow
   permissions* = **Read and write**. If `main` is branch-protected, add
   `github-actions[bot]` as a bypass actor — the workflows commit `db/` and
   `certs/` back to `main`.
4. **Run `1. Init PKI`** from `main` (leave defaults or set your own CNs). The
   workflow seals `ROOT_CA_KEY` and `SVC_INT_KEY` into `pca-signer`, commits the
   public certs and ledger, publishes CRLs to `gh-pages`, and then **deletes
   `BOOTSTRAP_PAT`**. Afterwards, revoke the PAT itself on GitHub.
5. **Enable Pages.** *Settings → Pages → Deploy from a branch* → `gh-pages` /
   `(root)`. (Pages cannot be enabled before `gh-pages` exists, which is why
   this step comes after init.)

### CRL base URL (do this after enabling Pages)

GitHub Pages force-redirects `http://<owner>.github.io/...` to `https://`, and
some clients refuse the cross-scheme redirect while fetching a CRL. Newly
issued certificates therefore embed `http://pki.1110777.xyz/<ca>.crl` instead
of a Pages URL, so that host must serve the files published to the `gh-pages`
branch (`root.crl`, `svc-int.crl`, `root.crt`, `svc-int.crt`, `svc-chain.pem`).

The value is configurable: set the `PKI_CRL_BASE_URL` repository variable
(*Settings -> Secrets and variables -> Actions -> Variables*) to override it,
or export the same variable for a one-off run. `scripts/ca-lib.sh` reads it at
signing time, so a change only applies to certificates issued afterwards.

Certificates already issued keep the URL they were signed with — the Services
Intermediate CA in this repository embeds the old
`http://<owner>.github.io/gha-pca/svc-int.crl`. That is expected and does not
warrant re-initialising the PKI: the Root CA certificate carries no CRL
distribution point at all, so only the intermediate's own revocation check
still points at the redirecting host.

Check that the host serves the CRLs over plain HTTP:

```bash
curl -sI http://pki.1110777.xyz/root.crl
```

Note also that **Pages on private repositories requires a paid plan**, and
everything published to Pages — CRLs, public certs — plus the `db/` ledger is
public regardless of repository visibility.

## Requesting a certificate

From the repository (with `gh` authenticated and `GH_REPO` set, or from inside a
clone):

```bash
# Server certificate (SAN required)
scripts/pca-request.sh server web.example.com -s DNS:web.example.com -s IP:10.0.0.5

# Client certificate (mTLS)
scripts/pca-request.sh client alice -d 180

# Short-lived MITM CA (for an interception proxy; 7 days by default, max 14)
scripts/pca-request.sh mitm-ca my-mitm
```

Options: `-s DNS:x` / `-s IP:y` (repeatable, max 20, server profile only),
`-d DAYS` (caps: 398 for server/client, 14 for mitm-ca), `-o OUTDIR`
(default `./pca-out`).

The script generates an ECDSA P-256 key **locally** (never uploaded), submits
only the base64 CSR via `gh workflow run`, waits for the run, downloads the
artifact, and verifies that the certificate matches the private key.

Outputs:

- `<cn>.key` — your private key (keep it secret; it is git-ignored).
- `<cn>.crt` — leaf certificate.
- `<cn>.fullchain.pem` — leaf + intermediate(s) + root.
- `mitm-ca` profile additionally writes `mitmproxy-ca.pem` and
  `mitmproxy-ca-cert.pem`.

**Trust model:** install `certs/root.crt` on devices. Devices then trust the
Services Intermediate and every leaf it signs. Do **not** install the
intermediate on endpoints as a trust anchor unless you intend to.

### What the signer validates

- `request_id` is 8–32 lowercase hex; `csr_b64` is single-line base64 ≤ 8 KB.
- The CSR is a real PEM request with a valid self-signature.
- The public key must be **ECDSA P-256** (RSA and other curves are rejected).
- The CSR's own extensions are **never copied** (`copy_extensions = none`). A
  `server` CSR must carry 1–20 SANs matching DNS/IP allow-lists; those parsed
  SANs are injected by the workflow. `mitm-ca` subjects must be exactly
  `CN=<simple name>` (no OUs, no extra RDNs).
- `days` is capped per profile, and a certificate may never outlive its issuer.
- Serials are random (`-rand_serial`), so they stay unique even after a re-init.

## Revoking a certificate

```bash
# Serial from the issue run's step summary or its serial.txt artifact
gh workflow run revoke-cert.yml -f ca=svc -f serial=4A3F... -f reason=keyCompromise
```

`reason` is one of `unspecified`, `keyCompromise`, `CACompromise`,
`affiliationChanged`, `superseded`, `cessationOfOperation`. The serial is
normalised (uppercased, left-padded to an even number of hex digits) to match
the OpenSSL index format, and the run fails unless the serial exists with status
`V`. The affected CRL is re-signed and republished in the same run, and the
workflow asserts the serial appears in the new CRL.

To check a certificate against the published CRL:

```bash
curl -sO http://pki.1110777.xyz/svc-int.crl
openssl crl -inform DER -in svc-int.crl -outform PEM -out svc-int.crl.pem
openssl verify -crl_check -CAfile certs/root.crt -untrusted certs/svc-int.crt \
  -CRLfile svc-int.crl.pem cert.crt
# revoked certs fail with: error 23 at 0 depth lookup: certificate revoked
```

## Renewing certificates

There is no automatic renewal — certificates are deliberately short-lived.
Re-run `scripts/pca-request.sh` before expiry (the script refuses to overwrite an
existing key, so use a fresh `-o` directory or remove the old key). Then revoke
the old serial with reason `superseded`. CRLs are regenerated weekly, so a
revocation is visible immediately, and a CRL is never more than ~7 days from
expiry within its 14-day validity window.

## CA renewal runbook

- **Services Intermediate expires 5 years after init; Root expires after 10
  years.** Plan re-issue at least **one year** ahead of expiry so clients have
  time to pick up a new chain.
- Re-running `1. Init PKI` with `force_reinit=OVERWRITE` **replaces both CAs**:
  every previously issued certificate becomes untrusted, and the new serials are
  random so there is no issuer+serial reuse (important for Firefox). Do this
  only as part of a deliberate migration, and expect to redistribute
  `certs/root.crt` to every device.
- The workflow refuses to run without `OVERWRITE` when `certs/root.crt` already
  exists, so an accidental re-init is blocked.
- The weekly `refresh-crl` job also writes `db/last-refresh`. That commit is a
  heartbeat: GitHub disables scheduled workflows after 60 days of repository
  inactivity, and an expired CRL would silently break revocation checking.

## Residual risks (accepted)

- **Anyone with write access can dispatch these workflows**, and anyone who can
  edit workflows on `main` can exfiltrate the CA keys from environment secrets.
  Use branch protection plus `CODEOWNERS` on `.github/` and `scripts/`.
- **Installing the Root as a trust anchor is a large commitment.** Combined with
  an unconstrained `svc-int` and short-lived `mitm-ca` certificates, a CA key
  compromise allows interception of any domain. Optional hardening: add
  `nameConstraints` to `ext_svc_int` in `config/openssl.cnf` and to
  `ext_mitm_ca`.
- **"No human sees the keys" holds for the keys themselves**, but GitHub (and
  anyone with admin rights plus workflow-edit rights) is inside the trust base.
  Environment protection rules and required reviewers reduce, but do not
  eliminate, that exposure.
- **Public data**: as noted above, the ledger lists every subject you have ever
  issued for, forever (it is a git history too). Avoid personal names and
  internal hostnames if that matters to you.

## Repository layout

```
.github/workflows/{init-pki,issue-cert,revoke-cert,refresh-crl}.yml
config/openssl.cnf
scripts/ca-lib.sh          # shared helpers (sourced by workflows)
scripts/pca-request.sh     # consumer CLI
pages/index.html           # landing page published to gh-pages (fixes a 404 at the site root)
certs/                     # public certs after init (root.crt, svc-int.crt, svc-chain.pem)
db/                        # OpenSSL ca ledger (index, serial, crlnumber, last-refresh)
spec.md                    # the design spec this repo implements (history, not runtime)
```
