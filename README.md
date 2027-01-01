# Chancery

> **Experimental branch `experimental/softhsm-ml-dsa` — not a Chancery release.**
> This branch adds one thing to `master`: a CA's **ML-DSA key can be generated and kept in the HSM token**. No SoftHSM release has ML-DSA yet, so the image of this branch builds SoftHSM from a pinned, unreleased upstream commit. **The branch was written with an AI coding assistant (Claude Code)** at the maintainer's request. It exists to be compared with SoftHSM's own release when that arrives, and is not meant to be merged as it stands. Read [ML-DSA keys in the HSM](#ml-dsa-keys-in-the-hsm-experimental-branch) before using it.

A web-based X.509 Certificate Authority management application built with Python and Flask.

> **Formerly `cert-manager`** (renamed in 2.12.0, no relation to the Kubernetes project). Old GitHub URLs redirect; container images now publish to `ghcr.io/guidorugo/chancery`. Two on-disk identifiers deliberately keep the old name so existing deployments upgrade in place: the default SQLite filename (`cert-manager.db`) and the SoftHSM token label (`PKCS11_TOKEN_LABEL=cert-manager`).

## Features

- **CA Management**: Create root and intermediate Certificate Authorities with RSA or EC keys, or import existing ones — PEM (single certificate or full chain), PKCS#12 bundles, encrypted private keys, and certificate-only imports for offline roots — and export them back out (chain bundle, private key, password-protected PKCS#12). CA names are unique among active CAs; a revoked CA's name can be given to its replacement
- **Certificate Issuance**: Generate certificates with SANs (DNS, IP, email, URI, and Microsoft UPN), key usage, extended key usage, and CRL Distribution Points
- **Search, filter and pagination**: The certificate, CSR and CA lists take a search box and status/CA/profile filters (CAs: type and key protection), page 50 rows at a time, and the dashboard counters link straight into the matching filtered view; the JSON API accepts the same `q`, `status`, `ca_id`, `profile`, `page` and `per_page` parameters
- **Certificate Detail View**: Full certificate details including Key Usage, Extended Key Usage, subject DN fields, requester, issuer (who signed/created it), and SANs
- **Certificate profiles**: Stored, server-enforced issuance policies (Preferences → Profiles). A profile fixes Key Usage / Extended Key Usage and can bound validity, key type and size, and SAN types; the built-ins (Web Server, Client Auth, Email/S-MIME, Code Signing, Custom) are editable, requesters can ask for one on a CSR, and each CA can be restricted to a set of profiles. Enforced for the API as well as the forms
- **Advanced Certificate Settings**: Collapsible UI with the profile selector, Key Usage and Extended Key Usage checkboxes (editable for the Custom profile), and editable CRL Distribution Points (auto-populated from hostname, user-overridable)
- **CSR Management**: Create or import Certificate Signing Requests, sign or reject them — the signing user is recorded and shown on the CSR and certificate
- **Revocation**: Revoke certificates with standard reasons, generate CRLs
- **Renewal and re-key**: One click (or `POST /certificates/<id>/renew`) issues a successor with the same subject, SANs, usages and profile — keeping the escrowed key so deployed material keeps working, or generating a fresh one; optionally revokes the old certificate as *superseded*. Successors are linked (`renewed_from_id`), the old certificate is flagged *Superseded*, and expiry reminders move to the successor
- **OCSP Responder**: Built-in OCSP endpoint for real-time certificate status checks; optionally signs responses with a short-lived **delegated responder certificate** (`OCSP_DELEGATED_RESPONDER`) so the CA key is used once a month instead of per request — the scheduler renews responders, the CA page shows their status with a *Rotate responder* button
- **Automatic CRL refresh**: A built-in scheduler regenerates every CA's CRL before it expires (no cron needed), an expired CRL is regenerated on the fly when downloaded, and CRL responses carry proper caching headers
- **Public Endpoints**: Unauthenticated access to CRL downloads and CA certificates
- **Monitoring**: `/health` liveness probe and an opt-in Prometheus `/metrics` endpoint (dedicated bearer token, minimal exposure)
- **Role-Based Access Control**: Admin and CSR User roles with enforced separation of duties
- **Audit Logging**: Every sensitive action logged with user, timestamp, IP, and details
- **User Management**: Admin UI for creating users, assigning roles, and managing accounts
- **Scoped API tokens**: `Authorization: Bearer chy_api_…` credentials for scripts and automation, created per user (Preferences → API Tokens, or `flask api-token`), with a subset of scopes (`read`, `issue`, `revoke`, `admin`), a mandatory expiry and one-click revocation — never more than the owner's role. Prefer them over Basic Auth for anything automated
- **Tamper-evident audit log**: every row is hash-chained and sealed by the scheduler, a daily anchor event carries the head hash to your webhook receiver, `flask audit verify` reports the first altered or missing row; the page filters and exports (CSV/JSON) with hashes, and optional retention archives old rows behind a checkpoint
- **ACME server (RFC 8555)**: certbot, acme.sh, lego, Caddy and friends enrol from your CA without a human — one directory per CA at `/acme/<ca_id>/directory`, `http-01` and `dns-01` validation (wildcard certificates included), accounts gated by admin-issued external account binding (EAB) keys by default, issuance through the CA's chosen certificate profile, revocation by the account or the certificate key. Off until `ACME_ENABLED=true` and the CA page's *Enable ACME* switch
- **Two-factor login (TOTP)**: Any user (local or LDAP) can enrol an authenticator app (RFC 6238, QR code or manual key) at *Two-factor* in the navbar; the login then asks for a 6-digit code after the password, with eight single-use recovery codes as the fallback. Codes are replay-protected and failed codes count toward the login lockout. `REQUIRE_2FA=admins|all` forces enrolment before anything else (and refuses Basic Auth until enrolled); an admin (or `flask users reset-2fa`) can clear a lost authenticator. Password changes, admin resets and any 2FA change log the account out of all other sessions
- **HTTP Basic Auth**: Stateless API access via `curl -u user:pass` for scripts and automation, alongside session-based browser auth
- **Dark Theme**: Light/dark mode toggle with OS-preference default and per-browser persistence
- **Security**: Private keys encrypted at rest with Fernet (PBKDF2-derived key, 600k iterations), session hardening, per-IP rate limiting and per-account login lockout (both on by default), insecure-default rejection plus a startup warning for short `SECRET_KEY` / `MASTER_PASSPHRASE` / PKCS#11 PIN values; the container runs as a non-root user with all capabilities dropped, `no-new-privileges`, a **read-only root filesystem** (tmpfs scratch for gunicorn, everything persistent under `data/`) and an HTTP access log on stdout
- **Minimal hardened image**: Alpine-based (~123 MB), digest-pinned, runs as non-root with all capabilities dropped; no `pip`, `bash`, or package manager extras in the runtime — scanned clean (0 known CVEs) at the v2.8.0 release
- **Forced first-login password change**: The bootstrap admin seeded from `ADMIN_PASSWORD` must set a new password before using the app, so the seed credential can't become permanent; the same applies to passwords an admin sets for other users (create / reset), which must also meet `MIN_PASSWORD_LENGTH`; self-service change-password for any local user
- **CA certificate re-issue and cross-signing**: Re-issue a CA's certificate for the *same* key (new serial and validity, identical subject, key identifier and extensions — every certificate it ever issued keeps validating), or have another CA cross-sign it so relying parties that trust the other hierarchy can validate yours too. Previous and cross-signed certificates are kept as alternates, served at `/public/ca/<id>/alt/<alt_id>.crt`, and chains can be exported via either path (`?via=<alt_id>`). Externally issued cross-certificates can be imported. Both operations are CA-creation events under dual control
- **Name Constraints**: A root or intermediate CA can carry an RFC 5280 Name Constraints extension (critical) — permitted and excluded subtrees as `DNS:example.com`, `IP:10.0.0.0/8`, `EMAIL:example.com`, `URI:example.com` — set at creation (Advanced) or read from an imported CA certificate. Chancery enforces them at issuance for the whole chain (SANs and a hostname-like Common Name; excluded wins), so a constrained CA can never sign a certificate that clients would reject
- **Certificate Policies**: A CA can declare the policy OIDs it issues under, each with an optional CPS URL (Advanced → *Certificate policies*, or read from an imported CA certificate). They are stamped on the CA certificate and inherited by every certificate it issues; a certificate profile can declare its own list, which then wins. Shown on the CA and certificate pages and in the JSON API
- **Key algorithms**: RSA (2048–8192), EC P-256/P-384/P-521, **Ed25519 / Ed448** (2.20.0) and — new in 3.9.0 — the **post-quantum** NIST algorithms: **ML-DSA-44 / 65 / 87** (FIPS 204 signatures) for CAs, certificates and CSRs, and **ML-KEM-768 / 1024** (FIPS 203 key encapsulation) for certificates the CA creates directly — see [Post-quantum keys](#post-quantum-keys-ml-dsa-and-ml-kem) for what works where. Classical CA keys live in software or in the PKCS#11 token (EdDSA included); post-quantum CA keys are software-only. Ed25519/Ed448 are for mTLS between modern stacks (Go, OpenSSL 3, rustls), SSH-style use and code signing; browsers and Windows Schannel do not accept them for TLS server certificates, and the forms say so. Any other algorithm (DSA, other curves, SLH-DSA, composite keys) is refused everywhere — generation, CSR upload, signing and CA import. Signature digests can be matched to the key (`SIGNATURE_HASH_POLICY=match-curve`: SHA-384 for P-384, SHA-512 for P-521, a configurable digest for RSA)
- **Hardware-backed keys (SoftHSM/PKCS#11)**: Enabled by default — CA signing keys can be held in a PKCS#11 token so they never enter application memory and cannot be exported; selectable per-CA (software stays the default backend), with a one-way migration for existing CAs and a drop-in path to a real hardware HSM
- **LDAP Login**: Optional LDAP/Active Directory authentication with group-to-role mapping and automatic user provisioning — configurable from the admin UI (Preferences → LDAP, with a live connection test) or via environment variables
- **Dual control (four-eyes)**: Opt-in mode (`DUAL_CONTROL_ENABLED`) where no single admin can both request and approve issuance — direct certificate creation is disabled in favour of the CSR flow, a CSR's creator cannot sign it, and a new CA must be approved by a different admin before it can issue anything; kicks in automatically once the instance is genuinely multi-user (or LDAP is enabled), with the bootstrap `admin` account exempt from all three restrictions as break-glass (so e.g. an LDAP outage can never block issuance); a CA awaiting approval is shown as **Pending approval** rather than *Active* until a second admin approves it. Since 3.4.0 the same rule covers **user management**: an account another admin creates, a promotion to admin and an admin's password reset all wait for a *different* admin's approval, and an account created or reset by admin X cannot approve X's work for `DUAL_CONTROL_COOLDOWN_HOURS` (24), so nobody can mint their own second pair of eyes
- **Webhook notifications**: POST selected audit events (certificate issued/revoked, CSR signed, CA created/approved, logins, …) as JSON to any HTTP endpoint (e.g. an n8n workflow) — configurable from the admin UI (Preferences → Webhooks, with a test button) or via `WEBHOOK_*` environment variables; optional HMAC-SHA256 body signature, fire-and-forget delivery that never blocks a request
- **Expiry events**: A daily scheduler pass reports each certificate and CA once as it enters the `CERT_EXPIRY_WARNING_DAYS` window (`certificate_expiring` / `ca_expiring`) and once more when it expires (`certificate_expired` / `ca_expired`) — audit-logged and delivered through the webhook like any other event, so a renewal reminder needs no external cron or polling
- **Version & update awareness**: The footer shows the running version; a cached, server-side check (on by default, disable for air-gapped deployments) flags in the footer when a newer GitHub release is available
- **API reference (OpenAPI 3.1 + Swagger UI)**: *API Reference* in the sidebar opens an interactive Swagger UI of the JSON API at `/api/docs`, generated from the live route map and filtered to your role; the machine-readable document at `/api/openapi.json` feeds code generators. *Try it out* runs real, audited calls with the API credential you enter (never your browser session). Behind login; `API_DOCS_ENABLED=false` removes it, `API_DOCS_TRY_IT_OUT=read|off` restricts the console

## PKCS Standards

The application implements the core PKCS (Public-Key Cryptography Standards) used in CA operations:

| Standard | Role in Chancery |
|----------|----------------------|
| **PKCS #1** | RSA keys and PKCS#1 v1.5 signatures (`sha256WithRSAEncryption`) |
| **PKCS #5** | PBKDF2-HMAC-SHA256 key derivation (600k iterations) for private-key encryption at rest |
| **PKCS #8** | Private-key serialization format for stored and exported keys (ML-DSA / ML-KEM keys in their seed form, RFC 9881 / RFC 9935) |
| **PKCS #9** | Attributes embedded in CSRs and PKCS#12 bundles |
| **PKCS #10** | Certificate Signing Requests — creation, upload, and signing |
| **PKCS #11** | Hardware token interface — the SoftHSM key backend (drop-in path to a real HSM) |
| **PKCS #12** | Password-protected import/export bundles for CAs and certificates (classical keys; post-quantum keys are exported as PEM) |

Fun fact: no software can claim *all* fifteen PKCS standards — #2 and #4 were
withdrawn in the 1980s (merged into #1), and #13 (elliptic-curve cryptography)
and #14 (pseudo-random number generation) were never published; ECC and PRNG
standardization happened in ANSI X9 / SEC / NIST documents instead.

## Quick Start

### Docker (recommended)

```bash
# 1. Generate local secrets + .env (master passphrase, a strong SECRET_KEY, a
#    random admin password, and the SoftHSM token PINs). Safe to re-run — it
#    never overwrites existing values.
./scripts/init-secrets.sh

# 2. (Optional) review .env for other settings, then build and run
docker compose up --build
```

The script prints the generated admin password (also saved as `ADMIN_PASSWORD`
in `.env`). Open `http://localhost:5000` and log in as `admin` with that
password — the app **requires you to set a new password on first login**. After
that the admin's password lives only in the database, so `ADMIN_PASSWORD` is
unused and can be deleted from `.env` (it is re-read only if the database is
reset to zero users). The app also **refuses to start** with the shipped
placeholder credentials, so this bootstrap step is required — a bare
`docker compose up` on a fresh clone fails on the missing
`secrets/master_passphrase` mount.

> **Back up `secrets/master_passphrase`.** It encrypts every CA private key — if
> you lose it, the keys are unrecoverable. Keep the same value across restarts
> and any hosts that share the data volume.

### Pre-built Image (GHCR)

A pre-built image is published to GitHub Container Registry on each `v*` release tag — **cosign-signed** (keyless, via GitHub OIDC) with **SLSA provenance** and an **SBOM**.

```bash
# Pull the latest image
docker pull ghcr.io/guidorugo/chancery:latest

# Run with the required environment variables
docker run -d \
  -p 5000:5000 \
  -v ./data:/app/data \
  -e SECRET_KEY=your-secret-key \
  -e MASTER_PASSPHRASE=your-passphrase \
  -e ADMIN_PASSWORD=your-initial-admin-password \
  -e DATABASE_URL=sqlite:////app/data/cert-manager.db \
  -e SESSION_COOKIE_SECURE=false \
  ghcr.io/guidorugo/chancery:latest
```

All five variables matter for a bare `docker run`: the app refuses to start with the placeholder `SECRET_KEY`/`MASTER_PASSPHRASE`, and with the placeholder `ADMIN_PASSWORD` when it would seed the first admin; `DATABASE_URL` must point inside the `/app/data` volume (the process runs as uid 1000 and cannot write anywhere else in the image); and `SESSION_COOKIE_SECURE` defaults to `true`, so drop that line once a TLS proxy is in front. This bare form does not wire up the SoftHSM backend — use `docker-compose.yml` for that (it sets all of the above for you).

You can also use the pre-built image with docker compose by commenting out the `build` line and uncommenting the `image` line in `docker-compose.yml`.

**Verify a release image** (signature + provenance/SBOM):

```bash
# Verify the keyless cosign signature (signed by the release workflow).
# Signatures are stored in the legacy tag format, so any cosign version works.
cosign verify ghcr.io/guidorugo/chancery:2.12.3 \
  --certificate-identity-regexp 'https://github.com/guidorugo/chancery/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Inspect the SLSA provenance / SBOM (BuildKit in-toto attestations in the index)
docker buildx imagetools inspect ghcr.io/guidorugo/chancery:2.12.3 --format '{{ json .Provenance }}'
docker buildx imagetools inspect ghcr.io/guidorugo/chancery:2.12.3 --format '{{ json .SBOM }}'
```

### Local Development

```bash
pip install -r requirements.txt
export SECRET_KEY=dev-secret
export MASTER_PASSPHRASE=dev-passphrase
flask --app "app:create_app()" run --debug
```

## Updating

Your data (`./data` — SQLite DB, encrypted CA keys, SoftHSM token) and secrets (`./secrets/`) live in volumes and **survive an update**. **Schema changes apply automatically on startup** (idempotent `ALTER TABLE`), so upgrading is just: fetch the new version and restart. Back up first:

```bash
cp -a data data.bak && cp -a secrets secrets.bak
```

**Docker (built from source):**

```bash
git pull
docker compose up -d --build      # rebuild; schema auto-migrates on boot
```

**Pre-built image (GHCR)** — if `docker-compose.yml` uses `image:` instead of `build:`:

```bash
docker compose pull
docker compose up -d
```

See **[UPGRADE.md](UPGRADE.md)** for the full guide: version-specific one-time steps, the read-only root filesystem note, and the behaviour-changing settings that are left off by default so you can adopt them deliberately. The footer shows an **"Update available"** badge when a newer GitHub release exists (on by default; set `UPDATE_CHECK_ENABLED=false` to disable the outbound check). Check the [release notes](https://github.com/guidorugo/chancery/releases) for any **one-time commands** a version needs (run them as the `app` user — see [CLI Commands](#cli-commands)) — e.g. after upgrading to **2.5.0**, correct the stored expiry on certificates issued by older versions:

```bash
docker compose exec -u app app flask certs recompute-expiry
```

Similarly, after upgrading to **2.11.0**, populate the new signer/issuer fields on
pre-existing CSRs and certificates from the audit log (idempotent, optional):

```bash
docker compose exec -u app app flask certs backfill-issuers --dry-run   # preview
docker compose exec -u app app flask certs backfill-issuers
```

Upgrading to **2.6.0** raises the auto-generated SoftHSM token PINs to 32 characters for *new* deployments; existing tokens keep their current PINs. To rotate an existing deployment to the stronger length, follow the **SoftHSM PIN migration** guide in the [v2.6.0 release notes](https://github.com/guidorugo/chancery/releases/tag/v2.6.0) — the user PIN rotates in place; the SO PIN needs a freshly-initialised token when it holds non-extractable keys.

## Running behind TLS (production)

The app serves plain HTTP; **terminate TLS with a reverse proxy** (finding E1). A ready-to-use Caddy example is in `deploy/`:

```bash
# 1. Set your hostname (a LAN-only name? see deploy/Caddyfile -> `tls internal`)
echo "PUBLIC_HOSTNAME=ca.example.com" >> .env

# 2. Bring it up: Caddy terminates HTTPS on 443; the app no longer exposes 5000
docker compose -f docker-compose.yml -f deploy/docker-compose.tls.yml up -d --build
```

The overlay enables `SESSION_COOKIE_SECURE=true`, `OCSP_URL_SCHEME=https`, `TRUSTED_PROXY_COUNT=1`, and pins `SERVER_NAME_FOR_OCSP` to your hostname (so issued certs' OCSP/CRL URLs are correct — see C4).

**TLS certificate — three options in `deploy/Caddyfile`:**
- **Public DNS name** (default): Caddy auto-provisions a Let's Encrypt certificate.
- **LAN-only name**: uncomment `tls internal` for Caddy's self-signed CA.
- **Bring your own**: put `cert.pem` (full chain, leaf first) + `key.pem` (unencrypted) in `deploy/tls/` (gitignored), uncomment the `tls /etc/caddy/tls/cert.pem /etc/caddy/tls/key.pem` line in `deploy/Caddyfile` and the matching `./deploy/tls` volume in `deploy/docker-compose.tls.yml`, then recreate. You own renewals — replace the files and `docker compose -f docker-compose.yml -f deploy/docker-compose.tls.yml restart caddy`.

## Usage

### 1. Create a Root CA

Go to **CAs > Create CA**, fill in the subject details, choose the key type (RSA 2048/3072/4096, EC P-256/P-384/P-521, Ed25519/Ed448, or the post-quantum ML-DSA-44/65/87), and set validity.

### 2. Issue a Certificate

Go to **Certificates > Create Certificate**, select the issuing CA, fill in subject and SANs. Expand **Advanced Settings** to choose a certificate profile (Web Server, Client Auth, Email/S-MIME, Code Signing) or manually configure Key Usage and Extended Key Usage. CRL Distribution Points are auto-populated based on the selected CA and can be manually overridden. The hostname is auto-detected from the browser request when `SERVER_NAME_FOR_OCSP` is not explicitly set.

### 3. Manage CSRs

Go to **CSRs > Create CSR** to generate or upload a CSR. Then sign it with a CA from the CSR detail page. The signing form also includes **Advanced Settings** for profile selection and extension customization.

### 4. Revoke & CRL

Revoke a certificate from its detail page. Generate a CRL from the CA detail page. Revoking refreshes the issuing CA's CRL immediately; if that refresh fails (token unreachable, passphrase mismatch) the revocation itself still stands and is audited — the page shows a warning and JSON clients get a `warning` field, and you regenerate the CRL from the CA page. A revoked CA publishes one final CRL that stays valid until the CA certificate expires, so old leaves keep validating as *revoked* rather than *CRL expired*.

### 5. Public Endpoints

| Endpoint | Description |
|----------|-------------|
| `/public/ca/<id>.crt` | Download CA certificate (PEM) |
| `/public/crl/<id>.crl` | Download CRL (DER) |
| `/public/crl/<id>.pem` | Download CRL (PEM) |
| `/public/ocsp/<id>` | OCSP responder (POST, DER) |
| `/public/ocsp/<id>/<base64-request>` | OCSP responder, RFC 6960 GET form (URL-encoded base64 of the DER request) |

### OCSP Testing

```bash
openssl ocsp \
  -issuer ca.pem \
  -cert cert.pem \
  -url http://localhost:5000/public/ocsp/1 \
  -resp_text
```

Both the POST form and the RFC 6960 GET form (`GET /public/ocsp/1/<url-encoded base64 request>`, what Windows CryptoAPI uses for small requests) are served. A request that is not valid DER gets an OCSP `malformedRequest` response at HTTP 200, not an HTTP error.

## ACME: automated issuance for certbot, acme.sh, lego, Caddy

Chancery speaks RFC 8555 so machines on your network can obtain and renew certificates from an internal CA without anyone clicking through the UI. Every CA gets its own directory:

```
http(s)://<chancery-host>/acme/<ca_id>/directory
```

**Switch it on.** Set `ACME_ENABLED=true` in `.env` (`docker compose up -d`), then open the CA page, tick *Enable ACME*, choose the certificate profile ACME certificates are issued under (Key Usage / EKU / validity bounds apply as for any signed CSR) and leave *Require EAB key* on. Issue one *external account binding* key per client (*New EAB key* on the CA page or `flask acme eab-create --ca-id <id> --name <label>`): you get a `kid` and a MAC key, shown once. A client registers its account with them; the key is single-use, and an unused key can be revoked. With *Require EAB key* off, any host that can reach the directory and prove control of a name may enrol — standard ACME semantics, so keep the switch on unless the network is closed.

**How validation works.** Every authorization offers both challenge types (`ACME_CHALLENGE_TYPES`, default `http-01,dns-01`) and the client picks one.
With **`http-01`** Chancery fetches `http://<name>/.well-known/acme-challenge/<token>` from the server itself, so the name must resolve *from the Chancery host* to the machine running the client, and port 80 (or `ACME_HTTP01_PORT`) must reach it. Loopback, link-local and the CA's own addresses are refused as targets; RFC 1918 addresses are fine.
With **`dns-01`** the client publishes a TXT record `_acme-challenge.<name>` holding the SHA-256 digest of the key authorization and Chancery looks it up: on the servers listed in `ACME_DNS_RESOLVERS` (every one of them must agree) or, when unset, through the container's own resolver. Point it at the authoritative server so no cache sits in between. A record that is not there yet leaves the challenge `processing`; each poll of the authorization or challenge by the client retries once `ACME_DNS01_RETRY_SECONDS` have passed, up to `ACME_DNS01_MAX_ATTEMPTS`, then the challenge fails and its `error` carries the last DNS answer. Without DNSSEC, whoever answers DNS for the CA can pass `dns-01` — the same trust class as `http-01` on a LAN.
**Wildcards** (`*.example.lan`) are accepted only when the CA's *Allow wildcard names (dns-01)* switch is on. They are proven with `dns-01` alone — the TXT record sits at the base name, `_acme-challenge.example.lan` — and one certificate then covers every name one label below the base, so pair the switch with a name-constrained CA when the reach should be bounded. The CA's name constraints are enforced when an order is placed, the profile when it is finalized.

**Clients.** Replace `ca.example.lan`, the CA id, `KID` and `HMAC` with yours; `ACME_BASE_URL` pins the directory's base URL when Chancery sits behind a proxy under another name.

```bash
# certbot (standalone on port 80)
certbot certonly --standalone --server https://ca.example.lan/acme/3/directory \
  --eab-kid KID --eab-hmac-key HMAC -d web.example.lan --email ops@example.lan --agree-tos

# acme.sh
acme.sh --register-account --server https://ca.example.lan/acme/3/directory --eab-kid KID --eab-hmac-key HMAC
acme.sh --issue --server https://ca.example.lan/acme/3/directory -d web.example.lan --standalone

# lego 5 (lego 4 takes the same flags before `run`, named --kid/--hmac)
lego run --server https://ca.example.lan/acme/3/directory --email ops@example.lan --accept-tos \
  --eab --eab.kid KID --eab.hmac HMAC --http -d web.example.lan
```

Caddy: `acme_ca https://ca.example.lan/acme/3/directory` plus `acme_eab { key_id KID mac_key HMAC }` in the global options, and trust the CA's certificate on the Caddy host.

**dns-01 and wildcards, worked example.** The client has to *write* the TXT record, which needs a DNS server with an update API. `examples/acme-dns01/` ships one: a compose overlay with a small authoritative BIND 9 next to Chancery, a TSIG key generated by `setup.sh`, and a private validation zone that only ever holds `_acme-challenge` records — your LAN's regular DNS is not involved. `docker compose -f docker-compose.yml -f examples/acme-dns01/docker-compose.yml up -d` starts it with `ACME_DNS_RESOLVERS=dns` already set; the README there walks through `nsupdate`, lego 5 (`--dns dnsupdate`), certbot (`dns-rfc2136`) and acme.sh (`dns_nsupdate`), and explains what the TSIG key authorizes. A network that already runs BIND, Knot, PowerDNS, Technitium or Windows DNS with dynamic updates needs only `ACME_DNS_RESOLVERS` pointed at it.

**Transport.** RFC 8555 requires the directory over HTTPS and certbot, lego and Caddy refuse a plain `http://` server (acme.sh tolerates it). Run Chancery behind TLS (`deploy/docker-compose.tls.yml`) for ACME even when you use the UI over plain HTTP, and trust the CA certificate (or the front-end's certificate) on the clients.

**Bookkeeping.** Certificates obtained through ACME carry `issuance_source: acme` in the JSON API; the audit log records `acme_account_created`, `acme_order_created`, `acme_challenge_validated` / `acme_challenge_failed`, `acme_certificate_issued`, `acme_certificate_revoked` and the admin actions `update_ca_acme`, `create_acme_eab_key`, `revoke_acme_eab_key` (all available as webhook events). The scheduler expires stale orders and prunes nonces hourly (`flask acme maintain` does it now). Under dual control, enabling ACME on a CA is the approved act: the CA's creator cannot switch it on; orders afterwards are automated issuance and need no second admin.

## Audit log: hash chain, anchors, export and retention

Every audit row is part of a **hash chain**: `entry_hash = SHA-256(prev_hash ‖ canonical row JSON)`, where `prev_hash` is the previous row's hash. Rows are written unsealed by whatever produced them and sealed in id order by the scheduler's lease holder on every tick (so several gunicorn workers cannot fork the chain); rows younger than `AUDIT_SEAL_GRACE_SECONDS` (5) or behind an id gap — an insert still in flight — wait for the next tick. Editing or deleting a row, or re-linking `prev_hash`, breaks the chain from that row on:

```bash
docker compose exec -u app app flask audit verify            # OK / BROKEN at #<id>: <reason>, exit 1 when broken
docker compose exec -u app app flask audit verify --from-id 1200
```

Once a day the scheduler appends an **`audit_anchor`** row (head id, head hash, sealed count). Subscribe to that event on the Webhooks page and the receiver (n8n, a mailbox, a ticket) holds an out-of-band record that a rewritten chain cannot satisfy. The Audit Log page shows the head, pending rows, the last anchor and checkpoint.

**Export and filters.** The page filters by date range, action (exact, or a prefix like `acme_*`), user, target and details text; *Export CSV* / *Export JSON* stream the filtered rows with their hashes (`GET /users/audit-log/export?format=csv|json|jsonl&from=&to=&action=&user=&target_type=&target_id=&q=`, every export is itself audited as `export_audit_log`). From the shell: `flask audit export --since 2026-09-01 --format csv --out /app/data/audit-sep.csv`.

**Retention.** `AUDIT_RETENTION_DAYS=0` (default) keeps everything. With a value, the daily `audit_prune` job archives sealed rows older than the window to `AUDIT_ARCHIVE_DIR` (default `<database directory>/audit-archive/audit-<first>-<last>-<timestamp>.jsonl`, hashes included, mode 0600), deletes them and appends an **`audit_checkpoint`** row carrying the last pruned id and hash — `flask audit verify` then starts from the checkpoint. Unsealed rows and anything after a gap are never pruned. `flask audit prune --dry-run` shows what would go.

## Two-factor authentication and recovering access

Any account can enrol an authenticator app at *Two-factor* in the navbar. `REQUIRE_2FA=admins` or `REQUIRE_2FA=all` in `.env` makes it mandatory for administrators or for everyone:

- **Enrol before you enforce.** The next login of every affected account becomes: password → *(new password, on a first login)* → enrol an authenticator → app. The bootstrap admin's very first login therefore changes the seed password first and enrols second. Nothing else is reachable until enrolment is done (logout and the enrolment page are).
- **Scripts.** An affected account is refused Basic Auth until it has enrolled, and an enrolled account is refused Basic Auth altogether — use a scoped API token (Preferences → API Tokens) for automation. Existing API tokens keep working.
- **No opt-out.** While the policy applies to an account, its owner cannot disable the second factor; only the recovery paths below clear it, and enrolment is forced again at the next login.

Recovery, from least to most drastic:

1. **Authenticator unavailable, recovery codes at hand:** sign in with a recovery code (each works once), then generate new codes on the Two-factor page. Chancery warns when two or fewer remain.
2. **Authenticator and codes lost:** another administrator presses *Reset two-factor* on the user's edit page (audit `totp_reset`). The user's sessions end; they enrol again at the next login.
3. **The only administrator locked out:** run the break-glass CLI in the container — `docker compose exec -u app app flask users reset-2fa <username>` — then log in and enrol again. `flask users unlock <username>` clears a brute-force lockout (failed codes count toward it), and a forgotten password is replaced with `flask users reset-password <username> --new-file <path|->` (the new password is read from a file or stdin, never from the command line; a change is forced at the next login). `ADMIN_PASSWORD` is not consulted once the first admin exists.

Turning enforcement off again (`REQUIRE_2FA=off`) keeps every enrolment in place; users may then disable their own second factor.

## Rotating the master passphrase

Every stored private key and secret (software CA keys, delegated OCSP responder keys, escrowed leaf keys, the LDAP bind password, the webhook secret, TOTP secrets, ACME external-account-binding keys) is wrapped under `MASTER_PASSPHRASE`. To move to a new passphrase without exporting anything:

```bash
# 1. generate the new value next to the old one (never on a command line)
openssl rand -base64 24 > secrets/master_passphrase.new && chmod 600 secrets/master_passphrase.new

# 2. re-wrap every ciphertext in one transaction (verifies the current passphrase first,
#    and each re-wrapped blob afterwards); add --dry-run to rehearse
docker compose exec -T -u app app flask keys rotate-passphrase --new-file - < secrets/master_passphrase.new

# 3. swap the secret file and recreate the container — do this right away: between
#    steps 2 and 3 the running app still holds the OLD passphrase and cannot decrypt
mv secrets/master_passphrase.new secrets/master_passphrase
docker compose up -d --force-recreate

# 4. confirm: open every stored ciphertext with the new passphrase
docker compose exec -u app app flask keys check-passphrase --all
```

Step 2 takes about a second for each stored key. The application stays usable meanwhile: the database is locked only for the final write, which takes milliseconds, and a key or secret the application stores or replaces while the command is still computing is re-wrapped as well (the command says how many, and the `rotate_passphrase` audit entry records it as `changed_meanwhile`). Up to 3.9.1 the write lock was held for most of the run, a dry run included: the scheduler logged `database is locked` and a request that had to write could fail. What no command can cover is a key the application stores *after* step 2 has finished and before step 3 — it would still be wrapped under the old passphrase — which is the second reason to do step 3 at once.

`check-passphrase` without options opens one ciphertext of each kind. That is quick, and it is what tells you, after a restore from backup or a move to another host, whether the running secret matches the database. **`check-passphrase --all`** opens every stored ciphertext, lists the rows the running passphrase does not open, and exits with an error when there are any. It takes about a quarter of a second for each stored key or secret, only reads, and takes no database lock, so it can run while the application is in use. It is the check to run after a rotation: it also finds a key the application stored between steps 2 and 3. HSM-backed CA keys live in the token and are not affected by the passphrase.

### A key left under an earlier passphrase

A stored key that the running passphrase does not open belongs to something that cannot be used: a CA that cannot sign (its CRL and every issuance fail), a certificate whose key cannot be exported. Two ways lead there. A key the application stored after `rotate-passphrase` had finished and before the container was recreated is still under the old passphrase. And up to release 3.9.1 a CA created or imported during the first seconds of a rotation kept its key under the old passphrase as well. The quick check does not see either unless that row happens to be the one it opens; `--all` does:

```text
Opening 8 stored ciphertext(s), about a quarter of a second each ...
certificate_authorities.private_key_enc          2 row(s)  FAIL          (CA private key)
    not opened: id 3
certificates.private_key_enc                     1 row(s)  ok            (escrowed leaf private key)
…
Error: The running MASTER_PASSPHRASE does not open 1 of the 8 stored ciphertexts (the rows are listed above); it opens the others. …
```

When nothing at all opens, the secret file itself is the wrong one, and the command says that instead.

Where such a CA has to sign, the application names the cause. Every request that needs its signature — issuing a certificate, signing a CSR, renewing, creating an intermediate under it, re-issuing a CA certificate, cross-signing with it, rotating its OCSP responder, *Generate CRL* — answers with it, for example *The certificate was not issued: the private key of CA 3 could not be decrypted with the running MASTER_PASSPHRASE*, and leaves one line in the log. `flask crl refresh` and `flask ocsp rotate-responders` print the same reason on their `FAILED` lines, write an audit entry (`crl_refresh_failed`, `ocsp_responder_failed`) and end with exit code 1, and the warning after a revocation or a re-issue carries it. The scheduler audits `crl_refresh_failed` with that reason (and `ocsp_responder_failed` when the delegated responder is on) once, when the failure starts or its reason changes, not at every pass. It goes on trying the CA every minute and logs one line each time, so the CRL is regenerated by itself within a minute of the repair; after a restart a CA that still fails is reported once more. The public endpoints answer as they always did — OCSP with HTTP 500, unless a delegated responder certificate of the CA is still valid and answers in its place; the CRL download with the last CRL, which is stale once it has expired — and log one line for each such request. Up to 3.11.0 the reason in those audit entries was empty, and the scheduler wrote one entry and one traceback a minute for as long as the CA stayed that way. Up to 3.11.1 the requests other than *Generate CRL* answered *An unexpected error occurred*, the public endpoints logged a traceback for every request, and `flask ocsp rotate-responders` wrote no audit entry and ended with exit code 0.

The rest of the application says so too (3.11.3):

- **ACME.** An order for such a CA ends `invalid`. The client is told that the server could not sign (`serverInternal`), without the cause: the cause is in the log, one line, and in the `acme_issuance_failed` audit entry. The client places a new order once the key is back. A revocation through ACME succeeds, and one line in the log says that the published CRL does not list the certificate yet — *Generate CRL*, or the scheduler's next pass after the repair, catches up.
- **Approving a pending CA** succeeds with a warning: *The CA was approved but its first CRL could not be generated: the private key of CA 3 could not be decrypted …*.
- **Exporting a private key** — the key or the PKCS#12 bundle of a CA or of a certificate — answers *The private key was not exported: the private key of CA 3 could not be decrypted …*, and `flask keys migrate-to-hsm` stops at such a CA with the same reason and exit code 1, before anything is changed for it.

Up to 3.11.2 the order stayed `processing` until it expired and every attempt logged a traceback, the failed CRL refresh of an ACME revocation was not recorded anywhere, the approval logged *Initial CRL generation failed* without a reason, and the exports and the migration ended with *Internal Server Error* and a traceback.

The key of a delegated OCSP responder can be left behind in the same way (the `certificate_authorities.ocsp_responder_key_enc` line of that output). OCSP requests for that CA are then answered with the CA key, and each of them leaves one line in the log that names the key, until the responder is replaced: `flask ocsp rotate-responders --ca-id N --force`, or *Rotate responder* on the CA page.

<details>
<summary>Re-wrapping such a row</summary>

The key is intact; it needs the passphrase it was stored under. Put that passphrase in `data/earlier_passphrase`, readable by the container's `app` user (uid 1000), copy the table, the column and the id from the output above into the first line of the script, and run:

```bash
docker compose exec -T -u app app python - <<'EOF'
TABLE, COLUMN, ROW_ID = "certificate_authorities", "private_key_enc", 0

from app import create_app
from app.extensions import db
from app.services import crypto_utils, passphrase_service

earlier = open("/app/data/earlier_passphrase", encoding="utf-8").read().strip()
app = create_app()
with app.app_context():
    model = next(m for m, _attr, column, _kind in passphrase_service.registered()
                 if m.__tablename__ == TABLE and column == COLUMN)
    row = db.session.get(model, ROW_ID)
    current = app.config["MASTER_PASSPHRASE"]
    blob = crypto_utils.rewrap(bytes(getattr(row, COLUMN)), earlier, current)
    assert crypto_utils.can_decrypt(blob, current)
    setattr(row, COLUMN, blob)
    db.session.commit()
    print("re-wrapped", TABLE, COLUMN, "id", ROW_ID)
EOF
```

It stops with an error, and writes nothing, unless the earlier passphrase opens that row. Afterwards delete `data/earlier_passphrase` and run `check-passphrase --all` again.

</details>

## Hardware-Backed Keys (SoftHSM / PKCS#11)

CA private keys are Fernet-encrypted files by default, but the **SoftHSM
PKCS#11 backend is enabled out of the box** so keys can instead live in a token
where they **never enter application memory** and are **non-exportable** — the
strongest protection for a trust anchor, and the same code path works with a
real hardware HSM later.

The Docker image bundles SoftHSM 2 (BSD-licensed), `docker-compose.yml` wires
up the PKCS#11 settings, and `scripts/init-secrets.sh` generates the two token
PINs (`secrets/pkcs11_user_pin`, `secrets/pkcs11_so_pin`); the entrypoint
initialises the token on first boot. So after the standard bootstrap step
nothing else is needed — the *Create CA* form simply offers HSM per-CA.

- **Per-CA choice**: with the token configured, the *Create CA* form shows a
  **Key Protection** selector (Software vs HSM). Leave `KEY_BACKEND=software`
  (default) to keep new CAs software-backed while still offering HSM per-CA, or
  set `KEY_BACKEND=softhsm` to make new CAs HSM-backed by default.
- **The CA detail page** shows the **Key Protection** row (Software / HSM) and
  hides the key/PKCS#12 export for HSM CAs (they cannot be exported).
- **Post-quantum CA keys**: no SoftHSM release implements an ML-DSA mechanism,
  so with a released module the form disables the HSM choice for an ML-DSA CA.
  *On this branch* the image carries a SoftHSM build that has ML-DSA, and the
  form offers HSM for it — see
  [ML-DSA keys in the HSM](#ml-dsa-keys-in-the-hsm-experimental-branch). The
  migration below skips ML-DSA CAs either way. An HSM-held CA can issue
  certificates for ML-DSA and ML-KEM keys whatever its own key type.
- **Migrate existing CAs** into the token (one-way — back up any key you might
  need to export first; import a CA in software then migrate if you want it in
  the HSM):

  ```bash
  docker compose exec -u app app flask keys migrate-to-hsm --dry-run         # preview
  docker compose exec -u app app flask keys migrate-to-hsm                   # migrate all (interactive confirmation)
  docker compose exec -u app app flask keys migrate-to-hsm --ca-id 3 --yes   # just one, unattended
  ```
- **No key without its CA** (3.11.3): a CA's key is generated before its
  certificate is signed. When the CA cannot be created after all — the parent
  could not sign, the parent's path length allows no sub-CA, the name was taken
  in the meantime — the key pair that was generated in the token is removed
  again. Up to 3.11.2 it stayed there, with no CA that refers to it.

<details>
<summary>Key pairs left in the token by 3.11.2 or older</summary>

They do no harm — nothing signs with them — and the application does not
remove them by itself. This lists every label in the token and marks the ones
no CA refers to (Chancery's own labels start with `ca-`; it reads only):

```bash
docker compose exec -T -u app app python - <<'EOF'
from pkcs11 import Attribute

from app import create_app
from app.models.ca import CertificateAuthority
from app.services.keybackend import pkcs11_session

app = create_app()
with app.app_context():
    known = {label for (label,) in CertificateAuthority.query.with_entities(CertificateAuthority.key_label) if label}
    with pkcs11_session.session_scope() as session:
        labels = sorted({obj[Attribute.LABEL] for obj in session.get_objects({})})
    for label in labels:
        print(label, "" if label in known else "  <- no CA refers to it")
EOF
```

To remove one of them, put its label in the first line. The script refuses a
label that a CA refers to; removing a key from the token cannot be undone, so
take a copy of `data/softhsm/` first:

```bash
docker compose exec -T -u app app python - <<'EOF'
LABEL = "ca-0123456789abcdef0123456789abcdef"

from app import create_app
from app.models.ca import CertificateAuthority
from app.services.keybackend import get_backend

app = create_app()
with app.app_context():
    assert CertificateAuthority.query.filter_by(key_label=LABEL).first() is None, "a CA refers to this key"
    print("removed", get_backend("softhsm").destroy_key(LABEL), "object(s) labelled", LABEL)
EOF
```

</details>

## ML-DSA keys in the HSM (experimental branch)

*Only on the branch `experimental/softhsm-ml-dsa`. Written with an AI coding
assistant (Claude Code). Not part of any release; no image of it is published.*

**What this branch has that `master` does not**

- The *Create CA* form and `POST /ca/create` accept **HSM** as Key Protection
  for `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, for a root and for an
  intermediate. The key pair is generated inside the token (`CKK_ML_DSA`,
  non-extractable). Everything that CA signs is signed there with `CKM_ML_DSA`
  — pure ML-DSA over the message, empty context, which is what RFC 9881
  specifies for X.509: its own certificate, the certificates it issues (for any
  subject key type), its CRLs, its OCSP responses or its delegated responder's
  certificate, re-issued and cross certificates.
- The image builds SoftHSM from one pinned upstream commit
  (`softhsm/SoftHSMv2` `76219bb6…`, `main` as of 27 December 2026, 78 commits
  after 2.7.0) instead of installing Alpine's `softhsm` 2.7.0 package. See the
  first stage of the `Dockerfile`. The image carries the module and
  `softhsm2-util` from that build; the helper tools Chancery never calls
  (`softhsm2-keyconv`, `softhsm2-dump-file`, `softhsm2-dump-db`) and the `sqlite`
  command-line package that Alpine's `softhsm` pulls in are left out. Everything
  else in the image is the same.
- Chancery **asks the token** what it can do (its mechanism list) instead of
  assuming it. On a released SoftHSM the same code behaves exactly like
  `master`: the HSM option is disabled for ML-DSA, the warning is shown, the
  API answers 400. So the Chancery side of this branch is safe on either module.

**What it still cannot do**

- **Move an existing ML-DSA key into the token.** `flask keys migrate-to-hsm`
  skips ML-DSA CAs here too, with the reason: the token needs the expanded
  private key, and the cryptography library keeps only the 32-byte seed. Where
  the key lives is decided when the CA is created.
- Hold an ML-KEM key (it cannot sign, so it is never a CA key) or offer SLH-DSA
  (the cryptography library has none).

**What to know before relying on it**

- **The key is held by unreleased code.** The SoftHSM build is a snapshot of
  upstream's development branch: not a release, not reviewed as one, and not
  packaged by Alpine. No scanner sees it in the image, because there is no
  package entry for it; advisories have to be followed at the upstream
  repository. Nothing bumps the pinned commit automatically.
- **A CA created this way works only with a module that has ML-DSA — there is
  no way back to a release image for it.** Every Chancery release carries
  SoftHSM 2.7.0. Measured by switching one deployment from 3.9.2 to this
  branch, back to 3.9.2 and forward again:
  - Under 3.9.2 such a CA cannot sign. Issuing and CRL generation are refused
    with the reason (HTTP 400, *ML-DSA-65 keys cannot be held in the HSM
    token…*). What it issued before stays valid: the certificates verify, and
    its certificate and last CRL are still served.
  - OCSP under 3.9.2: with the delegated responder
    (`OCSP_DELEGATED_RESPONDER=true`) the answers continue, signed by the
    responder certificate issued earlier, until that certificate is due for
    renewal. With the direct responder every OCSP request for such a CA is
    answered with **HTTP 500**.
  - From the moment its CRL is due for renewal (two days before it expires, by
    default) the scheduler of 3.9.2 logs the failure and writes a
    `crl_refresh_failed` audit entry for each such CA **at every tick, once a
    minute**; then the CRL expires.
  - Classical keys in the same token, and every other CA, work under either
    image and in both directions — including a classical key that 3.9.2
    created in the token after the ML-DSA keys were there.
  - SoftHSM 2.7.0 cannot list a token that holds ML-DSA objects: a search
    without a filter stops with `CKR_ATTRIBUTE_VALUE_INVALID`. Chancery always
    searches by label and is not affected; a tool that lists every object is.
    The script under *Key pairs left in the token by 3.11.2 or older* above is
    such a tool — it searches without a filter — so under a release image it
    is expected to stop the same way for such a token (not tried there); on
    this branch's image it lists the token, ML-DSA key pairs included.
  - Back on this branch's image everything signs again.
- **The token directory is the only copy of the key**, as for every HSM-held
  key: back up `data/softhsm/` together with the database.
- ML-DSA signatures are randomised, in the token as in the software backend, so
  two signatures of the same data differ. The tests therefore compare what is
  signed (byte for byte with the software backend) and verify the signature.

**Build and run**

```bash
git switch experimental/softhsm-ml-dsa
docker compose build      # compiles SoftHSM: about five minutes the first time
docker compose up -d
```

Then *Create CA* → Key Type `ML-DSA-65` → Key Protection **HSM**. The footer
shows the version with the suffix `+softhsm-ml-dsa`.

Tests: `tests/test_softhsm_ml_dsa.py`. The part that needs an ML-DSA key in a
token skips on a released SoftHSM and runs against this branch's build — in CI
that is the job `softhsm-ml-dsa`.

**When SoftHSM releases a version with ML-DSA** (upstream's milestone is 2.8.0)

This is the comparison the branch is kept for:

1. Run `tests/test_softhsm_ml_dsa.py` against the release
   (`CHANCERY_REQUIRE_ML_DSA_TOKEN=1` turns a missing mechanism into a failure).
   It passing means the mechanism, the key attributes and the signature form
   are what this branch was written against.
2. Open a token written by this branch's build with the release: do the ML-DSA
   CAs created here still sign? If not, those CAs need new keys.
3. Does the release import a private key from its seed? Then migration can be
   offered and the import refusal goes.
4. Once Alpine packages the release, the build stage in the `Dockerfile` goes
   and the image returns to `apk add softhsm`.
5. The capability check, the backend code and the tests can then go to `master`
   as they are — they only act when the module has the mechanism.

## Deprecated key algorithms: P-256 and Ed25519

On 30 December 2026 NIST published new statuses and dates for the public-key
algorithms in use today ([*Cryptographic Algorithm
Transitions*](https://csrc.nist.gov/projects/crypto-transitions); the page says
they supersede the transition guidance of SP 800-131A and IR 8547), the same day
a joint US-government statement advised moving off elliptic curves other than
P-384 and P-521 on an accelerated timeline:

| Algorithm | NIST status |
|-----------|-------------|
| Elliptic curves smaller than 384 bits — **P-256**, **Ed25519** | **deprecated now**, disallowed after 31 December 2027 (a signature made until then stays verifiable) |
| RSA 2048 and larger, P-384, P-521, Ed448 | acceptable through 2028, deprecated from 2029; planned to be disallowed, like every quantum-vulnerable public-key algorithm, after 31 December 2032 |
| ML-DSA, ML-KEM | acceptable |

Since 3.10.0 Chancery says so wherever a key is chosen or approved:

- the **Key type** block of the *Create CA*, *Create Certificate* and *Create CSR*
  forms shows a warning as soon as EC 256 or Ed25519 is selected;
- the **Sign CSR** page warns when the key in the request is one of the two, and
  the **Renew** page warns that a renewal keeps the key type;
- CA and certificate pages carry a *Deprecated algorithm* badge next to such a key.

These are notices, not a policy: **nothing is refused**, existing CAs and
certificates are untouched, and the API accepts the same values as before (the
API reference carries the same note on `key_size`). To actually stop issuing for
such keys, use certificate profiles: a profile can limit the key types and the EC
curve sizes it accepts, and a CA can be limited to a list of profiles. Profiles
do not govern the key of a CA itself. NIST says it will update its page as
research is assessed — the dates Chancery shows are the ones published on
30 December 2026.

For a new CA that must outlive 2027 the choices are RSA, P-384, P-521 or Ed448
(which the HSM can hold, and which are deprecated from 2029) or ML-DSA (which a
released SoftHSM cannot hold; the build of this branch can — see
[ML-DSA keys in the HSM](#ml-dsa-keys-in-the-hsm-experimental-branch)).

## Post-quantum keys: ML-DSA and ML-KEM

Since 3.9.0 Chancery offers the two NIST post-quantum families its cryptography
library implements (pyca/cryptography 51). They sit in the same *Key type*
dropdowns as RSA, EC and Ed25519; there is no feature flag, and nothing changes
for existing CAs or certificates.

| Key type | Standard | What it is | Offered for |
|----------|----------|------------|-------------|
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | FIPS 204; X.509 profile RFC 9881 | Signatures (NIST security categories 2 / 3 / 5) | Root and intermediate CAs, certificates, generated and uploaded CSRs, renewal and re-key, CRLs and OCSP (the delegated responder takes the CA's algorithm), CA re-issue and cross-signing, ACME orders (through the CSR) |
| `ML-KEM-768`, `ML-KEM-1024` | FIPS 203; X.509 profile RFC 9935 | Key encapsulation (categories 3 / 5) | Certificates made with **Create Certificate** only, and their renewal / re-key |

How they behave:

- **No size to pick.** The parameter set is the name, so the size selector is
  disabled and the API ignores `key_size`. The `key_size` Chancery stores and
  reports is the public key's length in bits: 10496 / 15616 / 20736 for ML-DSA,
  9472 / 12544 for ML-KEM.
- **No digest.** ML-DSA signs the message itself ("pure" ML-DSA, RFC 9881), as
  Ed25519 does, so `SIGNATURE_HASH_POLICY` does not apply to an ML-DSA CA.
- **Bigger objects.** An ML-DSA-65 certificate is about 5.7 kB where an RSA-2048
  one is 1 kB; 3.3 kB of that is the signature (2.4 kB for ML-DSA-44, 4.6 kB for
  ML-DSA-87), and every CRL and OCSP response an ML-DSA CA signs carries one.
- **Mixed hierarchies work in every direction.** A classical root can sign an
  ML-DSA intermediate, an ML-DSA CA can issue RSA / EC / Ed25519 certificates,
  and a CA can be cross-signed between the two worlds — which is how a migration
  with relying parties moving at different speeds is run. A chain is only as
  strong as its weakest signature, though: it resists a quantum attacker when
  *every* CA in it has an ML-DSA key.
- **Key Usage follows the algorithm.** An ML-DSA certificate carries
  `digitalSignature` (plus `contentCommitment` when asked for) and never an
  encipherment or agreement usage; an ML-KEM certificate carries
  `keyEncipherment` alone (RFC 9881 §5, RFC 9935 §5). A profile written for RSA
  — *Web Server* lists `digitalSignature` + `keyEncipherment` — therefore yields
  `digitalSignature` only for an ML-DSA key. The forms grey out the usages the
  selected key type cannot carry, and a request that leaves nothing usable (an
  ML-KEM key under *Client Auth*) is refused with the reason. Extended Key Usage
  is not touched.
- **ML-KEM is for certificates the CA creates.** A KEM key cannot sign, so it
  cannot be a CA key and cannot produce a CSR (a request is signed with its own
  key). *Create Certificate* generates and escrows the key; download it as PEM.
  Such a certificate is for protocols that encrypt to a recipient's certificate
  (CMS / S/MIME with `KEMRecipientInfo`). TLS does not use one: its ML-KEM key
  exchange is ephemeral and needs no certificate.

Limits — all inherited from the libraries, none of them a policy choice:

- **Software backend only for CA keys — with a released SoftHSM.** No SoftHSM
  release implements an ML-DSA mechanism, so there a post-quantum CA key is a
  Fernet-encrypted software key: the *Create CA* form says so in a warning when
  an ML-DSA type is selected (3.10.0) and disables the HSM option, the CA's page
  repeats it next to *Key Protection*, the API answers 400 for
  `key_backend=softhsm`, and `flask keys migrate-to-hsm` skips such CAs. *This
  branch's image is the exception* — see
  [ML-DSA keys in the HSM](#ml-dsa-keys-in-the-hsm-experimental-branch). An
  HSM-held CA can **issue** for ML-DSA and ML-KEM keys whatever its own key
  type.
- **No PKCS#12.** The library cannot write these keys into a PKCS#12 bundle, so
  the certificate and the key are exported as PEM (the PKCS#12 controls are
  replaced by a note; the API refuses the export). For the same reason an
  ML-DSA CA is imported from its PEM certificate and key, not from a `.p12`.
- **Private keys use the seed form** — the encoding RFC 9881 and RFC 9935
  recommend: the 32 bytes (ML-DSA) or 64 bytes (ML-KEM) the whole key is derived
  from — at rest and on export. CA import also accepts what
  `openssl genpkey -algorithm ML-DSA-65` writes by default (seed plus expanded
  key) and keeps the seed. A key stored as the *expanded key only* cannot be
  imported, because the seed cannot be recovered from it, and an **encrypted**
  key must already be in the seed form, since Chancery cannot look inside it.
  OpenSSL writes that form when the option is on the command that writes the
  key (re-encoding a seed-only key without it expands it again):

  ```bash
  openssl pkey -in ca.key -provparam ml-dsa.output_formats=seed-only -aes256 -out ca-seed.key
  ```
- **Not offered:** SLH-DSA (FIPS 205), ML-KEM-512 and composite / hybrid keys.
  The library does not implement them; a CSR or CA certificate that uses one is
  refused with *Unsupported key algorithm*.
- **Profiles keep their key-type lists.** A profile that restricts key types
  lists them explicitly, so one saved before 3.9.0 does not allow the new types
  until you tick them under *Preferences → Profiles*. Profiles that allow any
  key type (the built-ins, unless edited) accept them at once.

Whoever verifies an ML-DSA certificate needs a stack that implements the final
FIPS 204 algorithm and its RFC 9881 encoding. OpenSSL has it since 3.5; support
in browsers and operating-system TLS stacks is recent and uneven, and no
publicly trusted CA issues such certificates, so test the clients you depend on
and keep a classical hierarchy for everything else. With OpenSSL 3.5 or newer:

```bash
openssl x509 -in cert.pem -noout -text | grep 'Public Key Algorithm'      # ML-DSA-65
openssl verify -CAfile root.pem -untrusted intermediate.pem cert.pem
openssl ocsp -issuer ca.pem -cert cert.pem -CAfile ca.pem -url http://localhost:5000/public/ocsp/1
```

## Subscriber keys & escrow

> **How private keys are handled.** *Create Certificate* generates the subscriber keypair **server-side** and **escrows** it — stored **encrypted at rest** (Fernet + PBKDF2-HMAC-SHA256, 600k iterations, per-record salt; never plaintext, not cached in memory) and re-downloadable. Convenient for server/TLS certificates you operate yourself.
>
> For **client-auth, S/MIME email, and code-signing** certificates — where the subscriber should be the *only* holder of the key — use **Sign CSR** instead: generate the key on the subscriber's side (ideally in their own token/HSM) and submit a CSR; the app signs it **without ever seeing the private key**.
>
> The **SoftHSM** backend protects the **CA signing key**, not subscriber/leaf keys, so it does not remove escrow — CSR-based issuance is the escrow-free path.

## API Reference

Authenticate programmatic clients with a **scoped API token** (`Authorization: Bearer chy_api_…`, Preferences → API Tokens) rather than Basic Auth: a token carries only the scopes it was given (`read`, `issue`, `revoke`, `admin`), expires, and can be revoked without touching the account password. Basic Auth keeps working — except for an account with two-factor authentication enabled, which is refused with a JSON 403 pointing at API tokens (a bare password must not open an account that asks for a second factor in the browser).

Chancery is a web application with form-based (HTML) endpoints. All authenticated routes use session cookies set at login. Public endpoints require no authentication.

### Interactive documentation (Swagger UI)

Signed-in users find **API Reference** in the sidebar (`/api/docs`): a Swagger UI of every JSON, public and binary endpoint, generated from the running application's route map, so it cannot drift from the code (a test fails when a route is neither documented nor explicitly excluded, and every response schema is validated against the real serializers). The machine-readable OpenAPI 3.1 document is at `GET /api/openapi.json` (same credentials — session, Basic Auth or an API token with the `read` scope) for code generators and API tooling.

- **The document is filtered to your role**: a requester does not see administrator-only operations. Every operation carries `x-chancery-role` and `x-chancery-scope` (the API-token scope it needs).
- **Try it out uses explicit credentials only.** Click *Authorize* and paste an API token (recommended) or a username/password; the page never sends your browser session (and asks for `application/json` unless you pick another response media type), so a call without *Authorize* is a `401`, and nothing you enter is persisted. Calls are real and audited like any API request.
- **Operations marked *returns private-key material*** (CA key / PKCS#12 export, escrowed-key download) show the key in the response panel — use `curl` for those unless that is what you intend.
- **Browser-only actions are not in the document**: login/2FA flows, the HTML forms (`GET …/create`) and the user-management writes that answer with an HTML redirect (create/edit/deactivate/reset password, LDAP and webhook settings). They are listed in the tables below. The ACME protocol endpoints (`/acme/<ca_id>/…`, JWS-authenticated per RFC 8555) are left out as well — ACME clients drive them, not people; see the ACME section.
- **Deployment switches**: `API_DOCS_ENABLED=false` makes both routes `404` for everyone and hides the sidebar entry; `API_DOCS_TRY_IT_OUT=read` limits the console to `GET`, `off` makes the page documentation-only.
- **Security**: the Swagger UI bundle and stylesheet are loaded from jsdelivr pinned to an exact version with sub-resource integrity (the same origin Bootstrap already comes from — the Content-Security-Policy is unchanged), the page has no URL input and ignores `?url=` query configuration, the document contains nothing from the database or the request (no CA names, no hostnames, no `servers` entry), and the routes are rate-limited and subject to the forced password-change / 2FA gate like every other page.

### Authentication

#### HTTP Basic Auth (recommended for scripts/automation)

All authenticated endpoints support HTTP Basic Auth — no session or CSRF token needed:

```bash
# Simple access with Basic Auth
curl -u admin:admin http://localhost:5000/ca/

# POST requests work without CSRF tokens
curl -u admin:admin -X POST http://localhost:5000/ca/1/crl
```

Basic Auth works for local and LDAP accounts alike. To keep the per-request cost low, successfully verified credentials are cached in process memory for a short TTL (`BASIC_AUTH_CACHE_TTL_SECONDS`, default 60 seconds; set `0` to disable). A cache hit skips the LDAP bind / password-hash check but still re-reads the user record, so deactivations apply immediately.

#### JSON responses (content negotiation)

Data endpoints return **JSON** when the caller is an API client — it authenticated with **Basic Auth**, or sent **`Accept: application/json`** — and HTML otherwise, so the same URLs back the web UI and a JSON API.

- **Reads** — `GET /ca/`, `/ca/<id>`, `/certificates/`, `/certificates/<id>`, `/csr/`, `/csr/<id>`, `/users/`, `/users/audit-log`, `/` — return the resource(s) as JSON.
- **Writes** — `POST /ca/create`, `/ca/<id>/approve`, `/ca/<id>/revoke`, `/ca/<id>/crl`, `/certificates/create`, `/certificates/<id>/revoke`, `/csr/create`, `/csr/<id>/sign`, `/csr/<id>/reject` — take the same form fields and return the created/updated resource (`201`/`200`); validation and not-found errors return `{"error": "..."}` with a `4xx` status.

```bash
# Basic Auth implies JSON
curl -u admin:PASSWORD http://localhost:5000/ca/

# ...or force JSON with an Accept header
curl -u admin:PASSWORD -H "Accept: application/json" http://localhost:5000/certificates/1

# Create a CA — form fields in, JSON out
curl -u admin:PASSWORD -H "Accept: application/json" \
  -d "mode=generate&name=api-root&cn=API Root&key_type=EC&key_size=256&ca_type=root&validity_days=3650" \
  http://localhost:5000/ca/create
```

Request bodies stay form-encoded (`-d field=value`); only the *response* is negotiated. Downloads (`/ca/<id>/download`, `/public/...`) always return the certificate/CRL/PKCS#12 bytes, and secret fields (private keys, password hashes) are never included in JSON. User-management writes remain form-based (admin console).

#### Session Cookies (browser / legacy)

Alternatively, authenticate via session cookie:

```bash
# Login and save session cookie
curl -c cookies.txt -X POST http://localhost:5000/auth/login \
  -d "username=admin&password=admin"

# Use session cookie for subsequent requests
curl -b cookies.txt http://localhost:5000/ca/
```

### Roles

| Role | Access |
|------|--------|
| `admin` | Full access: CAs, certificates, CSR signing/rejection, user management, audit log |
| `csr_requester` | Create/upload CSRs, view own CSRs and certificates issued from them |

### Public Endpoints (no authentication)

These endpoints are designed for automated consumption by PKI clients, browsers, and OCSP validators.

| Method | Endpoint | Content-Type | Description |
|--------|----------|-------------|-------------|
| GET | `/public/ca/<ca_id>.crt` | `application/x-pem-file` | Download CA certificate (PEM) |
| GET | `/public/crl/<ca_id>.crl` | `application/pkix-crl` | Download CRL (DER) |
| GET | `/public/crl/<ca_id>.pem` | `application/x-pem-file` | Download CRL (PEM) |
| POST | `/public/ocsp/<ca_id>` | `application/ocsp-response` | OCSP responder (send DER-encoded OCSP request) |
| GET, POST | `/acme/<ca_id>/…` | `application/json`, `application/problem+json` | ACME directory, nonces, accounts, orders, authorizations, challenges (`http-01`, `dns-01`), certificates and revocation (RFC 8555, JWS-authenticated; 404 unless `ACME_ENABLED` and the CA has ACME on) |

```bash
# Download a CA certificate
curl -O http://localhost:5000/public/ca/1.crt

# Download a CRL
curl -O http://localhost:5000/public/crl/1.crl

# OCSP query with OpenSSL
openssl ocsp \
  -issuer ca.pem -cert cert.pem \
  -url http://localhost:5000/public/ocsp/1 \
  -resp_text
```

### Authenticated Endpoints

All authenticated endpoints support HTTP Basic Auth or session cookies (see [Authentication](#authentication) above). CSRF tokens are required for session-based POST requests but are not needed when using Basic Auth.

#### Listing: search, filter, pagination

The three list endpoints (`GET /ca/`, `GET /certificates/`, `GET /csr/`) accept the same query parameters as the pages:

| Parameter | Applies to | Values |
|-----------|------------|--------|
| `q` | all | substring of common name / serial / SAN (CAs: name / common name / serial) |
| `status` | certificates | `active`, `revoked`, `expiring`, `expired` |
| `status` | CSRs | `pending`, `approved`, `rejected` |
| `status` | CAs | `active`, `revoked`, `expired`, `pending`, `cert-only` |
| `ca_id`, `profile` | certificates, CSRs | issuing CA id; profile key or id |
| `type`, `backend` | CAs | `root`/`intermediate`; `software`/`softhsm` |
| `page`, `per_page` | all | pagination (default 50 per page, max 500) |

Without `page`/`per_page` the JSON response stays a bare array (unchanged for existing scripts); with either, it is `{"items": [...], "page": 1, "per_page": 50, "total": 123, "pages": 3}`.

```bash
curl -u admin:PASSWORD "http://localhost:5000/certificates/?status=expiring&page=1&per_page=25"
```

#### CA Management (admin only)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/ca/` | List all Certificate Authorities |
| GET, POST | `/ca/create` | Create or import a CA; `key_type` is `RSA`, `EC`, `ED25519`, `ED448` or `ML-DSA-44` / `-65` / `-87` (`key_size` is ignored for the last five; a post-quantum key needs `key_backend=software`); `nc_permitted` / `nc_excluded` (one `DNS:`/`IP:`/`EMAIL:`/`URI:` entry per line) set Name Constraints; `certificate_policies` (one `OID [CPS URL]` per line) sets Certificate Policies |
| POST | `/ca/detect-parent` | Detect parent CA for an imported certificate (JSON response) |
| GET | `/ca/<ca_id>` | View CA details |
| POST | `/ca/<ca_id>/approve` | Approve a pending CA (dual control); while the mode is active the approver must not be the CA's creator |
| POST | `/ca/<ca_id>/ocsp-responder/rotate` | Issue a new delegated OCSP responder certificate now (F7) |
| POST | `/ca/<ca_id>/reissue` | Re-issue the CA certificate for the same key (`validity_days` optional; F11). Pending under dual control |
| POST | `/ca/<ca_id>/cross-sign` | Cross-certificate for this CA's key issued by `issuer_ca_id` (`validity_days` optional). Pending under dual control |
| POST | `/ca/<ca_id>/certificates/import` | Attach an externally issued cross-certificate for this CA's key (`cert_pem`) |
| POST | `/ca/<ca_id>/certificates/<alt_id>/approve`, `…/delete` | Approve (different admin under dual control) or remove an alternate certificate |
| GET | `/public/ca/<ca_id>/alt/<alt_id>.crt` | No auth: An approved alternate CA certificate (previous primary or cross-certificate) |
| GET, POST | `/ca/<ca_id>/revoke` | Revoke a CA (also the way to discard an unwanted pending CA) |
| POST | `/ca/<ca_id>/crl` | Generate a new CRL |
| POST | `/ca/<ca_id>/acme` | ACME settings of the CA — form fields `acme_enabled`, `acme_require_eab`, `acme_allow_wildcards` (checkbox values) and `acme_profile` (profile key); under dual control the CA's creator cannot switch it on |
| POST | `/ca/<ca_id>/acme/eab` | Issue an external account binding key (`name` optional); the MAC key is returned once |
| POST | `/ca/<ca_id>/acme/eab/<key_id>/revoke` | Revoke an unused EAB key |
| POST | `/ca/<ca_id>/profiles` | Per-CA profile allow-list: repeat `allowed_profiles=<key>` for each permitted profile, none = any |
| GET, POST | `/ca/<ca_id>/download` | Export CA. `pem`/`chain` via GET; `key`/`pkcs12` are **POST-only** (private-key material). `pkcs12` needs a `password` **form** field and is not available for an ML-DSA CA (use `key`); `format=chain&via=<alt_id>` builds the chain through an alternate certificate |

#### Certificate Management

| Method | Endpoint | Role | Description |
|--------|----------|------|-------------|
| GET | `/certificates/` | Any | List certificates (admin sees all, CSR users see those issued from their own CSRs) |
| GET, POST | `/certificates/create` | Admin | Issue a new certificate (disabled while dual control is active — use the CSR flow); `key_type` as for a CA plus `ML-KEM-768` / `ML-KEM-1024` |
| GET | `/certificates/<cert_id>` | Any | View certificate details (CSR users: own only) |
| GET, POST | `/certificates/<cert_id>/revoke` | Admin | Revoke a certificate |
| GET, POST | `/certificates/<cert_id>/renew` | Admin | Issue a successor (F9): form/JSON fields `validity_days` (default: the original window), `rekey` (escrowed-key certificates only), `revoke_old` (reason `superseded`), `force` (renew again although a renewal exists — otherwise 409); JSON answers 201 with the new certificate plus `old_id`. Under dual control a CSR-lineage renewal counts as signing (requester ≠ renewer) and an escrowed-key renewal as direct creation |
| GET, POST | `/certificates/<cert_id>/download` | Any (own) | Download certificate: `?format=pem\|der\|fullchain\|chain` via GET (`fullchain` = leaf → intermediates → root, `chain` = issuers only); `pkcs12` is **POST-only** with a `password` form field, so key material never appears in a URL (not available for ML-DSA / ML-KEM keys — use `download-key`); `fullchain`/`chain` accept `via=<alt_id>` to route through a cross-signed CA certificate |
| POST | `/certificates/<cert_id>/download-key` | Admin | Download the escrowed private key (PEM, **POST-only**) |

```bash
# Download a certificate in PEM / DER format
curl -u admin:PASSWORD -o cert.pem "http://localhost:5000/certificates/1/download?format=pem"
curl -u admin:PASSWORD -o cert.der "http://localhost:5000/certificates/1/download?format=der"

# Full chain (leaf + issuers) or just the issuing chain
curl -u admin:PASSWORD -o fullchain.pem "http://localhost:5000/certificates/1/download?format=fullchain"
curl -u admin:PASSWORD -o chain.pem "http://localhost:5000/certificates/1/download?format=chain"

# PKCS#12 bundle and private key are POST-only (Basic Auth needs no CSRF token)
curl -u admin:PASSWORD -X POST -d "format=pkcs12&password=changeit" -o cert.p12 http://localhost:5000/certificates/1/download
curl -u admin:PASSWORD -X POST -o cert.key http://localhost:5000/certificates/1/download-key
```

#### CSR Management (all authenticated users)

| Method | Endpoint | Role | Description |
|--------|----------|------|-------------|
| GET | `/csr/` | Any | List CSRs (admin sees all, CSR users see own) |
| GET, POST | `/csr/create` | Any | Create or import a CSR (`key_type` as for a CA; an uploaded CSR may carry any of those keys) |
| GET | `/csr/<csr_id>` | Any | View CSR details (CSR users can only view own) |
| GET, POST | `/csr/<csr_id>/sign` | Admin | Sign a pending CSR |
| POST | `/csr/<csr_id>/reject` | Admin | Reject a pending CSR |

#### User Management (admin only)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/users/` | List all users |
| GET, POST | `/users/create` | Create a new user |
| GET, POST | `/users/<user_id>/edit` | Change user role |
| POST | `/users/<user_id>/toggle-active` | Activate or deactivate a user |
| GET, POST | `/users/<user_id>/reset-password` | Reset a user's password |
| POST | `/users/<user_id>/reset-2fa` | Clear a user's second factor (lost authenticator) and log out their sessions; 409 if not enabled |
| POST | `/users/<user_id>/approve` | Approve a pending account / promotion (dual control: a different admin than the one who set it up, cool-down applies; 409 when nothing is pending) |
| GET | `/users/audit-log` | View audit log (paginated, `?page=N`, filters `from`, `to`, `action`, `user`, `target_type`, `target_id`, `q`) |
| GET | `/users/audit-log/export` | Stream the audit log with the same filters (`?format=csv\|json\|jsonl`; audited) |
| GET, POST | `/users/profiles`, `/users/profiles/new`, `/users/profiles/<profile_id>/edit`, `…/toggle`, `…/delete` | Certificate profiles admin: list, create, edit, enable/disable, delete (built-ins and referenced profiles cannot be deleted) |
| GET, POST | `/users/ldap` | View/save LDAP settings (POST `action=test` runs a live connection test) |
| POST | `/users/ldap/reset` | Remove saved LDAP settings (revert to env config) |
| GET, POST | `/users/webhooks` | View/save webhook notification settings (POST `action=test` sends a test event) |
| GET, POST | `/users/api-tokens` | Any signed-in user. List (admins: all) or create API tokens; a created token's secret is returned once (`token` in the JSON body) |
| POST | `/users/api-tokens/<id>/revoke` | Revoke an API token (own; admins: any) |
| POST | `/users/webhooks/reset` | Remove saved webhook settings (revert to env config) |

#### Dashboard & Auth

| Method | Endpoint | Role | Description |
|--------|----------|------|-------------|
| GET | `/` | Any | Dashboard (role-conditional stats) |
| GET, POST | `/auth/login` | None | Login page |
| GET, POST | `/auth/change-password` | Any (local accounts) | Self-service password change; forced on first login for the seeded admin |
| GET, POST | `/auth/2fa` | — | Second step of the login for a 2FA-enabled account (TOTP or recovery code; the pending step expires after 5 minutes) |
| GET, POST | `/auth/2fa/setup` | Any | Enrol an authenticator (QR / manual key, confirm one code, recovery codes shown once) or view the status |
| POST | `/auth/2fa/disable` | Any | Turn 2FA off (password for local accounts + a current code or recovery code) |
| POST | `/auth/2fa/recovery-codes` | Any | Regenerate the recovery codes (a current code is required; the old codes stop working) |
| POST | `/auth/logout` | Any | Logout (POST-only, CSRF-protected) |

## Demo data

`scripts/seed_demo.sh` fills an instance with a realistic spread of demo CAs, certificates and CSRs (every lifecycle state, one SoftHSM-backed CA when the token is available) by running `scripts/seed_demo.py` inside the container:

```bash
./scripts/seed_demo.sh                    # create the demo objects
./scripts/seed_demo.sh --reset            # remove and recreate them
./scripts/seed_demo.sh --remove           # delete them (and anything a demo CA issued)
./scripts/seed_demo.sh --remove --force   # also delete real CAs chained under a demo CA
CONTAINER=my-app-1 ./scripts/seed_demo.sh # override the auto-detected container (name or id)
```

The wrapper finds the `app` container of the compose project it lives in, so the project name (`chancery-app-1`, `cert-manager-app-1`, …) does not matter; `--help` works without Docker. Everything it creates is tagged (`Demo …` CA names, `*.demo.example.com` CNs). `--remove` deletes only those, plus certificates and CSRs that a demo CA issued (a certificate cannot outlive its CA) — they are listed. A non-demo CA chained under a demo CA makes `--remove` refuse unless `--force` is given.

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

The SoftHSM differential tests need `softhsm2` on the host (`apt install softhsm2`) and skip cleanly without it; CI installs it. The Docker image runs Python 3.14, so for full parity run the suite inside the pinned `python:3.14-alpine3.25` base image (the digest in the `Dockerfile`) rather than a host interpreter.

## CLI Commands

Operational commands run through the Flask CLI inside the container. Run them **as the `app` user**: the container starts as root only to fix the data volume's ownership and then drops to `app` (uid 1000); with all capabilities dropped, root cannot read the `0600` secret files, so a plain `docker compose exec app flask …` fails with `PermissionError: … /run/secrets/master_passphrase`.

| Command | Purpose |
|---------|---------|
| `flask certs expiring [--days N] [--json]` | List certificates and CAs expiring within N days (default `CERT_EXPIRY_WARNING_DAYS`), including already-expired ones — cron/monitoring friendly |
| `flask certs recompute-expiry [--dry-run]` | One-time backfill of the stored `not_after` for certificates issued before 2.5.0 |
| `flask certs backfill-issuers [--dry-run]` | One-time backfill of CSR signer / certificate issuer from the audit log (2.11.0) |
| `flask scheduler status` / `flask scheduler tick [--force]` | Show the scheduler lease, each job's last run and the config, or run one pass now (`--force` also runs the daily expiry-events pass regardless of when it last ran) |
| `flask crl refresh [--all]` | Regenerate stale CRLs (or all of them) by hand — the built-in scheduler does this automatically. A CA whose CRL cannot be signed is reported as `FAILED` (audit `crl_refresh_failed`) and the command goes on with the next one; it then ends with exit code 1 |
| `flask ocsp rotate-responders [--ca-id N] [--force]` | Issue/renew delegated OCSP responder certificates (the scheduler does this hourly when `OCSP_DELEGATED_RESPONDER` is on). A CA whose responder cannot be issued is reported as `FAILED` (audit `ocsp_responder_failed`) and the command goes on with the next one; it then ends with exit code 1 |
| `flask profiles list` / `export` / `import <file> [--replace]` | List certificate profiles, dump them as JSON, or import (upsert by key) |
| `flask keys check-passphrase [--all]` | Verify the running `MASTER_PASSPHRASE` opens every kind of stored ciphertext; `--all` opens every stored ciphertext and lists the rows it does not open |
| `flask keys rotate-passphrase --new-file <path\|-> [--dry-run] [--yes]` | Re-wrap every stored key and secret under a new passphrase; computed without a database lock, written in one short transaction (see *Rotating the master passphrase*) |
| `flask keys migrate-to-hsm [--ca-id N] [--dry-run] [--yes]` | Move software-backed CA keys into the SoftHSM token (one-way). `--yes` skips the prompt only together with `--ca-id`; if the token fails the post-import signing check, the token object is removed and the software key is left untouched. A CA with a post-quantum (ML-DSA) key cannot go into the token: a bulk run skips it and says so, `--ca-id` on one is an error. A CA whose key the running passphrase does not open ends the run with the reason and exit code 1, before anything is changed for it |
| `flask users unlock <username>` | Clear a login lockout / failed-attempt counter from the shell — for when the locked account is the only admin and nobody can unlock it from the Users page |
| `flask users reset-2fa <username>` | Clear a user's TOTP second factor (lost authenticator) and log out their sessions; they can enrol again. Break-glass for a locked-out sole admin (audited `totp_reset`) |
| `flask users approve <username>` | Break-glass (dual control): approve a pending account or promotion from the shell, audited as `approve_user` by `cli` |
| `flask acme eab-create --ca-id <id> [--name <label>]` / `eab-list [--ca-id <id>]` / `eab-revoke <kid>` / `maintain` | ACME external-account-binding keys (the MAC key is printed once) and the hourly maintenance run |
| `flask audit verify [--from-id N] [--json]` / `seal` / `anchor` / `prune [--dry-run]` / `export [--since] [--until] [--action] [--user] [--format csv\|json\|jsonl] [--out]` | Audit-chain integrity (exit 1 when broken), sealing, daily anchor, retention pruning and filtered export from the shell |
| `flask metrics-token create --name <n> --expires-in-days <N>` / `list` / `revoke <name-or-id>` | Manage bearer tokens for `/metrics` |
| `flask api-token create --user <u> --name <n> --scopes read,issue --expires-in-days <N>` / `list [--user <u>]` / `revoke <id> [--yes]` | Scoped API tokens (F12); the secret is printed once |

```bash
docker compose exec -u app app flask certs expiring --days 14
# CRLs are kept fresh by the built-in scheduler; force a pass or a full regeneration by hand:
docker compose exec -u app app flask scheduler tick
docker compose exec -u app app flask crl refresh --all
```

## Monitoring & Metrics

`GET /health` is an unauthenticated liveness probe (cheap `SELECT 1` → `200`/`503`, JSON only) wired to the Docker healthcheck.

`GET /metrics` exposes Prometheus metrics. It is **off by default** (returns `404`); enable with `METRICS_ENABLED=true`. When enabled it requires a **dedicated bearer token** — distinct from any user account, valid only for `/metrics`, with a required name and expiry, individually revocable, and stored only as a hash:

```bash
# The secret is printed ONCE — store it now.
docker compose exec -u app app flask metrics-token create --name prometheus --expires-in-days 90
docker compose exec -u app app flask metrics-token list
docker compose exec -u app app flask metrics-token revoke prometheus
```

Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: chancery
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials: cmt_xxxxxxxx_your_token_here
    static_configs:
      - targets: ["chancery.example.com:5000"]
```

Exposure is **minimal by default**: certificate/CA counts by state, per-CA expiry and **CRL `nextUpdate`** timestamps (keyed by opaque `ca_id`), CSR/user/audit gauges, and `chancery_build_info`. CA names, subject CNs, and key details are **not** exposed unless you set `METRICS_INCLUDE_CA_DETAILS=true` (adds `chancery_ca_info`). For an isolated network, `METRICS_ALLOW_UNAUTHENTICATED=true` skips the token. Authenticate scrapes with the **bearer token**, never HTTP Basic auth (a Basic credential is rejected, and would otherwise cost a password hash per scrape).

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | `dev-secret-key` | Flask session secret |
| `MASTER_PASSPHRASE` | `dev-passphrase` | Key encryption passphrase |
| `DATABASE_URL` | `sqlite:///cert-manager.db` | Database URI (the compose file sets `sqlite:////app/data/cert-manager.db` — the data volume is the only path the uid-1000 process can write to) |
| `ADMIN_USERNAME` | `admin` | Default admin username |
| `ADMIN_PASSWORD` | `admin` | Seeds the **first** admin only (when no users exist); a change is forced on first login, after which it is unused and can be removed |
| `MIN_PASSWORD_LENGTH` | `12` | Minimum length when setting a new password on the change-password page |
| `SERVER_NAME_FOR_OCSP` | `localhost:5000` | Server hostname for OCSP/CRL URLs. When at default, auto-detected from request |
| `SESSION_LIFETIME_MINUTES` | `30` | Session timeout in minutes |
| `RATE_LIMIT_ENABLED` | `true` | Per-IP rate limiting (Flask-Limiter is a pinned dependency); `/health` is exempt. Set `false` to disable |
| `RATE_LIMIT_DEFAULT` | `60/minute` | Default rate limit when enabled |
| `LOGIN_LOCKOUT_THRESHOLD` | `5` | Failed logins per local account before a temporary lock (`0` disables). The last active admin is never hard-locked, so an attacker cannot lock everyone out |
| `LOGIN_LOCKOUT_MINUTES` | `15` | Lock duration once the threshold is hit; cleared early by an admin or `flask users unlock <username>` |
| `REQUIRE_2FA` | `off` | Force enrolment of a TOTP second factor: `admins` (every administrator) or `all` (every account). An affected user who has not enrolled is sent to the enrolment page at login (after the first-login password change) and is refused Basic Auth until enrolled; the second factor cannot be disabled by the user while the policy applies. Unknown values refuse startup. See *Recovering access* below |
| `REQUIRE_2FA_FOR_ADMINS` | `false` | 2.27 alias for `REQUIRE_2FA=admins` |
| `AUDIT_RETENTION_DAYS` | `0` | Archive + delete sealed audit rows older than this many days behind a checkpoint (0 = keep everything) |
| `AUDIT_ARCHIVE_DIR` | `<db dir>/audit-archive` | Where pruned rows are written as JSON lines; must sit under `/app/data` — the container's root filesystem is read-only |
| `AUDIT_SEAL_GRACE_SECONDS` | `5` | Rows younger than this are left unsealed until the next tick |
| `ACME_ENABLED` | `false` | Serve ACME directories (each CA still needs *Enable ACME* on its page) |
| `ACME_BASE_URL` | *(request host)* | Absolute base for the URLs in ACME responses, e.g. `https://ca.example.lan`, when the server is reached under another name than the one it sees |
| `ACME_RATE_LIMIT` | `300/minute` | Per-IP rate-limit bucket for `/acme/*` |
| `ACME_HTTP01_PORT` | `80` | Port the http-01 fetch connects to on the identifier's host |
| `ACME_HTTP01_TIMEOUT_SECONDS` | `10` | Timeout of that fetch |
| `ACME_DEFAULT_VALIDITY_DAYS` | `90` | Validity of ACME-issued certificates (capped by the profile's maximum and the CA's expiry) |
| `ACME_ORDER_LIFETIME_HOURS` | `168` | How long an order and its authorizations stay pending |
| `ACME_NONCE_LIFETIME_MINUTES` | `60` | Replay-nonce lifetime |
| `ACME_MAX_IDENTIFIERS` | `100` | Maximum identifiers in one order |
| `ACME_CHALLENGE_TYPES` | `http-01,dns-01` | Challenge types offered on every authorization; a wildcard name always gets `dns-01` only |
| `ACME_DNS_RESOLVERS` | *(container's resolver)* | Comma-separated `host[:port]` servers asked for `dns-01` TXT records; all must agree. Point it at the authoritative server (see `examples/acme-dns01/`) |
| `ACME_DNS_TIMEOUT_SECONDS` | `5` | Timeout of one `dns-01` lookup |
| `ACME_DNS01_MAX_ATTEMPTS` | `10` | Lookups per `dns-01` challenge before it fails (the client's polls run them) |
| `ACME_DNS01_RETRY_SECONDS` | `10` | Minimum gap between two lookups, also the `Retry-After` sent while one is pending |
| `TOTP_ISSUER` | `Chancery` | Issuer name shown in authenticator apps for enrolled accounts |
| `BASIC_AUTH_ENABLED` | `true` | Enable HTTP Basic Auth for programmatic access |
| `BASIC_AUTH_REALM` | `chancery` | Basic Auth realm name in `WWW-Authenticate` header |
| `API_TOKEN_MAX_DAYS` | `365` | Longest lifetime an API token may be given |
| `BASIC_AUTH_CACHE_TTL_SECONDS` | `60` | In-memory cache TTL for verified Basic Auth credentials (`0` disables) |
| `OCSP_URL_SCHEME` | `http` | URL scheme for OCSP AIA URLs in certificates (`https` recommended for production) |
| `SESSION_COOKIE_SECURE` | `true` | Send session cookie only over HTTPS (the plain-HTTP reference compose overrides to `false`) |
| `TRUSTED_PROXY_COUNT` | `0` | Trusted reverse-proxy hops for `ProxyFix` (0 = directly exposed; set to 1 behind one TLS proxy) |
| `MAX_CONTENT_LENGTH_BYTES` | `1048576` | Maximum request body size |
| `MAX_CERT_VALIDITY_DAYS` | `1825` | Cap on issued leaf-cert validity — 5 years (also clamped to the CA's expiry). Private-CA figure; 825 is the public CA/Browser Forum TLS-server maximum |
| `MAX_INTERMEDIATE_VALIDITY_DAYS` | `3650` | Cap on issued intermediate-CA validity — 10 years |
| `MAX_CA_VALIDITY_DAYS` | `7300` | Cap on issued root-CA validity — 20 years |
| `MAX_RSA_KEY_SIZE` | `8192` | Largest RSA key accepted for generation and in CSRs |
| `PROFILES_REQUIRE_SELECTION` | `false` | Refuse issuance requests that name no certificate profile (otherwise they use the unrestricted `custom` profile). A recommended opt-in ([UPGRADE.md](UPGRADE.md)) |
| `MIN_RSA_KEY_SIZE` | `2048` | Minimum accepted RSA key size |
| `SIGNATURE_HASH_POLICY` | `legacy` | Digest for new signatures (certificates, CRLs, OCSP responses, generated CSRs): `legacy` = SHA-256 for every RSA/EC key; `match-curve` = SHA-256/SHA-384/SHA-512 for P-256/P-384/P-521 (as the CA/Browser Forum and RFC 5759 profiles expect) and `RSA_SIGNATURE_HASH` for RSA. Ed25519/Ed448 never take a separate digest. Existing objects are untouched. Left at `legacy` by default; `match-curve` is a recommended opt-in ([UPGRADE.md](UPGRADE.md)) |
| `RSA_SIGNATURE_HASH` | `sha256` | Digest for RSA signatures under `match-curve`: `sha256`, `sha384` or `sha512` |
| `OCSP_KEY_CACHE_TTL_SECONDS` | `300` | In-memory TTL for the decrypted CA key used by OCSP (`0` disables) |
| `OCSP_RESPONSE_CACHE_TTL_SECONDS` | `60` | Cache signed OCSP responses per (CA, serial, status) for this long (`0` disables); the status is part of the key, so a revoked certificate is never served `good` from cache |
| `OCSP_DELEGATED_RESPONDER` | `false` | Sign OCSP responses with a delegated responder certificate (EKU OCSPSigning, id-pkix-ocsp-nocheck) issued by each CA instead of the CA key; responders are renewed by the scheduler and lazily on the request path. Off by default; a recommended opt-in ([UPGRADE.md](UPGRADE.md)). Note: every CA's OCSP responder ID changes when enabled |
| `OCSP_RESPONDER_VALIDITY_DAYS` | `30` | Validity of a delegated responder certificate (capped at the CA's expiry) |
| `OCSP_RESPONDER_RENEW_BEFORE_DAYS` | `7` | Renew a responder once it expires within this many days |
| `SCHEDULER_ENABLED` | `true` | Built-in scheduler that keeps CRLs fresh (one worker holds a lease; safe with any worker count) |
| `SCHEDULER_TICK_SECONDS` | `60` | Scheduler pass interval (CRL refresh runs every pass; the expiry-events job once a day) |
| `CRL_REFRESH_BEFORE_DAYS` | `2` | Regenerate a CRL once it expires within this many days |
| `PUBLIC_RATE_LIMIT` | `600/minute` | Per-IP rate limit for the public CRL/OCSP endpoints |
| `CRL_VALIDITY_DAYS` | `7` | `nextUpdate` window stamped into generated CRLs; the scheduler regenerates each CRL before it expires |
| `CERT_EXPIRY_WARNING_DAYS` | `30` | Days before `notAfter` at which a certificate/CA is flagged *expiring soon* (dashboard counts, badges, JSON, `flask certs expiring`) and the daily `certificate_expiring` / `ca_expiring` webhook event fires |
| `UPDATE_CHECK_ENABLED` | `true` | Show a footer "Update available" badge when a newer GitHub release exists (makes an outbound call; set `false` for an air-gapped CA) |
| `METRICS_ENABLED` | `false` | Expose the Prometheus `/metrics` endpoint (opt-in; returns 404 until enabled) |
| `METRICS_ALLOW_UNAUTHENTICATED` | `false` | Serve `/metrics` without a bearer token (isolated networks only) |
| `METRICS_INCLUDE_CA_DETAILS` | `false` | Add a `chancery_ca_info` metric with CA names/CNs/key details (default: opaque `ca_id` + counts only) |
| `API_DOCS_ENABLED` | `true` | Serve the OpenAPI document (`/api/openapi.json`) and Swagger UI (`/api/docs`) to signed-in users; `false` makes both `404` and hides the sidebar entry |
| `API_DOCS_TRY_IT_OUT` | `all` | What Swagger UI's *Try it out* may execute: `all`, `read` (GET only) or `off` (documentation only). Unknown values refuse startup |
| `UPDATE_CHECK_REPO` | `guidorugo/chancery` | Repository to check for the latest release |
| `UPDATE_CHECK_INTERVAL_SECONDS` | `21600` | Cache TTL for the update check (6h) |
| `UPDATE_CHECK_TIMEOUT_SECONDS` | `4` | HTTP timeout for the update check |
| `ACCESS_LOG` | `true` | gunicorn access log to stdout: client, time, method, path (never the query string), status, bytes, latency, user agent — every request, `/health` probes included. `false` switches it off |
| `APP_VERSION` | – | Override the version shown in the footer (e.g. a git SHA for an untagged build) |
| `MASTER_PASSPHRASE_FILE` / `SECRET_KEY_FILE` / `ADMIN_PASSWORD_FILE` | – | Read the secret from a file (Docker/systemd secret) instead of the env var |
| `KEY_BACKEND` | `software` | Default signing-key backend for **new** CAs: `software` (Fernet-encrypted, exportable) or `softhsm` (PKCS#11 token, non-exportable). HSM is offered per-CA in the create form whenever the token is configured |
| `PKCS11_MODULE` | `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library path |
| `PKCS11_TOKEN_LABEL` | `cert-manager` | Token label (kept from the old project name — an existing token cannot be relabelled without destroying its keys) |
| `PKCS11_USER_PIN` / `PKCS11_SO_PIN` | – | Token PINs (`_FILE` convention supported; the compose file reads them from `secrets/`) |
| `SOFTHSM2_CONF` | – | SoftHSM config path; when set, the entrypoint creates the token store and initialises the token on first boot |
| `DUAL_CONTROL_ENABLED` | `false` | Four-eyes issuance: once another active user besides `ADMIN_USERNAME` exists (or LDAP is enabled), direct cert creation is disabled, CSR creators cannot sign their own CSRs, and new CAs need approval by a different admin (`POST /ca/<id>/approve`). The bootstrap admin account is exempt |
| `DUAL_CONTROL_COOLDOWN_HOURS` | `24` | While dual control is active: an account created or password-reset by admin X may not approve anything X set up (users, CAs, CA certificates) for this many hours |
| `WEBHOOK_ENABLED` | `false` | POST selected audit events as JSON to `WEBHOOK_URL`. Also configurable in the admin UI (Preferences → Webhooks) — settings saved there override all `WEBHOOK_*` variables until removed |
| `WEBHOOK_URL` | – | Webhook POST target (e.g. an n8n webhook trigger) |
| `WEBHOOK_SECRET` | – | Optional signing secret: requests carry `X-Chancery-Signature: sha256=<HMAC-SHA256 of the body>` (`_FILE` convention supported) |
| `WEBHOOK_EVENTS` | – | CSV of audit action names to notify on (e.g. `sign_csr,create_ca,certificate_expiring`); empty = none, `all` = every action. Time-based events: `certificate_expiring`, `certificate_expired`, `ca_expiring`, `ca_expired` (daily, once per object), `crl_refreshed`, `crl_refresh_failed` (once when a CA's refresh starts to fail or the reason changes, not at every scheduler pass), `scheduler_error` |
| `WEBHOOK_TIMEOUT_SECONDS` | `5` | Delivery timeout for the background POST |
| `LDAP_ENABLED` | `false` | Enable LDAP authentication for the web login. Alternatively configure LDAP in the admin UI (Preferences → LDAP) — settings saved there override all `LDAP_*` variables until removed |
| `LDAP_SERVER_URI` | – | LDAP server URI(s), e.g. `ldaps://dc01:636` (comma-separated for failover) |
| `LDAP_USE_STARTTLS` | `false` | Upgrade `ldap://` connections with StartTLS |
| `LDAP_TLS_VERIFY` | `true` | Verify the directory's TLS certificate |
| `LDAP_CA_CERT_FILE` | – | CA bundle for verifying the directory's certificate |
| `LDAP_ALLOW_PLAINTEXT` | `false` | Allow a cleartext `ldap://` URI without StartTLS — startup refuses it otherwise (not recommended) |
| `LDAP_USER_DN_TEMPLATE` | – | Direct-bind DN template, e.g. `uid={username},ou=people,dc=example,dc=com` |
| `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` | – | Service account for search+bind mode |
| `LDAP_USER_SEARCH_BASE` | – | Search base for search+bind mode |
| `LDAP_USER_FILTER` | `(uid={username})` | User search filter (`(sAMAccountName={username})` for AD) |
| `LDAP_ADMIN_GROUP_DN` | – | Members of this group get the `admin` role |
| `LDAP_REQUESTER_GROUP_DN` | – | Members get `csr_requester`; when set, membership in one of the groups is required |
| `LDAP_GROUP_MEMBER_ATTR` | `memberOf` | Attribute holding the user's group DNs |
| `LDAP_TIMEOUT_SECONDS` | `5` | Connect/receive timeout for directory operations |

### LDAP Authentication

When `LDAP_ENABLED=true`, the web login checks the local database first (so the bootstrap admin always works, even with the directory down) and then falls back to LDAP. Directory users are auto-provisioned on first login with a role derived from group membership, re-synced on every login. Notes:

- Choose **one** mode: direct bind (`LDAP_USER_DN_TEMPLATE`) or search+bind (`LDAP_BIND_DN` + `LDAP_USER_SEARCH_BASE`). The app refuses to start with both or neither.
- Locally deactivating an LDAP user blocks them regardless of directory state.
- LDAP accounts have no local password: password reset is disabled for them. HTTP Basic Auth works for LDAP accounts too; if the directory is unreachable, LDAP-backed Basic Auth requests receive `503`.
- Empty passwords are rejected before any bind (prevents the LDAP anonymous-bind pitfall), and usernames are escaped against LDAP filter injection.
- The provided `docker-compose.yml` passes all `LDAP_*` variables through from `.env` — enable LDAP by uncommenting them there, no compose edits needed. When they are unset, LDAP stays disabled.

## Architecture

```
Flask App Factory (app/__init__.py)
├── Models (SQLAlchemy)
│   ├── User                       (roles: admin, csr_requester; local or LDAP-provisioned; lockout counters)
│   ├── CertificateAuthority       (key_backend software|softhsm; approval_status for dual control)
│   ├── Certificate                (issued_by; escrowed private key)
│   ├── CertificateSigningRequest  (signed_by)
│   ├── AuditLog
│   ├── MetricsToken               (hashed bearer tokens for /metrics)
│   ├── LdapSettings               (single row; overrides LDAP_* env when saved)
│   └── WebhookSettings            (single row; overrides WEBHOOK_* env when saved)
├── Services
│   ├── crypto_utils               (Fernet/PBKDF2 key + secret encryption; key generation for every algorithm)
│   ├── pqc                        (post-quantum key types: ML-DSA, ML-KEM)
│   ├── keybackend/                (software | softhsm PKCS#11 signing backends)
│   ├── ca_service                 (CA creation, import/export, chains)
│   ├── cert_service               (issuance, CSR signing, bundles, PKCS#12)
│   ├── csr_service                (CSR generation/import)
│   ├── crl_service                (revocation, CRL generation/refresh)
│   ├── ocsp_service               (OCSP responder + response cache)
│   ├── policy                     (server-side key-strength / validity policy)
│   ├── auth_service               (local + LDAP login, Basic Auth, lockout)
│   ├── ldap_service / ldap_settings_service
│   ├── dual_control_service       (four-eyes rules)
│   ├── webhook_service            (audit-event notifications)
│   ├── audit_service              (audit logging → webhook hook)
│   ├── metrics_service / metrics_token_service
│   └── update_service             (cached "update available" check)
└── Routes (Blueprints)
    ├── auth            (login/logout/change-password)
    ├── dashboard       (role-conditional stats)
    ├── ca              (CA management + approval - admin only)
    ├── certificates    (issuance/revocation - admin; details/downloads owner-visible)
    ├── csr             (CSR lifecycle - ownership enforced)
    ├── users           (users, audit log, LDAP & webhook settings - admin only)
    ├── public          (CRL/CA/OCSP - no auth)
    ├── health          (/health liveness probe - no auth)
    └── metrics         (/metrics Prometheus - bearer token)
```
