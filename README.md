# qits-certificates-goservice

Go implementation of the QITS platform certificate authority, leaf/workload certificate issuer, and public TLS certificate lifecycle service (`qits-3708`), replacing native Quarkus `qits-certificates-service`.

## What it serves

- **`GET /certificates/api/anchors`** (`@PermitAll`): publishes every `PENDING`, `ACTIVE`, and `RETIRING` EC P-384 platform CA anchor (`ACTIVE` first) as PEM (`text/plain`, `application/x-pem-file`) or JSON (`application/json`), with `ETag` / `If-None-Match` (`304`) and `Vary: Accept`.
- **`POST /certificates/api/anchors/rotate`** (`qits:admin`): starts a CA rotation by creating a `PENDING` anchor activating after `overlap` (default 30d), or returns `409 Conflict` if one is already `PENDING`.
- **`POST /certificates/api/leaves`** (`qits:system` + `QITS_CERTIFICATES_LEAF_REQUESTERS`): validates PKCS#10 CSR keys (EC P-256 or RSA >= 2048) and external DNS SAN rules, signs a leaf with the `ACTIVE` anchor, and writes an audit line for every decision.
- **`POST /certificates/api/workload-certificates`** (`@Authenticated`): resolves the caller's `WorkloadPrincipal` from its platform JWT (`application`, `agent`, `project`; refusing person/exchanged tokens) and signs a client certificate (plus serverAuth + `<env>-<app>` SAN for applications).
- **`GET /certificates/api/public-certificate`** (TLS port `:443` ONLY, `404` before auth on plain `:8080`; callers dial `https://certificates.qits.<domain>`): serves the platform wildcard public certificate + PKCS#8 private key to application `qits:system` bearers, tracks holders in Postgres, and falls back to a temporary platform-CA certificate until Let's Encrypt issuance completes.
- **`GET /certificates/api/public-certificate/status`** (`@Authenticated`, all ports): reports current public certificate metadata, mode (`writer`), and holders (never key material).
- **ACME & DNS-01**: maintains the project projection (`certificates-project-names` durable eventstream listener), enforces Let's Encrypt's 100-SAN cap, orders/renews wildcard certificates via `golang.org/x/crypto/acme` + Hetzner Cloud DNS v1 through `qits-egress` (`qits-owner=qits-certificates`), verifies propagation directly against Hetzner's authoritative nameservers over UDP/53, and publishes `CertificateIssued` and `CertificateExpiring`.

## Listeners

| Port | Role |
| --- | --- |
| `8080` | Plain HTTP (health probes, anchors, internal routes; `/certificates/api/public-certificate` returns `404`) |
| `443` | The one TLS port (qits-3607): the deployer's `QITS_TLS_CERT_FILE`/`QITS_TLS_KEY_FILE` + live in-memory swap from `PublicCertificates`, 421 host check, and the key API `/certificates/api/public-certificate`. While no certificate is held (a cold boot: the deployer had none to hand over) it serves an ephemeral in-memory platform-CA leaf for the service host name (`QITS_SERVED_HOSTS`, else `certificates.qits.<domain>`), so a client that trusts the platform anchors fetches the first certificate by that name. Transition (qits-3607): the old `8443` key listener, with a platform-CA leaf for `<env>-qits-certificates` and the alias of that name, stays until every caller dials the host name (`QITS_KEY_TLS_ADDR=off` turns it off). |

## Build & verify

```bash
sqlc generate
go vet ./...
CGO_LDFLAGS="-L$HOME/.cache/pact-ffi" LD_LIBRARY_PATH="$HOME/.cache/pact-ffi" go test -race ./...
```
Release path verified 2026-12-16 (qits-3993).
