# qits-certificates-goservice

Go implementation of the QITS platform certificate authority, leaf/workload certificate issuer, and public TLS certificate lifecycle service (`qits-3708`), replacing native Quarkus `qits-certificates-service`.

## What it serves

- **`GET /certificates/api/anchors`** (`@PermitAll`): publishes every `PENDING`, `ACTIVE`, and `RETIRING` EC P-384 platform CA anchor (`ACTIVE` first) as PEM (`text/plain`, `application/x-pem-file`) or JSON (`application/json`), with `ETag` / `If-None-Match` (`304`) and `Vary: Accept`.
- **`POST /certificates/api/anchors/rotate`** (`qits:admin`): starts a CA rotation by creating a `PENDING` anchor activating after `overlap` (default 30d), or returns `409 Conflict` if one is already `PENDING`.
- **`POST /certificates/api/leaves`** (`qits:system` + `QITS_CERTIFICATES_LEAF_REQUESTERS`): validates PKCS#10 CSR keys (EC P-256 or RSA >= 2048) and external DNS SAN rules, signs a leaf with the `ACTIVE` anchor, and writes an audit line for every decision.
- **`POST /certificates/api/workload-certificates`** (`@Authenticated`): resolves the caller's `WorkloadPrincipal` from its platform JWT (`application`, `agent`, `project`; refusing person/exchanged tokens) and signs a client certificate (plus serverAuth + `<env>-<app>` SAN for applications).
- **`GET /certificates/api/public-certificate`** (TLS port `:443` ONLY, `404` before auth on plain `:8080`; callers dial `https://certificates.qits.<domain>`): serves a public certificate + PKCS#8 private key to application `qits:system` bearers, tracks holders in Postgres, and falls back to a temporary platform-CA certificate until Let's Encrypt issuance completes. An application with an own set (below) is served that set's pair and **never** the wildcard; every other application gets the platform wildcard. The body's `set` says which (`"wildcard"` or the application's name); `kind` stays `"public"`, which the golib `tlscert` and the javalib require.
- **`PUT /certificates/api/own-certificates/{application}`** and **`DELETE /certificates/api/own-certificates/{application}`** (TLS port `:443` ONLY, `404` before auth on plain `:8080`; `qits:system` of an application listed in `QITS_CERTIFICATES_OWN_REGISTRARS`, default `qits-deployments-goservice`; anyone else gets `403` and an audit line): the deployer registers the own certificate set of an application declared `tls: own` (qits-3417). The PUT body is `{"names":[...]}`: at most 10 exact, valid DNS names, each `<domain>` or under it, or project wildcards (below), lower-cased and de-duplicated; anything else is `400` (`{"error","name"}` for a refused name). It upserts the set and answers `200` with the `GET /public-certificate` body of the set's pair, minting the temporary platform-CA pair when it holds none, so the deployer has a pair before the first deploy. A new set, or one whose names changed, is ordered by a debounced reconcile. The DELETE drops the set, its stores and the holder rows of `application:<application>` for its serials, and stops renewing it; it answers `204` whether or not the set existed. `qits-certificates` itself stays on the wildcard (`400`).
- **`GET /certificates/api/public-certificate/status`** (`@Authenticated`, all ports): reports the wildcard certificate's metadata, mode (`writer`) and holders at the top level, and every own set under `ownSets` (`application`, `serial`, `names`, `notBefore`, `notAfter`, `temporary`, `staging`, `holders`); never key material.
- **ACME & DNS-01**: maintains the project projection (`certificates-project-names` durable eventstream listener), enforces Let's Encrypt's 100-SAN cap, orders/renews wildcard certificates via `golang.org/x/crypto/acme` + Hetzner Cloud DNS v1 through `qits-egress` (`qits-owner=qits-certificates`), verifies propagation directly against Hetzner's authoritative nameservers over UDP/53, and publishes `CertificateIssued` and `CertificateExpiring`. Both events carry `set` (`"wildcard"` or the own set's application); a `CertificateIssued`'s `previousSerial`, `addedNames` and `removedNames` are computed within the same set, and `CertificateExpiring` tells the holders of each set against that set's serial.

## Own certificate sets (qits-3417)

- **Storage**: each set keeps the wildcard's `PemCertificateStore` layout under `/work/ca/public/own/<application>/{production|staging,temporary}/`; the wildcard keeps `/work/ca/public/{production|staging,temporary}/`. `certificates_own_set` holds each set's names; every row of `certificates_public_serial` records its `set_name` (`wildcard` for the shared certificate). Sets are loaded from the database and disk at startup.
- **Project wildcards (qits-5004)**: a set may name `*.<project>.<domain>` of a project in `certificates_project`, and no other wildcard: `*.<domain>`, `*.a.b.<domain>`, a partial label, another domain or an unknown project is `400`. While the projects cannot be read the answer is `503` and nothing is registered. An exact name beside a wildcard that covers it is `400`, because Let's Encrypt refuses such an order.
  - **One application per wildcard**: a wildcard in another application's set is `409` and changes nothing. Each set has a key of its own, but a second certificate for the same names would let that service answer for every host of the first. To move a wildcard, drop the old set (`DELETE`) first. Exact names are not checked against other sets.
  - **Only a registrar may ask** (`QITS_CERTIFICATES_OWN_REGISTRARS`, the deployer): an application cannot ask for itself, since the certificate speaks for hosts of other services.
  - **A project deleted later**: the projects are checked at the `PUT` only. The set is served and renewed as registered until the deployer changes or drops it, so no other name and no other set loses its renewal; the next `PUT` naming the deleted project is `400`.
  - **Failed orders**: after an order naming a project wildcard fails, or lands for a set dropped meanwhile, that wildcard is not ordered again for an hour (kept in memory), whatever set or name list asks. Sets of exact names are not held back.
- **Orders**: `Manager.Reconcile` reconciles the wildcard first, exactly as before, then each own set: the same DNS-01, the same Postgres ACME lease, `Issuer.Order(names, <the set's store>)`. A set is due when it holds no Let's Encrypt pair covering its names, when the pair names a host the set no longer registers, or when it expires within `QITS_CERTIFICATES_ACME_RENEW_BEFORE`. Until it holds a Let's Encrypt pair, a set serves a temporary platform-CA pair for exactly its names.
- **Rate limit**: all sets share Let's Encrypt's 50-certificates-per-registered-domain-per-7-days limit with the wildcard. At most `QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK` (default `20`) own-set orders are placed in any rolling 7 days, counted from `certificates_public_serial` rows with `source=ORDERED`, `set_name<>'wildcard'` and a non-platform-CA issuer (temporary mints are recorded as `ORDERED` too and do not count). An own set over budget keeps its temporary pair and the reconcile logs one WARN naming it. The wildcard is never held back.
- **What only the wildcard does**: the in-memory swap of this service's own `:443` certificate and the seed export (`QITS_CERTIFICATES_ACME_EXPORT_DIR`).

## Listeners

| Port | Role |
| --- | --- |
| `8080` | Plain HTTP (health probes, anchors, internal routes; `/certificates/api/public-certificate` and `/certificates/api/own-certificates/*` return `404`) |
| `443` | The one TLS port (qits-3607): the deployer's `QITS_TLS_CERT_FILE`/`QITS_TLS_KEY_FILE` + live in-memory swap from `PublicCertificates`, 421 host check, and the key APIs `/certificates/api/public-certificate` and `/certificates/api/own-certificates/{application}`. While no certificate is held (a cold boot: the deployer had none to hand over) it serves an ephemeral in-memory platform-CA leaf for the service host name (`QITS_SERVED_HOSTS`, else `certificates.qits.<domain>`), so a client that trusts the platform anchors fetches the first certificate by that name. There is no second TLS port and no `<env>-qits-certificates` alias any more. |

## Build & verify

```bash
sqlc generate
go run qits.wohlben.eu/qits-integrations-golib/openapigen generate   # after a change in docs/openapi.yml
go vet ./...
CGO_LDFLAGS="-L$HOME/.cache/pact-ffi" LD_LIBRARY_PATH="$HOME/.cache/pact-ffi" go test -race ./...
```
Release path verified 2026-12-16 (qits-3993).
