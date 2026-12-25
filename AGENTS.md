# qits-certificates-goservice — working notes

## Conventions

- **Never leak private key material** into logs, health checks, error bodies, or any endpoint other than `GET /certificates/api/public-certificate` and `PUT /certificates/api/own-certificates/{application}` on the TLS port `:443`.
- **Own certificate sets (qits-3417)**: an application with an own set is never served the wildcard key, not even while its own set holds no pair (`503` instead). Only `QITS_CERTIFICATES_OWN_REGISTRARS` (default `qits-deployments-goservice`) may register or drop sets. The wildcard and each own set share one code path (`publiccert.CertSet`); only the wildcard feeds the `:443` swap (`OwnPublicCertificate`) and `SeedExport`. Own-set orders stay within `QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK`; the wildcard is never held back by them.
- **Project wildcards in own sets (qits-5004)**: the only wildcard an own set may name is `*.<project>.<domain>` of a known project, and one application holds it at a time (`409` for a second). Projects that cannot be read refuse the name (`503`). The projects are checked at registration, never at renewal.
- **On-disk volume compatibility (`/work/ca`)**:
  - Anchors live under `/work/ca/anchors/<uuidv7>/{cert.pem,key.pem,state.json}` with atomic `0600` temp-file writes, `fsync`, `chmod`, and `rename()`. Unreadable directories are logged at `ERROR` and never deleted.
  - Anchor private keys are never cached in memory; `Anchors.Signer()` reads and verifies `key.pem` from disk on every signing call.
  - `Anchors.Tick()` always reloads from disk before advancing state (read-before-tick invariant).
  - Public certificates live under `/work/ca/public/{production,staging,temporary}/versions/<ms>-<uuidv7>/` (own sets: `/work/ca/public/own/<application>/{production,staging,temporary}/...`, removed whole by `DELETE`) with atomic `current` symlink, and ACME account keys under `/work/ca/public/acme/<mode>/account.key`. Readers accept PKCS#8 (`PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`), and PKCS#1 (`RSA PRIVATE KEY`); API responses and exports always emit PKCS#8.
- **Database**: `sqlc` on `pgx/v5`, 4-digit migrations (`migrations/V0001__init.sql`, `V0002__own_sets.sql`). Run `sqlc generate && sqlc vet` after any SQL change.
- **API**: `docs/openapi.yml` is the source. `internal/apigen`, the types and routes, is generated from it with `openapigen generate` (README.md) and committed with it (qits-4859). The release refuses stale code, and any route registered by hand that `openapigen.yaml` does not name with a reason.
- **Contracts**: `internal/contracts/` verifies `docs/openapi.yml` (its routes and the callers it names), `golden-masters/` (answers, and the events published), all deployed consumer pacts for `qits-certificates-service`, own `qits-idp-service` + `qits-events-service` pacts, the outbound call guard, and `docs/entities.json` + `docs/database/`.
