# qits-certificates-goservice — working notes

## Conventions

- **Never leak private key material** into logs, health checks, error bodies, or any endpoint other than `GET /certificates/api/public-certificate` on the TLS port `:443`.
- **On-disk volume compatibility (`/work/ca`)**:
  - Anchors live under `/work/ca/anchors/<uuidv7>/{cert.pem,key.pem,state.json}` with atomic `0600` temp-file writes, `fsync`, `chmod`, and `rename()`. Unreadable directories are logged at `ERROR` and never deleted.
  - Anchor private keys are never cached in memory; `Anchors.Signer()` reads and verifies `key.pem` from disk on every signing call.
  - `Anchors.Tick()` always reloads from disk before advancing state (read-before-tick invariant).
  - Public certificates live under `/work/ca/public/{production,staging,temporary}/versions/<ms>-<uuidv7>/` with atomic `current` symlink, and ACME account keys under `/work/ca/public/acme/<mode>/account.key`. Readers accept PKCS#8 (`PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`), and PKCS#1 (`RSA PRIVATE KEY`); API responses and exports always emit PKCS#8.
- **Database**: `sqlc` on `pgx/v5`, 4-digit `migrations/V0001__init.sql`. Run `sqlc generate && sqlc vet` after any SQL change.
- **Contracts**: `internal/contracts/` verifies `docs/openapi.yml`, `golden-masters/`, all deployed consumer pacts for `qits-certificates-service`, own `qits-idp-service` + `qits-events-service` pacts, the outbound call guard, and `docs/entities.json` + `docs/database/`.
