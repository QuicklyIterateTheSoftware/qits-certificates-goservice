-- name: ListPresentProjects :many
select slug, supports_environments
from certificates_project
where present
order by first_seen_at, slug;

-- name: GetProjectForUpdate :one
select occurred_at, event_id, present
from certificates_project
where slug = $1
for update;

-- name: UpsertProject :exec
insert into certificates_project (
    slug, project_id, present, supports_environments, event_id, occurred_at, first_seen_at
) values ($1, $2, $3, $4, $5, $6, $7)
on conflict (slug) do update set
    first_seen_at         = least(certificates_project.first_seen_at, excluded.first_seen_at),
    project_id            = excluded.project_id,
    present               = excluded.present,
    supports_environments = excluded.supports_environments,
    event_id              = excluded.event_id,
    occurred_at           = excluded.occurred_at;

-- name: AcquireAcmeLease :execrows
insert into certificates_acme_lease (lease_name, owner_id, expires_at)
values ('certificate', $1, $2)
on conflict (lease_name) do update
    set owner_id   = excluded.owner_id,
        expires_at = excluded.expires_at
where certificates_acme_lease.expires_at < $3
   or certificates_acme_lease.owner_id = excluded.owner_id;

-- name: ReleaseAcmeLease :exec
delete from certificates_acme_lease
where lease_name = 'certificate'
  and owner_id = $1;

-- name: RecordPublicSerial :execrows
insert into certificates_public_serial (
    serial, names, not_before, not_after, issuer, staging, source, recorded_at
) values ($1, $2, $3, $4, $5, $6, $7, $8)
on conflict (serial) do nothing;

-- name: FindPublicSerial :one
select serial, names, not_before, not_after, issuer, staging, source, recorded_at, announced
from certificates_public_serial
where serial = $1;

-- name: PreviousTrustedPublicSerial :one
select s.serial, s.names, s.not_before, s.not_after, s.issuer, s.staging, s.source, s.recorded_at, s.announced
from certificates_public_serial s
where s.serial <> $1
  and s.issuer not like 'CN=qits platform CA %'
  and s.issuer not like '%,CN=qits platform CA %'
  and s.recorded_at <= (select sub.recorded_at from certificates_public_serial sub where sub.serial = $2)
order by s.recorded_at desc, s.serial desc
limit 1;

-- name: MarkPublicSerialAnnounced :exec
update certificates_public_serial
set announced = true
where serial = $1;

-- name: ListUnannouncedPublicSerials :many
select serial, names, not_before, not_after, issuer, staging, source, recorded_at, announced
from certificates_public_serial
where not announced
order by recorded_at, serial;

-- name: UpsertHolder :exec
insert into certificates_holder (holder, serial, seen_at)
values ($1, $2, $3)
on conflict (holder, serial) do update
    set seen_at = excluded.seen_at;

-- name: DeleteOtherHolderSerials :exec
delete from certificates_holder
where holder = $1
  and serial <> $2;

-- name: ListHolders :many
select holder, serial, seen_at
from certificates_holder
order by holder, serial;
