-- qits-certificates-goservice schema: project projection, ACME lease, served
-- public-certificate serials, and holder tracking.

create table if not exists certificates_project (
    slug                  varchar(63)  primary key,
    project_id            varchar(255) not null,
    present               boolean      not null,
    supports_environments boolean      not null default true,
    event_id              varchar(255) not null,
    occurred_at           timestamptz  not null,
    first_seen_at         timestamptz  not null
);

create table if not exists certificates_acme_lease (
    lease_name text        primary key,
    owner_id   text        not null,
    expires_at timestamptz not null
);

create table if not exists certificates_public_serial (
    serial      varchar(64) primary key,
    names       text        not null,
    not_before  timestamptz not null,
    not_after   timestamptz not null,
    issuer      text        not null,
    staging     boolean     not null,
    source      varchar(16) not null,
    recorded_at timestamptz not null,
    announced   boolean     not null default false
);

create table if not exists certificates_holder (
    holder  varchar(255) not null,
    serial  varchar(64)  not null,
    seen_at timestamptz  not null,
    primary key (holder, serial)
);
