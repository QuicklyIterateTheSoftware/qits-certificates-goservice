-- Own certificate sets (qits-3417): a service declared `tls: own` is handed a
-- certificate for its own host names only, instead of the shared wildcard.
-- The deployer registers each set; every served serial records which set it
-- belongs to ('wildcard' for the shared certificate).

create table if not exists certificates_own_set (
    application   varchar(63) primary key,
    names         text        not null,
    registered_at timestamptz not null,
    updated_at    timestamptz not null
);

alter table certificates_public_serial
    add column if not exists set_name varchar(63) not null default 'wildcard';
