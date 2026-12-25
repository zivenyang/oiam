-- Only the verified service identity and digests are needed for deduplication.
-- In particular, the inbox never stores the inbound login reference.
CREATE TABLE identity_inbox (
    source text NOT NULL,
    event_hash bytea NOT NULL CHECK (octet_length(event_hash) = 32),
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (source, event_hash)
);

-- An outgoing envelope survives session cleanup and is immutable across
-- attempts. Reconciliation jobs share the same durable retry/lease machinery.
CREATE TABLE identity_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('subject.changed','session.revoked','reconcile')),
    issuer text NOT NULL,
    subject uuid NOT NULL,
    subject_version bigint NOT NULL CHECK (subject_version > 0),
    occurred_at bigint NOT NULL,
    platform_sid uuid,
    status text,
    reason text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempts bigint NOT NULL DEFAULT 0,
    quarantined_at timestamptz,
    CHECK ((kind = 'session.revoked') = (platform_sid IS NOT NULL)),
    CHECK ((kind = 'subject.changed') = (status IS NOT NULL)),
    CHECK ((kind = 'reconcile') = (reason IS NULL))
);

CREATE INDEX identity_due ON identity_jobs (available_at, id) WHERE quarantined_at IS NULL;
CREATE UNIQUE INDEX identity_reconciliation ON identity_jobs (subject) WHERE kind = 'reconcile';
