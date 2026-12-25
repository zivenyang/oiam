-- No implicit write grants, even for an enabled M3 delegation.
ALTER TABLE issuer_config ADD COLUMN write_epoch bigint NOT NULL DEFAULT 0 CHECK (write_epoch>=0);
CREATE TABLE write_policies (
    subject uuid NOT NULL,
    resource text NOT NULL,
    family text NOT NULL CHECK (family IN ('draft','community','publish','share')),
    enabled boolean NOT NULL DEFAULT false,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation>0),
    PRIMARY KEY(subject,resource,family),
    FOREIGN KEY(subject,resource) REFERENCES delegation_policies
);

-- A review is a ceiling on a future decision. Keep no documents, approval
-- responses, raw interaction IDs, JWTs or recoverable business requests.
CREATE TABLE write_reviews (
    decision_hash bytea PRIMARY KEY CHECK (octet_length(decision_hash)=32),
    interaction_hash text NOT NULL CHECK (length(interaction_hash)=64),
    selection jsonb NOT NULL,
    subject uuid NOT NULL,
    resource text NOT NULL,
    family text NOT NULL,
    session_id uuid NOT NULL,
    subject_version bigint NOT NULL,
    policy_version bigint NOT NULL,
    generation bigint NOT NULL,
    write_generation bigint NOT NULL,
    write_epoch bigint NOT NULL,
    deadline timestamptz NOT NULL,
    FOREIGN KEY(subject,resource,family) REFERENCES write_policies
);
CREATE INDEX write_review_deadline ON write_reviews(deadline);
CREATE TABLE write_steps (
    decision_hash bytea REFERENCES write_reviews ON DELETE CASCADE,
    operation text NOT NULL,
    constraints_hash text NOT NULL CHECK (length(constraints_hash)=64),
    snapshot_hash text NOT NULL CHECK (length(snapshot_hash)=64),
    PRIMARY KEY(decision_hash,operation)
);
ALTER TABLE delegation_requests ADD COLUMN decision_hash bytea,
    ADD COLUMN constraints_hash text,
    ADD COLUMN write_generation bigint,
    ADD COLUMN write_epoch bigint,
    ADD CONSTRAINT write_binding CHECK (
        num_nonnulls(decision_hash,constraints_hash,write_generation,write_epoch)=
        CASE WHEN issued AND path='/internal/v3/delegations' THEN 4 ELSE 0 END
    );
ALTER TABLE audit_events ADD COLUMN write_operation text, ADD COLUMN constraints_hash text;
