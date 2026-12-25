-- One issuer per database, one gateway, client, purpose and scope in M3.
-- Keep explicit denials across grant deletion, session cleanup and re-admission.
ALTER TABLE issuer_config ADD COLUMN delegation_initialized boolean NOT NULL DEFAULT false;
CREATE TABLE delegation_policies (
    subject uuid NOT NULL REFERENCES subjects,
    resource text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    PRIMARY KEY (subject, resource)
);

-- A reservation is spent even if the request times out or the process dies.
-- A signed JWT is never recoverable. Only its jti digest links a v2 check.
CREATE TABLE delegation_requests (
    caller text NOT NULL,
    path text NOT NULL,
    key_hash bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    retain_until timestamptz NOT NULL DEFAULT clock_timestamp() + interval '24 hours',
    issued boolean NOT NULL DEFAULT false,
    jti_hash bytea UNIQUE CHECK (octet_length(jti_hash) = 32),
    assertion_expiry timestamptz,
    session_id uuid,
    subject uuid,
    resource text,
    generation bigint,
    subject_version bigint,
    policy_version bigint,
    PRIMARY KEY (caller, path, key_hash),
    FOREIGN KEY (subject, resource) REFERENCES delegation_policies,
    CHECK (num_nonnulls(jti_hash, assertion_expiry, session_id, subject, resource,
                       generation, subject_version, policy_version) = CASE WHEN issued THEN 8 ELSE 0 END)
);
CREATE INDEX delegation_retention ON delegation_requests(retain_until);
ALTER TABLE audit_events ADD COLUMN resource text;
