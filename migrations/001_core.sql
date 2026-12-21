-- One database belongs to one issuer. Never silently reinterpret existing subjects.
CREATE TABLE issuer_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    issuer text NOT NULL
);

CREATE TABLE applications (
    id text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE oauth_clients (
    id text PRIMARY KEY,
    app_id text NOT NULL REFERENCES applications,
    secret_hash bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE redirect_uris (
    client_id text NOT NULL REFERENCES oauth_clients,
    uri text NOT NULL,
    PRIMARY KEY (client_id, uri)
);

CREATE TABLE subjects (
    id uuid PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true,
    security_version bigint NOT NULL DEFAULT 1 CHECK (security_version > 0)
);

-- Removing a grant also drops its in-flight codes and tokens. Regrant uses a fresh ID.
CREATE TABLE app_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject uuid NOT NULL REFERENCES subjects,
    app_id text NOT NULL REFERENCES applications,
    UNIQUE (subject, app_id)
);

CREATE TABLE platform_sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject uuid NOT NULL REFERENCES subjects,
    security_version bigint NOT NULL,
    source_hash bytea UNIQUE NOT NULL CHECK (octet_length(source_hash) = 32),
    logout_hash bytea UNIQUE NOT NULL CHECK (octet_length(logout_hash) = 32),
    auth_time timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > auth_time),
    revoked_at timestamptz
);
CREATE INDEX sessions_subject ON platform_sessions (subject);
CREATE INDEX sessions_expiry ON platform_sessions (expires_at);

CREATE TABLE auth_requests (
    id text PRIMARY KEY,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    FOREIGN KEY (client_id, redirect_uri) REFERENCES redirect_uris ON DELETE CASCADE,
    state text NOT NULL CHECK (state <> ''),
    nonce text NOT NULL CHECK (nonce <> ''),
    challenge text NOT NULL CHECK (length(challenge) = 43),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes',
    session_id uuid REFERENCES platform_sessions ON DELETE CASCADE,
    grant_id uuid REFERENCES app_grants ON DELETE CASCADE,
    code_hash bytea UNIQUE CHECK (octet_length(code_hash) = 32),
    CHECK ((session_id IS NULL) = (grant_id IS NULL)),
    CHECK (code_hash IS NULL OR session_id IS NOT NULL)
);
CREATE INDEX requests_expiry ON auth_requests (expires_at);
CREATE INDEX requests_session ON auth_requests (session_id);
CREATE INDEX requests_grant ON auth_requests (grant_id);

CREATE TABLE access_tokens (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    client_id text NOT NULL REFERENCES oauth_clients,
    session_id uuid NOT NULL REFERENCES platform_sessions ON DELETE CASCADE,
    grant_id uuid NOT NULL REFERENCES app_grants ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX tokens_expiry ON access_tokens (expires_at);
CREATE INDEX tokens_session ON access_tokens (session_id);
CREATE INDEX tokens_grant ON access_tokens (grant_id);

CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL,
    subject uuid,
    client_id text,
    session_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
