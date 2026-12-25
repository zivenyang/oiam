-- A digest cannot be converted back into an authoritative login reference.
-- Retain the M1 tombstones and audit, require a fresh login after upgrade.
DELETE FROM auth_requests;
DELETE FROM access_tokens;
UPDATE platform_sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL;

ALTER TABLE subjects
    ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deleted')),
    ADD COLUMN blocked boolean NOT NULL DEFAULT false,
    ADD COLUMN version_known boolean NOT NULL DEFAULT false;

-- Grant deletion must never reset the version to a previously accepted value.
CREATE SEQUENCE policy_versions;
ALTER TABLE app_grants
    ADD COLUMN policy_version bigint NOT NULL DEFAULT nextval('policy_versions') CHECK (policy_version>0);

-- Only a non-authenticating reference, never a bearer token or cookie.
-- Admission is rebound only on a fresh confirmed Web login, not by a regrant.
ALTER TABLE platform_sessions
    ADD COLUMN login_sid text CHECK (login_sid <> ''),
    ADD COLUMN admission_id uuid;

-- Non-null completion_hash prevents direct access to the OIDC callback.
ALTER TABLE auth_requests
    ADD COLUMN policy_version bigint CHECK (policy_version>0),
    ADD CONSTRAINT confirmed_policy CHECK ((session_id IS NULL) = (policy_version IS NULL)),
    ADD COLUMN completion_hash bytea CHECK (octet_length(completion_hash)=32),
    ADD COLUMN completion_expiry timestamptz,
    ADD CONSTRAINT completion_pair CHECK (
      (completion_hash IS NULL AND completion_expiry IS NULL) OR
      (completion_hash IS NOT NULL AND completion_expiry IS NOT NULL AND session_id IS NOT NULL AND code_hash IS NULL)
    );

ALTER TABLE access_tokens ADD COLUMN policy_version bigint NOT NULL CHECK (policy_version>0);

-- This table is scoped to ai-cloud-auth and the single v1 confirm route.
-- A lost reply must not result in a second issuance, even after code exchange.
CREATE TABLE confirmation_keys (
    key_hash bytea PRIMARY KEY CHECK (octet_length(key_hash)=32),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash)=32),
    issued boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '1 day'
);
CREATE INDEX confirmation_keys_expiry ON confirmation_keys(expires_at);
