-- A login reference is single-use across the lifetime of this issuer. Retain
-- just its digest, independently of session expiry, cleanup and re-admission.
CREATE TABLE login_references (
    source_hash bytea PRIMARY KEY CHECK (octet_length(source_hash) = 32)
);

INSERT INTO login_references (source_hash) SELECT source_hash FROM platform_sessions;

ALTER TABLE platform_sessions ADD CONSTRAINT known_login_reference
    FOREIGN KEY (source_hash) REFERENCES login_references (source_hash);
