-- The first binding for a fresh installation is inserted after all migrations.
-- Treat a pre-existing issuer as initialized, even after a partial restore
-- that has lost both the signing key and its audit trail.
ALTER TABLE issuer_config ADD COLUMN oidc_initialized boolean NOT NULL DEFAULT false;
UPDATE issuer_config SET oidc_initialized = true;
