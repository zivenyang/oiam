-- The issuer is a singleton. Only the daemon can claim a new registration.
-- An independent verifier lets operators revoke even if a signer is down.
ALTER TABLE issuer_config
    ADD COLUMN delegation_resource text,
    ADD COLUMN delegation_admin_check bytea CHECK (octet_length(delegation_admin_check) = 32),
    ADD CONSTRAINT delegation_check_bound CHECK (
        delegation_admin_check IS NULL OR delegation_resource IS NOT NULL
    );

-- 009 policies survive request cleanup and grant removal. Preserve a unique
-- historical resource. Multiple resources require reconciliation before M3.
UPDATE issuer_config SET delegation_resource = (
    SELECT min(resource) FROM delegation_policies HAVING count(DISTINCT resource) = 1
) WHERE singleton;
