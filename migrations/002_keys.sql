CREATE TABLE signing_keys (
    kid text PRIMARY KEY,
    purpose text NOT NULL,
    public_der bytea NOT NULL,
    private_box bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    verify_until timestamptz,
    CHECK ((private_box IS NOT NULL) = (verify_until IS NULL))
);

CREATE UNIQUE INDEX signing_keys_current ON signing_keys (purpose)
    WHERE verify_until IS NULL;
