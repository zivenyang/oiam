-- Keep public identifiers after a retired verification key has expired.
ALTER TABLE audit_events ADD COLUMN key_id text;
