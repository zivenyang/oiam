-- An initial status read establishes a baseline without an outbound event.
-- Remember whether the current (version, status) has been enqueued, even
-- after delivery removes its job. Existing inbox digests stay authoritative.
ALTER TABLE subjects ADD COLUMN snapshot_queued boolean NOT NULL DEFAULT false;

-- For 007 installations only jobs still present prove a matching enqueue.
-- Do not invent historical events or assume an unreported baseline was sent.
UPDATE subjects s SET snapshot_queued=true
FROM identity_jobs j
WHERE j.kind='subject.changed' AND j.subject=s.id AND s.version_known
    AND j.subject_version=s.security_version AND j.status=s.status;

-- A new observation can supersede a running lookup without resetting the
-- existing lease, Retry-After deadline, attempt count or quarantine.
ALTER TABLE identity_jobs ADD COLUMN revision bigint NOT NULL DEFAULT 0;
