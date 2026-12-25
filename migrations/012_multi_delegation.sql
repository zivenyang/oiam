-- Keep the original rows authoritative, including policies for removed grants.
-- A live projection also covers a first legacy registration after this upgrade.
CREATE VIEW m5_legacy_edges AS
 SELECT 'ai-cloud-yaji'::text client_id, 'yaji'::text app_id,
        delegation_resource resource, delegation_admin_check IS NOT NULL verified
 FROM issuer_config WHERE delegation_resource IS NOT NULL;

-- Historical sessions retain the original relay semantics. A purely M5
-- login must not leak its session id to a subsequently enabled legacy RP.
ALTER TABLE platform_sessions ADD COLUMN legacy_bound boolean NOT NULL DEFAULT true;
-- Some pre-008 directory snapshots have no surviving admission. Preserve
-- their relay eligibility, without admitting them to any M5 application.
CREATE TABLE m5_legacy_subjects (subject uuid PRIMARY KEY);
INSERT INTO m5_legacy_subjects SELECT id FROM subjects;
CREATE TABLE m5_clients (client_id text PRIMARY KEY, enabled boolean NOT NULL DEFAULT false);
CREATE TABLE m5_instances (
 instance_id text PRIMARY KEY, service_id text NOT NULL, app_id text NOT NULL REFERENCES applications,
 resource text UNIQUE NOT NULL, internal_origin text UNIQUE NOT NULL,
 initialized boolean NOT NULL DEFAULT false, enabled boolean NOT NULL DEFAULT false
);
CREATE TABLE m5_edges (
 client_id text REFERENCES m5_clients, instance_id text REFERENCES m5_instances,
 enabled boolean NOT NULL DEFAULT false, PRIMARY KEY(client_id,instance_id)
);
CREATE TABLE m5_capabilities (
 instance_id text REFERENCES m5_instances, profile text, scope text,
 PRIMARY KEY(instance_id,profile,scope)
);
CREATE TABLE m5_policies (
 subject uuid REFERENCES subjects, client_id text, instance_id text, profile text, scope text,
 enabled boolean NOT NULL DEFAULT false, generation bigint NOT NULL DEFAULT 1 CHECK(generation>0),
 PRIMARY KEY(subject,client_id,instance_id,profile,scope),
 FOREIGN KEY(client_id,instance_id) REFERENCES m5_edges,
 FOREIGN KEY(instance_id,profile,scope) REFERENCES m5_capabilities
);
CREATE TABLE m5_reservations (
 caller text, path text, key_hash bytea, request_hash bytea NOT NULL,
 retain_until timestamptz NOT NULL DEFAULT clock_timestamp()+interval '24 hours',
 PRIMARY KEY(caller,path,key_hash)
);
CREATE TABLE m5_grants (
 code_hash bytea PRIMARY KEY, interaction_hash bytea NOT NULL, session_id uuid NOT NULL,
 admission_id uuid NOT NULL, policy_version bigint NOT NULL, generation bigint NOT NULL,
 subject uuid NOT NULL, client_id text NOT NULL, instance_id text NOT NULL, profile text NOT NULL, scope text NOT NULL,
 until_at timestamptz NOT NULL, consumed boolean NOT NULL DEFAULT false, revoked boolean NOT NULL DEFAULT false,
 jti text UNIQUE, issued_at bigint,
 CHECK ((jti IS NULL)=(issued_at IS NULL)),
 FOREIGN KEY(subject,client_id,instance_id,profile,scope) REFERENCES m5_policies
);
CREATE UNIQUE INDEX m5_interaction ON m5_grants(client_id,interaction_hash);
CREATE INDEX m5_grants_session ON m5_grants(session_id) WHERE NOT revoked;
CREATE INDEX m5_grants_live ON m5_grants(until_at) WHERE NOT revoked;
CREATE TABLE m5_streams (instance_id text PRIMARY KEY REFERENCES m5_instances, head bigint NOT NULL DEFAULT 0);
CREATE TABLE m5_events (
 instance_id text REFERENCES m5_streams, seq bigint, event_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
 jti text UNIQUE NOT NULL, delivered boolean NOT NULL DEFAULT false, attempts integer NOT NULL DEFAULT 0,
 due timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(instance_id,seq)
);
CREATE INDEX m5_pending ON m5_events(instance_id,seq) WHERE NOT delivered;

-- Fence pending contexts and issued credentials in the same transaction.
-- Only deliver to actual recipients. No directory/session identifier leaves here.
CREATE FUNCTION m5_emit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
 UPDATE m5_streams SET head=head+1 WHERE instance_id=NEW.instance_id RETURNING head INTO STRICT n;
 INSERT INTO m5_events(instance_id,seq,jti) VALUES(NEW.instance_id,n,NEW.jti);
 RETURN NEW;
END $$;
CREATE TRIGGER m5_emit AFTER UPDATE OF revoked ON m5_grants
 FOR EACH ROW WHEN (NEW.revoked AND NOT OLD.revoked AND NEW.jti IS NOT NULL) EXECUTE FUNCTION m5_emit();

CREATE FUNCTION m5_invalidate() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE sid uuid; aid uuid; cid text; iid text; uid uuid; prof text; cap text;
BEGIN
 CASE TG_TABLE_NAME
  WHEN 'platform_sessions' THEN sid:=OLD.id;
  WHEN 'app_grants' THEN aid:=OLD.id;
  WHEN 'm5_clients' THEN cid:=OLD.client_id;
  WHEN 'm5_instances' THEN iid:=OLD.instance_id;
  WHEN 'm5_edges' THEN cid:=OLD.client_id; iid:=OLD.instance_id;
  WHEN 'm5_policies' THEN
   uid:=OLD.subject; cid:=OLD.client_id; iid:=OLD.instance_id; prof:=OLD.profile; cap:=OLD.scope;
  WHEN 'issuer_config' THEN NULL; -- daemon restart, including with M5 off
 END CASE;
 UPDATE m5_grants SET revoked=true WHERE code_hash IN (
   SELECT code_hash FROM m5_grants WHERE NOT revoked AND until_at>clock_timestamp()
   AND (sid IS NULL OR session_id=sid) AND (aid IS NULL OR admission_id=aid)
   AND (cid IS NULL OR client_id=cid) AND (iid IS NULL OR instance_id=iid)
   AND (uid IS NULL OR subject=uid) AND (prof IS NULL OR profile=prof) AND (cap IS NULL OR scope=cap)
   ORDER BY instance_id,code_hash FOR UPDATE);
 RETURN OLD;
END $$;
CREATE TRIGGER m5_session AFTER UPDATE OF revoked_at ON platform_sessions
 FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL) EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_admission AFTER DELETE OR UPDATE OF policy_version ON app_grants
 FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_client AFTER UPDATE OF enabled ON m5_clients FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_instance AFTER UPDATE OF enabled ON m5_instances FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_edge AFTER UPDATE OF enabled ON m5_edges FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_policy AFTER UPDATE OF enabled ON m5_policies FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
CREATE TRIGGER m5_restart AFTER UPDATE OF write_epoch ON issuer_config FOR EACH ROW EXECUTE FUNCTION m5_invalidate();
ALTER TABLE audit_events ADD COLUMN m5_profile text, ADD COLUMN m5_scope text,
 ADD COLUMN m5_generation bigint, ADD COLUMN m5_request text, ADD COLUMN m5_jti_hash bytea;
