-- +goose Up
ALTER TABLE account_changes DROP CONSTRAINT account_changes_action_check,
 ADD CONSTRAINT account_changes_action_check CHECK (action IN ('email','password','mfa_removal','unlink','recovery','security_contact'));

CREATE UNIQUE INDEX security_contact_user ON users(application_id,id);
CREATE UNIQUE INDEX security_alert_receipt ON audit_records(application_id,actor_id,target_id,(changes->>'event_id'))
 WHERE action='security_alert.suspicious_activity';
CREATE TABLE security_contacts (
 id uuid PRIMARY KEY,
 application_id uuid NOT NULL REFERENCES applications(id),
 user_id uuid NOT NULL,
 FOREIGN KEY(application_id,user_id) REFERENCES users(application_id,id) ON DELETE CASCADE,
 UNIQUE(application_id,id),
 channel text NOT NULL CHECK(channel IN ('email','sms','webhook')),
 destination_ciphertext text NOT NULL,
 destination_digest bytea NOT NULL,
 replaces uuid,
 session_id uuid NOT NULL,
 proof_digest bytea,
 attempts int NOT NULL DEFAULT 0,
 expires_at timestamptz NOT NULL DEFAULT now()+interval '10 minutes',
 verified_at timestamptz,
 active_at timestamptz,
 removed_at timestamptz,
 CHECK(active_at IS NULL OR (verified_at IS NOT NULL AND proof_digest IS NULL))
);
CREATE UNIQUE INDEX security_contact_active ON security_contacts(application_id,user_id,destination_digest)
 WHERE active_at IS NOT NULL AND removed_at IS NULL;

CREATE TABLE security_deliveries (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 application_id uuid NOT NULL,
 contact_id uuid NOT NULL,
 FOREIGN KEY(application_id,contact_id) REFERENCES security_contacts(application_id,id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN ('verification','pending_change','sign_in','passkey','payment_method','suspicious_activity')),
 event_key text NOT NULL,
 proof_ciphertext text,
 UNIQUE(contact_id,kind,event_key),
 status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','delivered','dead')),
 due_at timestamptz NOT NULL DEFAULT now(),
 attempts int NOT NULL DEFAULT 0,
 last_attempt_at timestamptz,
 results text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX security_due ON security_deliveries(due_at,id) WHERE status='queued';
CREATE TABLE security_sms_limits (
 application_id uuid PRIMARY KEY REFERENCES applications(id),
 window_start timestamptz NOT NULL DEFAULT now(),
 attempts int NOT NULL DEFAULT 1
);
ALTER TABLE security_contacts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_contacts USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON security_contacts
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
ALTER TABLE security_deliveries ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_deliveries USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON security_deliveries
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
ALTER TABLE security_sms_limits ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON security_sms_limits USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON security_sms_limits
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.p93_security_alert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 alert_key text := NEW.id::text;
BEGIN
 IF TG_ARGV[0]='passkey' THEN
   alert_key := alert_key || ':' || NEW.status;
 END IF;
 INSERT INTO public.security_deliveries(application_id,contact_id,kind,event_key)
 SELECT application_id,id,TG_ARGV[0],alert_key FROM public.security_contacts
 WHERE application_id=NEW.application_id AND user_id=NEW.user_id
 AND active_at IS NOT NULL AND removed_at IS NULL AND verified_at IS NOT NULL
 ON CONFLICT DO NOTHING;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER security_pending AFTER INSERT ON account_changes
 FOR EACH ROW EXECUTE FUNCTION public.p93_security_alert('pending_change');
CREATE TRIGGER security_sign_in AFTER INSERT ON user_sessions
 FOR EACH ROW WHEN (NEW.delegation_id IS NULL) EXECUTE FUNCTION public.p93_security_alert('sign_in');
CREATE TRIGGER security_passkey_add AFTER INSERT ON user_authentication_methods
 FOR EACH ROW WHEN (NEW.method_type='webauthn' AND NEW.status='active') EXECUTE FUNCTION public.p93_security_alert('passkey');
CREATE TRIGGER security_passkey_change AFTER UPDATE OF status ON user_authentication_methods
 FOR EACH ROW WHEN (NEW.method_type='webauthn' AND OLD.status<>NEW.status)
 EXECUTE FUNCTION public.p93_security_alert('passkey');

-- +goose Down
DROP TRIGGER security_passkey_change ON user_authentication_methods;
DROP TRIGGER security_passkey_add ON user_authentication_methods;
DROP TRIGGER security_sign_in ON user_sessions;
DROP TRIGGER security_pending ON account_changes;
DROP FUNCTION public.p93_security_alert();
DROP TABLE security_deliveries,security_sms_limits,security_contacts;
DROP INDEX security_contact_user;
DROP INDEX security_alert_receipt;
DELETE FROM account_changes WHERE action='security_contact';
ALTER TABLE account_changes DROP CONSTRAINT account_changes_action_check,
 ADD CONSTRAINT account_changes_action_check CHECK (action IN ('email','password','mfa_removal','unlink','recovery'));
