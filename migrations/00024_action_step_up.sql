-- +goose Up
ALTER TABLE applications ADD COLUMN step_up_rules jsonb NOT NULL DEFAULT '{}';
ALTER TABLE user_authentication_methods ADD COLUMN last_step_up_counter bigint;

CREATE TABLE step_up_challenges (
 id uuid PRIMARY KEY,
 application_id uuid NOT NULL REFERENCES applications(id),
 user_id uuid NOT NULL REFERENCES users(id),
 session_id uuid NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
 audience text NOT NULL,
 operation jsonb NOT NULL,
 nonce text NOT NULL UNIQUE,
 expires_at timestamptz NOT NULL,
 options_ciphertext text,
 origin text,
 attempts integer NOT NULL DEFAULT 0,
 cancelled_at timestamptz,
 assertion_digest bytea UNIQUE,
 factor_id uuid,
 factor text CHECK (factor IN ('totp','passkey_uv')),
 authenticated_at timestamptz,
 consumed_at timestamptz
);
CREATE INDEX step_up_expiry ON step_up_challenges(expires_at);

-- Operation IDs outlive individual challenges, session rotation and retries.
CREATE TABLE step_up_operations (
 application_id uuid NOT NULL REFERENCES applications(id),
 audience text NOT NULL,
 user_id uuid NOT NULL,
 operation_id uuid NOT NULL,
 completed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(application_id,audience,user_id,operation_id)
);

ALTER TABLE step_up_challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON step_up_challenges USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON step_up_challenges
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
ALTER TABLE step_up_operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON step_up_operations USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON step_up_operations
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose Down
DROP TABLE step_up_operations, step_up_challenges;
ALTER TABLE user_authentication_methods DROP COLUMN last_step_up_counter;
ALTER TABLE applications DROP COLUMN step_up_rules;
