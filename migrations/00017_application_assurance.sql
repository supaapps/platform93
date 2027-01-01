-- +goose Up
-- All state inherits the tenant policies on these tables.
ALTER TABLE applications ADD COLUMN assurance_policy jsonb NOT NULL DEFAULT '{}';
ALTER TABLE users ADD COLUMN assurance_tier text NOT NULL DEFAULT 'inherit'
 CHECK (assurance_tier IN ('inherit','mfa','passkey','two_passkeys'));
ALTER TABLE workspaces ADD COLUMN assurance_tier text NOT NULL DEFAULT 'inherit'
 CHECK (assurance_tier IN ('inherit','mfa','passkey','two_passkeys'));
ALTER TABLE user_authentication_methods ADD COLUMN discoverable_verified_at timestamptz,
 ADD COLUMN enrollment_id uuid;
ALTER TABLE mfa_login_challenges ADD COLUMN enrollment_only boolean NOT NULL DEFAULT false,
 ADD COLUMN enrollment_digest bytea UNIQUE;
ALTER TABLE webauthn_ceremonies ALTER COLUMN user_id DROP NOT NULL,
 DROP CONSTRAINT webauthn_ceremonies_intent_check,
 ADD CONSTRAINT webauthn_ceremonies_discovery_check CHECK ((intent='discover' AND user_id IS NULL AND user_session_id IS NULL AND mfa_challenge_id IS NULL)
 OR (intent IN ('register','authenticate') AND user_id IS NOT NULL));

-- +goose Down
DELETE FROM webauthn_ceremonies WHERE intent='discover' OR (intent='register' AND user_session_id IS NULL);
ALTER TABLE webauthn_ceremonies DROP CONSTRAINT webauthn_ceremonies_discovery_check,
 ALTER COLUMN user_id SET NOT NULL, ADD CONSTRAINT webauthn_ceremonies_intent_check CHECK (intent IN ('register','authenticate'));
DELETE FROM mfa_login_challenges WHERE enrollment_only;
ALTER TABLE mfa_login_challenges DROP COLUMN enrollment_only, DROP COLUMN enrollment_digest;
ALTER TABLE user_authentication_methods DROP COLUMN discoverable_verified_at, DROP COLUMN enrollment_id;
ALTER TABLE workspaces DROP COLUMN assurance_tier;
ALTER TABLE users DROP COLUMN assurance_tier;
ALTER TABLE applications DROP COLUMN assurance_policy;
