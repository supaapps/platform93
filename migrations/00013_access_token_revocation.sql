-- +goose Up
ALTER TABLE applications ADD CONSTRAINT applications_access_token_ttl_check CHECK (
    CASE WHEN NOT (internal_config ? 'access_token_ttl_seconds') THEN true
         WHEN jsonb_typeof(internal_config->'access_token_ttl_seconds')='number' THEN
           (internal_config->>'access_token_ttl_seconds') ~ '^[0-9]{2,3}$'
           AND (internal_config->>'access_token_ttl_seconds')::numeric BETWEEN 60 AND 300
         ELSE false END);
ALTER TABLE user_sessions ADD COLUMN refresh_attempt_digest bytea, ADD COLUMN refresh_result_ciphertext text;
CREATE INDEX user_refresh_recovery_expiry ON user_sessions(previous_valid_until) WHERE refresh_result_ciphertext IS NOT NULL;
ALTER TABLE oauth_sessions ADD COLUMN refresh_attempt_digest bytea,
    ADD COLUMN refresh_result_ciphertext text, ADD COLUMN refresh_result_until timestamptz,
    ADD COLUMN refresh_successor_digest bytea;
CREATE INDEX oauth_refresh_recovery_expiry ON oauth_sessions(refresh_result_until) WHERE refresh_result_until IS NOT NULL;
CREATE TABLE application_access_tokens (
    application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    jti uuid NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('user', 'client')),
    subject_id uuid NOT NULL,
    authorization_state bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (application_id, jti)
);
CREATE INDEX application_access_tokens_subject ON application_access_tokens(application_id, subject_type, subject_id) WHERE revoked_at IS NULL;
CREATE INDEX application_access_tokens_feed ON application_access_tokens(application_id, expires_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX application_access_tokens_expiry ON application_access_tokens(expires_at);

-- +goose StatementBegin
CREATE FUNCTION p93_access_token_lock(app uuid, shared boolean) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    IF shared THEN
        PERFORM pg_advisory_xact_lock_shared(hashtextextended('authz-access:' || app::text, 0));
    ELSE
        PERFORM pg_advisory_xact_lock(hashtextextended('authz-access:' || app::text, 0));
    END IF;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION p93_access_token_state(app uuid, kind text, subject uuid) RETURNS bytea
LANGUAGE sql STABLE AS $$
    WITH assigned AS (
        SELECT r.key, r.permissions,
            '/applications/' || app::text || coalesce('/workspaces/' || a.workspace_id::text, '') AS prefix
        FROM role_assignments a JOIN roles r ON (r.application_id,r.id)=(a.application_id,a.role_id)
        WHERE a.application_id=app AND
            ((kind='user' AND a.user_id=subject) OR (kind='client' AND a.client_id=subject))
    ), claims AS (
        SELECT 'role:' || prefix || '/roles/' || key AS value FROM assigned
        UNION SELECT prefix || '/roles/' || key FROM assigned
        UNION SELECT prefix || '/' || replace(permission, ':', '/') FROM assigned CROSS JOIN LATERAL unnest(permissions) AS p(permission)
        UNION SELECT canonical_scope FROM permission_grants g WHERE g.application_id=app AND g.revoked_at IS NULL
          AND ((kind='user' AND g.user_id=subject) OR (kind='client' AND g.client_id=subject))
        UNION SELECT '/applications/' || app::text || '/workspaces/' || id::text || '/*'
          FROM workspaces WHERE kind='user' AND application_id=app AND owner_user_id=subject AND deleted_at IS NULL
    )
    SELECT sha256(convert_to(ARRAY(SELECT value FROM claims ORDER BY value COLLATE "C")::text, 'UTF8'));
$$;
-- +goose StatementEnd

-- Acquire the exclusive lock even for writes made outside the HTTP handlers.
-- +goose StatementBegin
CREATE FUNCTION p93_lock_authorization_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM p93_access_token_lock(CASE WHEN TG_OP='DELETE' THEN OLD.application_id ELSE NEW.application_id END, false);
    IF TG_OP='UPDATE' AND NEW.application_id <> OLD.application_id THEN
        RAISE EXCEPTION 'authorization rows cannot move between applications';
    END IF;
    RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION p93_revoke_changed_token_ids() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    before_row jsonb := CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) ELSE '{}'::jsonb END;
    after_row jsonb := CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) ELSE '{}'::jsonb END;
    app uuid := coalesce(after_row->>'application_id', before_row->>'application_id')::uuid;
    target_role uuid := CASE WHEN TG_TABLE_NAME='roles' THEN coalesce(after_row->>'id', before_row->>'id')::uuid END;
BEGIN
    WITH candidates AS (
        SELECT 'user' AS kind, v.id::uuid AS id FROM (VALUES
            (before_row->>'user_id'), (after_row->>'user_id'),
            (before_row->>'owner_user_id'), (after_row->>'owner_user_id')) v(id) WHERE v.id IS NOT NULL
        UNION SELECT 'client', v.id::uuid FROM (VALUES (before_row->>'client_id'), (after_row->>'client_id')) v(id) WHERE v.id IS NOT NULL
        UNION SELECT CASE WHEN a.user_id IS NULL THEN 'client' ELSE 'user' END, coalesce(a.user_id,a.client_id)
            FROM role_assignments a WHERE a.application_id=app AND a.role_id=target_role
    ), states AS MATERIALIZED (
        SELECT kind,id,p93_access_token_state(app,kind,id) AS state FROM candidates
    )
    UPDATE application_access_tokens t SET revoked_at=clock_timestamp()
    FROM states s WHERE t.application_id=app AND t.subject_type=s.kind AND t.subject_id=s.id
        AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()-interval '30 seconds'
        AND t.authorization_state IS DISTINCT FROM s.state;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['roles','role_assignments','permission_grants','workspaces','workspace_memberships'] LOOP
        EXECUTE format('CREATE TRIGGER p93_authorization_lock BEFORE INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION p93_lock_authorization_change()', relation);
        EXECUTE format('CREATE CONSTRAINT TRIGGER p93_authorization_revoke AFTER INSERT OR UPDATE OR DELETE ON %I DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION p93_revoke_changed_token_ids()', relation);
    END LOOP;
END;
$$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE applications DROP CONSTRAINT applications_access_token_ttl_check;
-- +goose StatementBegin
DO $$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['roles','role_assignments','permission_grants','workspaces','workspace_memberships'] LOOP
        EXECUTE format('DROP TRIGGER p93_authorization_revoke ON %I', relation);
        EXECUTE format('DROP TRIGGER p93_authorization_lock ON %I', relation);
    END LOOP;
END;
$$;
-- +goose StatementEnd
DROP FUNCTION p93_revoke_changed_token_ids();
DROP FUNCTION p93_lock_authorization_change();
DROP FUNCTION p93_access_token_state(uuid,text,uuid);
DROP FUNCTION p93_access_token_lock(uuid,boolean);
DROP TABLE application_access_tokens;
ALTER TABLE user_sessions DROP COLUMN refresh_attempt_digest, DROP COLUMN refresh_result_ciphertext;
ALTER TABLE oauth_sessions DROP COLUMN refresh_attempt_digest, DROP COLUMN refresh_result_ciphertext,
    DROP COLUMN refresh_result_until, DROP COLUMN refresh_successor_digest;
