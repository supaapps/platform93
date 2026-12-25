package database

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Runtime roles are provisioned outside migrations: logins are cluster-wide,
// whereas each installation grants access to its own dedicated database.
func GrantRuntime(ctx context.Context, url, role string) error {
	if role == "" || strings.EqualFold(role, "public") || strings.HasPrefix(role, "pg_") {
		return errors.New("invalid runtime role")
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		var safe bool
		err := tx.QueryRow(ctx, `SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR
 EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid) OR
 has_schema_privilege(oid,'public','CREATE') OR
 EXISTS(SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid))
 FROM pg_roles r WHERE rolname=$1`, role).Scan(&safe)
		if err != nil {
			return fmt.Errorf("lookup runtime role: %w", err)
		}
		if !safe {
			return errors.New("runtime must be a dedicated unprivileged role")
		}
		name := pgx.Identifier{role}.Sanitize()
		for _, stmt := range []string{
			"GRANT USAGE ON SCHEMA public TO ",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ",
			"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ",
			"GRANT EXECUTE ON FUNCTION public.p93_user_quota(uuid) TO ",
			"GRANT EXECUTE ON FUNCTION public.p93_org_inviter(uuid,uuid) TO ",
			"REVOKE ALL ON public.goose_db_version FROM ",
			"REVOKE ALL ON public.river_migration FROM ",
		} {
			if _, err = tx.Exec(ctx, stmt+name); err != nil {
				return err
			}
		}
		return nil
	})
}

func OpenRuntime(ctx context.Context, url string) (*pgxpool.Pool, error) {
	db, err := Open(ctx, url)
	if err != nil {
		return nil, err
	}
	var safe bool
	err = db.QueryRow(ctx, `SELECT current_user=session_user AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid)
 AND NOT has_schema_privilege('public','CREATE')
 AND public.p93_scope() IS NULL
 AND has_function_privilege('public.p93_user_quota(uuid)','EXECUTE')
 AND has_function_privilege('public.p93_org_inviter(uuid,uuid)','EXECUTE')
 AND row_security_active('public.users')
 AND has_table_privilege('public.users','SELECT')
 AND NOT EXISTS(SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p')
 AND (c.relowner=r.oid OR has_table_privilege(c.oid,'TRUNCATE') OR
 ((c.relrowsecurity OR c.relname IN ('organizations','outbox','apple_identity_tokens','apple_token_revocations',
 'entitlement_grant_actions','local_entitlement_request_actions','notification_attachments','notification_attempts',
 'notification_template_assets','price_features','product_features') OR EXISTS (
 SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND NOT a.attisdropped AND a.attname IN ('application_id','organization_id','scope_id')))
 AND NOT row_security_active(c.oid))))
 FROM pg_roles r WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		db.Close()
		if err != nil {
			return nil, fmt.Errorf("verify runtime database role and migrations: %w", err)
		}
		return nil, errors.New("runtime database role must be unprivileged with tenant row security active; use a separate migration owner")
	}
	return db, nil
}
