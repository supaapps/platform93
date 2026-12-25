-- +goose Up
-- Migrations and maintenance run as owner. Runtime must be an unrelated,
-- non-BYPASSRLS role. Scope is set by trusted server code, never by clients.
-- Only maintenance may bind a generated cluster login to this database.
CREATE TABLE public.platform93_runtime_binding (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 login name NOT NULL
);
-- +goose StatementBegin
CREATE FUNCTION public.p93_scope() RETURNS text LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT nullif(current_setting('platform93.scope', true), '')
$$;
CREATE FUNCTION public.p93_id(kind text) RETURNS uuid LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT CASE WHEN split_part(public.p93_scope(), ':', 1)=kind
 AND public.p93_scope() ~ '^[a-z]+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 THEN split_part(public.p93_scope(), ':', 2)::uuid END
$$;
CREATE FUNCTION public.p93_org(org uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT org=public.p93_id('org') OR EXISTS (
   SELECT 1 FROM public.organization_memberships m
   WHERE m.control_user_id=public.p93_id('member') AND m.organization_id=org)
$$;
CREATE FUNCTION public.p93_app(app uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN public.p93_id('app') IS NOT NULL THEN app=public.p93_id('app')
 ELSE EXISTS (SELECT 1 FROM public.applications a WHERE a.id=app) END
$$;
CREATE FUNCTION public.p93_parent(org uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS (SELECT 1 FROM public.applications a WHERE a.id=public.p93_id('app') AND a.organization_id=org)
$$;

-- An application can test its own quota without reading sibling accounts.
CREATE FUNCTION public.p93_user_quota(app uuid) RETURNS TABLE(max_users integer, used bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE org uuid;
BEGIN
 SELECT p.organization_id,p.max_users INTO STRICT org,max_users FROM public.organization_policies p
 JOIN public.applications a ON a.organization_id=p.organization_id
 WHERE a.id=app AND (public.p93_scope()='installation' OR app=public.p93_id('app') OR public.p93_org(a.organization_id))
 FOR UPDATE OF p;
 IF max_users IS NOT NULL THEN
   SELECT count(*) INTO used FROM public.users u JOIN public.applications a ON a.id=u.application_id
   WHERE a.organization_id=org AND u.status<>'deleted';
 END IF;
 RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION public.p93_user_quota(uuid) FROM PUBLIC;

-- A recipient accepting an invitation needs a live authorization decision,
-- not read access to the parent organization's member directory.
CREATE FUNCTION public.p93_org_inviter(app uuid, inviter uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 SELECT EXISTS (SELECT FROM public.applications a JOIN public.organization_memberships m
 ON m.organization_id=a.organization_id WHERE a.id=app AND a.deleted_at IS NULL
 AND m.control_user_id=inviter AND m.role IN ('owner','admin')
 AND (public.p93_scope()='installation' OR app=public.p93_id('app') OR public.p93_org(a.organization_id)))
$$;
REVOKE ALL ON FUNCTION public.p93_org_inviter(uuid,uuid) FROM PUBLIC;
-- +goose StatementEnd
ALTER TABLE public.organization_memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.organization_memberships USING (public.p93_scope()='installation' OR organization_id=public.p93_id('org'));
CREATE POLICY inherited ON public.organization_memberships FOR SELECT USING (control_user_id=public.p93_id('member'));
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.organizations USING (public.p93_scope()='installation' OR id=public.p93_id('org'));
CREATE POLICY inherited ON public.organizations FOR SELECT USING (public.p93_org(id) OR public.p93_parent(id));
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('organization_policies control_user_invitations',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR public.p93_org(organization_id))$stmt$,t);
   IF t='organization_policies' THEN
     EXECUTE format($stmt$CREATE POLICY inherited ON public.%I FOR SELECT USING (public.p93_parent(organization_id))$stmt$,t);
   END IF;
 END LOOP;
END $$;
-- +goose StatementEnd
ALTER TABLE public.applications ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.applications USING (public.p93_scope()='installation' OR organization_id=public.p93_id('org'));
CREATE POLICY visible ON public.applications FOR SELECT USING (id=public.p93_id('app') OR public.p93_org(organization_id));
CREATE POLICY configure ON public.applications FOR UPDATE USING (id=public.p93_id('app'));
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('addresses application_access_tokens application_domains application_invitations application_secrets billing_customers billing_profiles billing_subject_cancellations checkout_sessions clients daily_user_activity delegations disputes entitlement_grants external_auth_challenges external_auth_email_enrollments external_auth_exchanges features hosted_auth_interactions hosted_auth_sessions invitation_authorization_codes invitation_email_challenges invoices local_entitlement_requests login_challenges mfa_login_challenges notification_preferences oauth_client_assertion_jtis oauth_connections oauth_consents oauth_resource_clients oauth_resources oauth_sessions payments permission_grants personal_api_keys prices products provider_events provider_mappings reconciliation_runs refunds role_assignments roles subscriptions user_authentication_methods user_identities user_recovery_codes user_sessions users webauthn_ceremonies webhook_deliveries webhook_endpoints workspace_memberships workspaces',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR public.p93_app(application_id))$stmt$,t);
 END LOOP;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('audit_exports audit_records notifications',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR public.p93_app(application_id) OR (application_id IS NULL AND public.p93_org(organization_id)))$stmt$,t);
 END LOOP;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('auth_provider_configs notification_providers provider_connections storage_providers',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR public.p93_app(application_id) OR (application_id IS NULL AND public.p93_org(organization_id)))$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY inherited ON public.%I FOR SELECT USING (application_id IS NULL AND inheritable AND (organization_id IS NULL OR public.p93_parent(organization_id)) AND (public.p93_id('app') IS NOT NULL OR public.p93_id('org') IS NOT NULL OR public.p93_id('member') IS NOT NULL))$stmt$,t);
 END LOOP;
END $$;
-- +goose StatementEnd
ALTER TABLE public.sender_identities ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.sender_identities USING (public.p93_scope()='installation' OR public.p93_app(application_id) OR (application_id IS NULL AND public.p93_org(organization_id)));
CREATE POLICY inherited ON public.sender_identities FOR SELECT USING (application_id IS NULL AND (organization_id IS NULL OR public.p93_parent(organization_id)) AND (public.p93_id('app') IS NOT NULL OR public.p93_id('org') IS NOT NULL OR public.p93_id('member') IS NOT NULL));
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('event_type_definitions notification_templates',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR public.p93_app(application_id))$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY inherited ON public.%I FOR SELECT USING (application_id IS NULL AND (public.p93_id('app') IS NOT NULL OR public.p93_id('org') IS NOT NULL OR public.p93_id('member') IS NOT NULL))$stmt$,t);
 END LOOP;
END $$;
-- +goose StatementEnd
ALTER TABLE public.storage_objects ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.storage_objects USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE POLICY inherited ON public.storage_objects FOR SELECT USING (
 application_id IS NULL AND owner_type='installation' AND visibility='public' AND status='ready'
 AND public.p93_id('app') IS NOT NULL);
ALTER TABLE public.hosted_auth_branding ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.hosted_auth_branding USING (public.p93_scope()='installation' OR (scope_type='application' AND public.p93_app(scope_id)) OR (scope_type='organization' AND public.p93_org(scope_id)));
CREATE POLICY inherited ON public.hosted_auth_branding FOR SELECT USING ((scope_type='installation' OR (scope_type='organization' AND public.p93_parent(scope_id))) AND (public.p93_id('app') IS NOT NULL OR public.p93_id('org') IS NOT NULL OR public.p93_id('member') IS NOT NULL));
ALTER TABLE public.idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.idempotency_records ADD COLUMN organization_id uuid;
ALTER TABLE public.idempotency_records ALTER COLUMN organization_id SET DEFAULT public.p93_id('org');
CREATE POLICY tenant ON public.idempotency_records USING (public.p93_scope()='installation' OR public.p93_app(application_id) OR (application_id IS NULL AND organization_id=public.p93_id('org')));
ALTER TABLE public.domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.domain_events ADD COLUMN organization_id uuid;
ALTER TABLE public.domain_events ALTER COLUMN organization_id SET DEFAULT public.p93_id('org');
CREATE POLICY tenant ON public.domain_events USING (public.p93_scope()='installation' OR public.p93_app(application_id) OR (application_id IS NULL AND organization_id=public.p93_id('org')));
ALTER TABLE public.entitlement_grant_actions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.entitlement_grant_actions USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.entitlement_grants p WHERE p.id=grant_id));
ALTER TABLE public.local_entitlement_request_actions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.local_entitlement_request_actions USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.local_entitlement_requests p WHERE p.id=request_id));
-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY string_to_array('notification_attachments notification_attempts',' ') LOOP
   EXECUTE format($stmt$ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY$stmt$,t);
   EXECUTE format($stmt$CREATE POLICY tenant ON public.%I USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.notifications p WHERE p.id=notification_id))$stmt$,t);
 END LOOP;
END $$;
-- +goose StatementEnd
ALTER TABLE public.outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.outbox USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.domain_events p WHERE p.id=event_id));
ALTER TABLE public.apple_identity_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.apple_identity_tokens USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.user_identities p WHERE p.id=identity_id));
ALTER TABLE public.price_features ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.price_features USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.prices p JOIN public.features f ON f.application_id=p.application_id WHERE p.id=price_id AND f.id=feature_id));
ALTER TABLE public.product_features ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.product_features USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.products p JOIN public.features f ON f.application_id=p.application_id WHERE p.id=product_id AND f.id=feature_id));
ALTER TABLE public.notification_template_assets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.notification_template_assets USING (public.p93_scope()='installation' OR EXISTS (SELECT FROM public.notification_templates p WHERE p.id=notification_template_id AND public.p93_app(p.application_id)));
CREATE POLICY inherited ON public.notification_template_assets FOR SELECT USING (EXISTS (SELECT FROM public.notification_templates p WHERE p.id=notification_template_id));
ALTER TABLE public.apple_token_revocations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.apple_token_revocations USING (public.p93_scope()='installation');
CREATE POLICY enqueue ON public.apple_token_revocations FOR INSERT WITH CHECK (EXISTS (SELECT FROM public.user_identities p WHERE p.id=identity_id));

-- FOR SHARE also evaluates UPDATE policies. Permit locking inherited rows,
-- never writing them. Prevent moving a row into an allowed tenant to evade
-- WITH CHECK (permissive UPDATE policies are ORed together).
CREATE POLICY lock_inherited ON public.provider_connections FOR UPDATE
 USING (application_id IS NULL AND inheritable AND (organization_id IS NULL OR public.p93_parent(organization_id))
        AND public.p93_id('app') IS NOT NULL) WITH CHECK (false);
CREATE POLICY lock_inherited ON public.storage_objects FOR UPDATE
 USING (application_id IS NULL AND owner_type='installation' AND public.p93_id('app') IS NOT NULL) WITH CHECK (false);
-- +goose StatementBegin
CREATE FUNCTION public.p93_immutable_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT pg_catalog.row_security_active(TG_RELID) THEN RETURN NEW; END IF;
 IF (to_jsonb(OLD)->'application_id') IS DISTINCT FROM (to_jsonb(NEW)->'application_id')
 OR (to_jsonb(OLD)->'organization_id') IS DISTINCT FROM (to_jsonb(NEW)->'organization_id') THEN
   RAISE EXCEPTION 'Cannot change tenant' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF organization_id ON public.applications FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id,organization_id ON public.provider_connections FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.storage_objects FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose Down
DROP TABLE public.platform93_runtime_binding;
DROP FUNCTION public.p93_org_inviter(uuid,uuid);
DROP TRIGGER immutable_tenant ON public.applications;
DROP TRIGGER immutable_tenant ON public.provider_connections;
DROP TRIGGER immutable_tenant ON public.storage_objects;
DROP FUNCTION public.p93_immutable_tenant();
DROP POLICY lock_inherited ON public.provider_connections;
DROP POLICY lock_inherited ON public.storage_objects;
DROP POLICY visible ON public.applications;
DROP POLICY configure ON public.applications;
DROP POLICY tenant ON public.organization_memberships;
DROP POLICY inherited ON public.organization_memberships;
ALTER TABLE public.organization_memberships DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.organizations;
DROP POLICY inherited ON public.organizations;
ALTER TABLE public.organizations DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.organization_policies;
DROP POLICY inherited ON public.organization_policies;
ALTER TABLE public.organization_policies DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.control_user_invitations;
ALTER TABLE public.control_user_invitations DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.applications;
ALTER TABLE public.applications DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.addresses;
ALTER TABLE public.addresses DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.application_access_tokens;
ALTER TABLE public.application_access_tokens DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.application_domains;
ALTER TABLE public.application_domains DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.application_invitations;
ALTER TABLE public.application_invitations DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.application_secrets;
ALTER TABLE public.application_secrets DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.billing_customers;
ALTER TABLE public.billing_customers DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.billing_profiles;
ALTER TABLE public.billing_profiles DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.billing_subject_cancellations;
ALTER TABLE public.billing_subject_cancellations DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.checkout_sessions;
ALTER TABLE public.checkout_sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.clients;
ALTER TABLE public.clients DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.daily_user_activity;
ALTER TABLE public.daily_user_activity DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.delegations;
ALTER TABLE public.delegations DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.disputes;
ALTER TABLE public.disputes DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.entitlement_grants;
ALTER TABLE public.entitlement_grants DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.external_auth_challenges;
ALTER TABLE public.external_auth_challenges DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.external_auth_email_enrollments;
ALTER TABLE public.external_auth_email_enrollments DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.external_auth_exchanges;
ALTER TABLE public.external_auth_exchanges DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.features;
ALTER TABLE public.features DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.hosted_auth_interactions;
ALTER TABLE public.hosted_auth_interactions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.hosted_auth_sessions;
ALTER TABLE public.hosted_auth_sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.invitation_authorization_codes;
ALTER TABLE public.invitation_authorization_codes DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.invitation_email_challenges;
ALTER TABLE public.invitation_email_challenges DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.invoices;
ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.local_entitlement_requests;
ALTER TABLE public.local_entitlement_requests DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.login_challenges;
ALTER TABLE public.login_challenges DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.mfa_login_challenges;
ALTER TABLE public.mfa_login_challenges DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_preferences;
ALTER TABLE public.notification_preferences DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_client_assertion_jtis;
ALTER TABLE public.oauth_client_assertion_jtis DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_connections;
ALTER TABLE public.oauth_connections DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_consents;
ALTER TABLE public.oauth_consents DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_resource_clients;
ALTER TABLE public.oauth_resource_clients DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_resources;
ALTER TABLE public.oauth_resources DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.oauth_sessions;
ALTER TABLE public.oauth_sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.payments;
ALTER TABLE public.payments DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.permission_grants;
ALTER TABLE public.permission_grants DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.personal_api_keys;
ALTER TABLE public.personal_api_keys DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.prices;
ALTER TABLE public.prices DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.products;
ALTER TABLE public.products DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.provider_events;
ALTER TABLE public.provider_events DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.provider_mappings;
ALTER TABLE public.provider_mappings DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.reconciliation_runs;
ALTER TABLE public.reconciliation_runs DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.refunds;
ALTER TABLE public.refunds DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.role_assignments;
ALTER TABLE public.role_assignments DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.roles;
ALTER TABLE public.roles DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.subscriptions;
ALTER TABLE public.subscriptions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.user_authentication_methods;
ALTER TABLE public.user_authentication_methods DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.user_identities;
ALTER TABLE public.user_identities DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.user_recovery_codes;
ALTER TABLE public.user_recovery_codes DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.user_sessions;
ALTER TABLE public.user_sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.users;
ALTER TABLE public.users DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.webauthn_ceremonies;
ALTER TABLE public.webauthn_ceremonies DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.webhook_deliveries;
ALTER TABLE public.webhook_deliveries DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.webhook_endpoints;
ALTER TABLE public.webhook_endpoints DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.workspace_memberships;
ALTER TABLE public.workspace_memberships DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.workspaces;
ALTER TABLE public.workspaces DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.audit_exports;
ALTER TABLE public.audit_exports DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.audit_records;
ALTER TABLE public.audit_records DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notifications;
ALTER TABLE public.notifications DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.auth_provider_configs;
DROP POLICY inherited ON public.auth_provider_configs;
ALTER TABLE public.auth_provider_configs DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_providers;
DROP POLICY inherited ON public.notification_providers;
ALTER TABLE public.notification_providers DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.provider_connections;
DROP POLICY inherited ON public.provider_connections;
ALTER TABLE public.provider_connections DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.storage_providers;
DROP POLICY inherited ON public.storage_providers;
ALTER TABLE public.storage_providers DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.sender_identities;
DROP POLICY inherited ON public.sender_identities;
ALTER TABLE public.sender_identities DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.event_type_definitions;
DROP POLICY inherited ON public.event_type_definitions;
ALTER TABLE public.event_type_definitions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_templates;
DROP POLICY inherited ON public.notification_templates;
ALTER TABLE public.notification_templates DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.storage_objects;
DROP POLICY inherited ON public.storage_objects;
ALTER TABLE public.storage_objects DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.hosted_auth_branding;
DROP POLICY inherited ON public.hosted_auth_branding;
ALTER TABLE public.hosted_auth_branding DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.idempotency_records;
ALTER TABLE public.idempotency_records DROP COLUMN organization_id;
ALTER TABLE public.idempotency_records DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.domain_events;
ALTER TABLE public.domain_events DROP COLUMN organization_id;
ALTER TABLE public.domain_events DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.entitlement_grant_actions;
ALTER TABLE public.entitlement_grant_actions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.local_entitlement_request_actions;
ALTER TABLE public.local_entitlement_request_actions DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_attachments;
ALTER TABLE public.notification_attachments DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_attempts;
ALTER TABLE public.notification_attempts DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.outbox;
ALTER TABLE public.outbox DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.apple_identity_tokens;
ALTER TABLE public.apple_identity_tokens DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.price_features;
ALTER TABLE public.price_features DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.product_features;
ALTER TABLE public.product_features DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.notification_template_assets;
DROP POLICY inherited ON public.notification_template_assets;
ALTER TABLE public.notification_template_assets DISABLE ROW LEVEL SECURITY;
DROP POLICY tenant ON public.apple_token_revocations;
DROP POLICY enqueue ON public.apple_token_revocations;
ALTER TABLE public.apple_token_revocations DISABLE ROW LEVEL SECURITY;
DROP FUNCTION public.p93_user_quota(uuid), public.p93_parent(uuid), public.p93_app(uuid), public.p93_org(uuid), public.p93_id(text), public.p93_scope();
