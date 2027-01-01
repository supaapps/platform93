-- +goose Up
-- Postpaid is intentionally not persistable until approval verification exists.
ALTER TABLE public.billing_profiles
    ADD COLUMN default_strategy text NOT NULL DEFAULT 'direct',
    ADD COLUMN permitted_strategies text[] NOT NULL DEFAULT '{direct}',
    ADD CONSTRAINT billing_account_strategies CHECK (
        permitted_strategies IN ('{direct}', '{prepaid}', '{direct,prepaid}', '{prepaid,direct}')
        AND default_strategy = ANY(permitted_strategies)
    );

-- An absent row or an empty list disables customer selection. This is not
-- permission to override an account default on the legacy checkout route.
CREATE TABLE public.billing_choice_policies (
    application_id uuid PRIMARY KEY REFERENCES public.applications(id),
    allowlist text[] NOT NULL CHECK (allowlist IN ('{}','{direct}','{prepaid}','{direct,prepaid}','{prepaid,direct}')),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0)
);
ALTER TABLE public.billing_choice_policies ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_choice_policies
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE POLICY tenant ON public.billing_choice_policies
    USING (public.p93_scope()='installation' OR public.p93_app(application_id));

-- Profiles and addresses already have tenant policies from the isolation migration.
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_profiles
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.addresses
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose Down
DROP TRIGGER immutable_tenant ON public.addresses;
DROP TRIGGER immutable_tenant ON public.billing_profiles;
DROP TABLE public.billing_choice_policies;
ALTER TABLE public.billing_profiles DROP COLUMN permitted_strategies, DROP COLUMN default_strategy;
