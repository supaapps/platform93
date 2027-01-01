-- +goose Up
-- Absence means disabled (version zero). A revoked row retains its terms.
CREATE TABLE public.billing_postpaid_policies (
    application_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    PRIMARY KEY (application_id,profile_id),
    FOREIGN KEY (application_id,profile_id) REFERENCES public.billing_profiles(application_id,id) ON DELETE CASCADE,
    version bigint NOT NULL CHECK (version > 0),
    approved boolean NOT NULL DEFAULT false,
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    limit_mode text NOT NULL CHECK (limit_mode IN ('limited','unlimited')),
    credit_limit_minor bigint CHECK (credit_limit_minor >= 0),
    CHECK ((limit_mode='limited') = (credit_limit_minor IS NOT NULL)),
    invoice_cycle text NOT NULL CHECK (invoice_cycle IN ('weekly','monthly')),
    payment_terms_days integer NOT NULL CHECK (payment_terms_days BETWEEN 0 AND 365),
    suspension_enabled boolean NOT NULL DEFAULT false,
    grace_period_days integer CHECK (grace_period_days BETWEEN 0 AND 365),
    CHECK (suspension_enabled = (grace_period_days IS NOT NULL))
);
ALTER TABLE public.billing_postpaid_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_postpaid_policies
    USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_postpaid_policies
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- Changing identity must not let a customer leave and later restore an
-- approved business identity without a fresh administrative decision.
-- +goose StatementBegin
CREATE FUNCTION public.guard_postpaid_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.customer_type IS DISTINCT FROM 'business' AND EXISTS (
        SELECT FROM public.billing_postpaid_policies WHERE application_id=OLD.application_id
          AND profile_id=OLD.id AND approved
    ) THEN
        RAISE EXCEPTION 'revoke postpaid approval first' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER postpaid_identity BEFORE UPDATE OF customer_type ON public.billing_profiles
    FOR EACH ROW WHEN (OLD.customer_type IS DISTINCT FROM NEW.customer_type)
    EXECUTE FUNCTION public.guard_postpaid_identity();

ALTER TABLE public.billing_profiles DROP CONSTRAINT billing_account_strategies,
    ADD CONSTRAINT billing_account_strategies CHECK (
        permitted_strategies <@ ARRAY['direct','prepaid','postpaid']::text[]
        AND array_ndims(permitted_strategies)=1
        AND array_position(permitted_strategies,NULL) IS NULL
        AND cardinality(permitted_strategies) BETWEEN 1 AND 3
        AND cardinality(permitted_strategies) =
            ('direct'=ANY(permitted_strategies))::int + ('prepaid'=ANY(permitted_strategies))::int +
            ('postpaid'=ANY(permitted_strategies))::int
        AND default_strategy = ANY(permitted_strategies)
    );

-- +goose Down
-- Refuse rollback while postpaid is configured rather than switching defaults.
ALTER TABLE public.billing_profiles DROP CONSTRAINT billing_account_strategies,
    ADD CONSTRAINT billing_account_strategies CHECK (
        permitted_strategies IN ('{direct}', '{prepaid}', '{direct,prepaid}', '{prepaid,direct}')
        AND default_strategy = ANY(permitted_strategies)
    );
DROP TRIGGER postpaid_identity ON public.billing_profiles;
DROP FUNCTION public.guard_postpaid_identity();
DROP TABLE public.billing_postpaid_policies;
