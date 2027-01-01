-- +goose Up
CREATE TABLE public.billing_merchants (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES public.applications(id),
    legal_name text NOT NULL CHECK (length(trim(legal_name)) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (application_id, id)
);
ALTER TABLE public.billing_merchants ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_merchants
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE POLICY tenant ON public.billing_merchants
    USING (public.p93_scope()='installation' OR public.p93_app(application_id));

ALTER TABLE public.billing_profiles
    ADD COLUMN customer_type text CHECK (customer_type IN ('individual','business')),
    ADD COLUMN legal_name text,
    ADD COLUMN contact_name text,
    ADD COLUMN billing_email text,
    ADD COLUMN locale text,
    ADD COLUMN tax_ids jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(tax_ids)='array'),
    ADD COLUMN merchant_id uuid,
    ADD COLUMN accounting_reference text,
    ADD FOREIGN KEY (application_id, merchant_id) REFERENCES public.billing_merchants(application_id, id),
    ADD CHECK (accounting_reference IS NULL OR merchant_id IS NOT NULL);

-- Once assigned, changing the seller would silently reattribute an existing account.
-- +goose StatementBegin
CREATE FUNCTION public.guard_billing_merchant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.merchant_id IS NOT NULL AND NEW.merchant_id IS DISTINCT FROM OLD.merchant_id THEN
        RAISE EXCEPTION 'billing merchant cannot be reassigned' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER billing_profile_merchant_guard BEFORE UPDATE OF merchant_id ON public.billing_profiles
    FOR EACH ROW EXECUTE FUNCTION public.guard_billing_merchant();

-- +goose Down
DROP TRIGGER billing_profile_merchant_guard ON public.billing_profiles;
DROP FUNCTION public.guard_billing_merchant();
ALTER TABLE public.billing_profiles
    DROP COLUMN customer_type, DROP COLUMN legal_name, DROP COLUMN contact_name,
    DROP COLUMN billing_email, DROP COLUMN locale, DROP COLUMN tax_ids,
    DROP COLUMN accounting_reference, DROP COLUMN merchant_id;
DROP TABLE public.billing_merchants;
