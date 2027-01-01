-- +goose Up
-- Provisioned explicitly by the installation. No rows means disabled.
CREATE TABLE public.custom_checkout_policies (
 application_id uuid NOT NULL REFERENCES public.applications(id),
 currency text NOT NULL CHECK (currency IN ('EUR','USD','GBP','CHF')),
 minimum_minor bigint NOT NULL CHECK (minimum_minor > 0),
 maximum_minor bigint NOT NULL CHECK (maximum_minor BETWEEN minimum_minor AND 99999999),
 provider_connection_id uuid NOT NULL REFERENCES public.provider_connections(id),
 control_user_id uuid REFERENCES public.control_users(id),
 PRIMARY KEY (application_id,currency)
);
CREATE TABLE public.custom_checkouts (
 application_id uuid NOT NULL,
 order_id uuid NOT NULL,
 attempt_id uuid NOT NULL,
 provider_connection_id uuid NOT NULL REFERENCES public.provider_connections(id),
 external_reference text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 calculation_id text,
 session_id text,
 url_ciphertext text,
 intent_id text,
 paid boolean NOT NULL DEFAULT false,
 tax_transaction_id text,
 PRIMARY KEY (application_id,order_id),
 UNIQUE (application_id,attempt_id),
 UNIQUE (application_id,external_reference),
 UNIQUE (provider_connection_id,session_id),
 UNIQUE (provider_connection_id,intent_id),
 FOREIGN KEY (application_id,order_id,attempt_id)
 REFERENCES public.billing_route_attempts(application_id,order_id,id)
);
ALTER TABLE public.custom_checkout_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.custom_checkouts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.custom_checkout_policies FOR SELECT USING
 (public.p93_scope()='installation' OR public.p93_app(application_id));
-- FOR SHARE also checks UPDATE visibility; policies are owner-provisioned.
CREATE POLICY lock_policy ON public.custom_checkout_policies FOR UPDATE USING
 (public.p93_scope()='installation' OR public.p93_app(application_id)) WITH CHECK (false);
CREATE POLICY tenant ON public.custom_checkouts USING
 (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.custom_checkouts
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS (SELECT FROM public.custom_checkouts) THEN
   RAISE EXCEPTION 'Cannot discard custom checkout history';
 END IF;
END $$;
-- +goose StatementEnd
DROP TABLE public.custom_checkouts;
DROP TABLE public.custom_checkout_policies;
