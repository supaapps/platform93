-- +goose Up
-- Rotation or loss of provider access must not revive an old authorization.
ALTER TABLE public.provider_connections ADD COLUMN method_generation bigint NOT NULL DEFAULT 1;
-- +goose StatementBegin
CREATE FUNCTION public.advance_method_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.method_generation := OLD.method_generation;
    IF (NEW.provider, NEW.secret_ciphertext, NEW.application_id, NEW.organization_id, NEW.inheritable)
        IS DISTINCT FROM (OLD.provider, OLD.secret_ciphertext, OLD.application_id, OLD.organization_id, OLD.inheritable)
        OR (NEW.status<>'active' AND OLD.status='active') THEN
        NEW.method_generation := OLD.method_generation + 1;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER method_generation BEFORE UPDATE ON public.provider_connections
    FOR EACH ROW EXECUTE FUNCTION public.advance_method_generation();

CREATE TABLE public.payment_method_consents (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES public.applications(id),
    merchant_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    payer_id uuid NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('user','workspace')),
    subject_id uuid NOT NULL,
    payer_generation bigint NOT NULL,
    provider_connection_id uuid NOT NULL REFERENCES public.provider_connections(id),
    provider_generation bigint NOT NULL,
    request_key text NOT NULL,
    request_hash bytea NOT NULL,
    agreement_version text NOT NULL CHECK (agreement_version='off_session_v1'),
    agreed_at timestamptz NOT NULL DEFAULT now(),
    purpose text NOT NULL,
    timing text NOT NULL,
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    max_amount_minor bigint NOT NULL CHECK (max_amount_minor>0),
    provider_customer_id text,
    provider_session_id text,
    setup_intent_id text,
    payment_method_id text,
    brand text,
    last_four text CHECK (last_four ~ '^[0-9]{4}$'),
    exp_month int CHECK (exp_month BETWEEN 1 AND 12),
    exp_year int CHECK (exp_year BETWEEN 2000 AND 9999),
    activated_at timestamptz,
    is_default boolean NOT NULL DEFAULT false,
    revoked_at timestamptz,
    detached_at timestamptz,
    FOREIGN KEY (application_id,merchant_id) REFERENCES public.billing_merchants(application_id,id),
    FOREIGN KEY (application_id,payer_id) REFERENCES public.users(application_id,id),
    UNIQUE(application_id,request_key),
    UNIQUE(provider_connection_id,provider_customer_id),
    UNIQUE(provider_connection_id,provider_session_id),
    UNIQUE(provider_connection_id,setup_intent_id),
    UNIQUE(provider_connection_id,payment_method_id),
    CHECK ((subject_type='user' AND subject_id=payer_id AND payer_generation=0)
        OR (subject_type='workspace' AND payer_generation>0)),
    CHECK ((purpose,timing) IN (('invoice','on_due_date'),('subscription','on_renewal'))),
    CHECK (activated_at IS NULL OR (provider_customer_id IS NOT NULL AND provider_session_id IS NOT NULL
        AND setup_intent_id IS NOT NULL AND payment_method_id IS NOT NULL AND brand IS NOT NULL
        AND last_four IS NOT NULL AND exp_month IS NOT NULL AND exp_year IS NOT NULL)),
    CHECK (NOT is_default OR (activated_at IS NOT NULL AND revoked_at IS NULL)),
    CHECK (detached_at IS NULL OR revoked_at IS NOT NULL)
);
CREATE UNIQUE INDEX payment_method_default ON public.payment_method_consents
    (application_id,profile_id,merchant_id,payer_id,purpose,currency) WHERE is_default;
CREATE INDEX payment_method_subject ON public.payment_method_consents
    (application_id,subject_type,subject_id,payer_id);
ALTER TABLE public.payment_method_consents ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.payment_method_consents
    USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.payment_method_consents
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- Keep the profile ID as historical evidence even if the personal profile is erased.
-- +goose StatementBegin
CREATE FUNCTION public.guard_method_consent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        PERFORM 1 FROM public.billing_profiles WHERE application_id=NEW.application_id AND id=NEW.profile_id
          AND merchant_id=NEW.merchant_id AND subject_type=NEW.subject_type AND subject_id=NEW.subject_id FOR SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'Invalid billing account' USING ERRCODE='23503'; END IF;
    ELSIF (NEW.id,NEW.application_id,NEW.profile_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,
           NEW.payer_id,NEW.payer_generation,NEW.provider_connection_id,NEW.provider_generation,
           NEW.agreement_version,NEW.agreed_at,NEW.purpose,NEW.timing,NEW.currency,NEW.max_amount_minor,NEW.request_key,NEW.request_hash)
        IS DISTINCT FROM
          (OLD.id,OLD.application_id,OLD.profile_id,OLD.merchant_id,OLD.subject_type,OLD.subject_id,
           OLD.payer_id,OLD.payer_generation,OLD.provider_connection_id,OLD.provider_generation,
           OLD.agreement_version,OLD.agreed_at,OLD.purpose,OLD.timing,OLD.currency,OLD.max_amount_minor,OLD.request_key,OLD.request_hash)
        OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
        OR (OLD.detached_at IS NOT NULL AND NEW.detached_at IS DISTINCT FROM OLD.detached_at)
        OR (OLD.provider_customer_id IS NOT NULL AND NEW.provider_customer_id IS DISTINCT FROM OLD.provider_customer_id)
        OR (OLD.provider_session_id IS NOT NULL AND NEW.provider_session_id IS DISTINCT FROM OLD.provider_session_id)
        OR (OLD.activated_at IS NOT NULL AND (NEW.setup_intent_id,NEW.payment_method_id,NEW.activated_at)
             IS DISTINCT FROM (OLD.setup_intent_id,OLD.payment_method_id,OLD.activated_at)) THEN
        RAISE EXCEPTION 'Payment consent is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER guard_consent BEFORE INSERT OR UPDATE ON public.payment_method_consents
    FOR EACH ROW EXECUTE FUNCTION public.guard_method_consent();

-- +goose Down
DROP TABLE public.payment_method_consents;
DROP FUNCTION public.guard_method_consent();
DROP TRIGGER method_generation ON public.provider_connections;
DROP FUNCTION public.advance_method_generation();
ALTER TABLE public.provider_connections DROP COLUMN method_generation;
