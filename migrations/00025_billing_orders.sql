-- +goose Up
-- The referenced snapshot owns the seller, subject, currency, lines and total.
CREATE TABLE public.billing_orders (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES public.applications(id),
    snapshot_id uuid NOT NULL UNIQUE,
    strategy text NOT NULL CHECK (strategy='direct'),
    policy_snapshot jsonb NOT NULL CHECK (jsonb_typeof(policy_snapshot)='object'),
    request_key text,
    request_hash bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    settled_attempt_id uuid,
    settled_connection_id uuid,
    provider_intent_id text,
    fulfillment_source_id uuid,
    UNIQUE (application_id,id),
    UNIQUE (application_id,request_key),
    UNIQUE (settled_connection_id,provider_intent_id),
    UNIQUE (application_id,fulfillment_source_id),
    FOREIGN KEY (application_id,snapshot_id) REFERENCES public.billing_snapshots(application_id,id),
    CHECK (provider_intent_id IS NULL OR settled_attempt_id IS NOT NULL),
    CHECK ((settled_connection_id IS NULL) = (settled_attempt_id IS NULL))
);
CREATE INDEX billing_orders_page ON public.billing_orders(application_id,id DESC);
ALTER TABLE public.billing_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_orders USING
    (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_orders
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

ALTER TABLE public.checkout_sessions ADD COLUMN order_id uuid,
    ADD FOREIGN KEY (application_id,order_id) REFERENCES public.billing_orders(application_id,id),
    ADD UNIQUE (application_id,order_id,id,provider_connection_id);
ALTER TABLE public.billing_orders ADD FOREIGN KEY (application_id,id,settled_attempt_id,settled_connection_id)
    REFERENCES public.checkout_sessions(application_id,order_id,id,provider_connection_id);
CREATE UNIQUE INDEX billing_order_live_attempt ON public.checkout_sessions(order_id)
    WHERE order_id IS NOT NULL AND status NOT IN ('failed','expired');

-- +goose StatementBegin
CREATE FUNCTION public.guard_billing_order() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' OR
       (to_jsonb(OLD)-ARRAY['settled_attempt_id','settled_connection_id','provider_intent_id','fulfillment_source_id']) IS DISTINCT FROM
       (to_jsonb(NEW)-ARRAY['settled_attempt_id','settled_connection_id','provider_intent_id','fulfillment_source_id'])
       OR (OLD.settled_attempt_id IS NOT NULL AND NEW.settled_attempt_id IS DISTINCT FROM OLD.settled_attempt_id)
       OR (OLD.provider_intent_id IS NOT NULL AND NEW.provider_intent_id IS DISTINCT FROM OLD.provider_intent_id)
       OR (OLD.fulfillment_source_id IS NOT NULL AND NEW.fulfillment_source_id IS DISTINCT FROM OLD.fulfillment_source_id)
    THEN
        RAISE EXCEPTION 'immutable billing order' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER order_guard BEFORE UPDATE OR DELETE ON public.billing_orders
    FOR EACH ROW EXECUTE FUNCTION public.guard_billing_order();

-- +goose StatementBegin
CREATE FUNCTION public.guard_order_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND NEW.order_id IS DISTINCT FROM OLD.order_id THEN
        RAISE EXCEPTION 'immutable order association' USING ERRCODE='23514';
    END IF;
    IF NEW.order_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM public.billing_orders o JOIN public.billing_snapshots s
        ON s.application_id=o.application_id AND s.id=o.snapshot_id
        WHERE o.application_id=NEW.application_id AND o.id=NEW.order_id
        AND s.subject_type=NEW.subject_type AND s.subject_id=NEW.subject_id
        AND s.source_type='checkout' AND (s.lines#>>'{0,price_id}')::uuid=NEW.price_id
        AND o.policy_snapshot=NEW.policy_snapshot
        AND (TG_OP='UPDATE' OR (o.settled_attempt_id IS NULL AND o.fulfillment_source_id IS NULL))
    ) THEN
        RAISE EXCEPTION 'invalid order attempt' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER order_attempt_guard BEFORE INSERT OR UPDATE OF order_id,subject_id,subject_type,price_id,policy_snapshot
    ON public.checkout_sessions FOR EACH ROW EXECUTE FUNCTION public.guard_order_attempt();

CREATE INDEX billing_order_attempt_payments ON public.payments(application_id,checkout_session_id,id)
    WHERE checkout_session_id IS NOT NULL;

-- +goose Down
DROP INDEX public.billing_order_attempt_payments;
DROP TRIGGER order_attempt_guard ON public.checkout_sessions;
DROP FUNCTION public.guard_order_attempt();
ALTER TABLE public.billing_orders DROP COLUMN settled_attempt_id;
ALTER TABLE public.checkout_sessions DROP COLUMN order_id;
DROP TABLE public.billing_orders;
DROP FUNCTION public.guard_billing_order();
