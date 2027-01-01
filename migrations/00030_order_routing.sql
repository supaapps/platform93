-- +goose Up
ALTER TABLE public.billing_orders
    DROP CONSTRAINT billing_orders_strategy_check,
    ADD CONSTRAINT billing_orders_strategy_check CHECK (strategy IN ('direct','prepaid','postpaid')),
    ADD COLUMN routing_snapshot jsonb CHECK (routing_snapshot IS NULL OR (routing_snapshot->>'strategy'=strategy) IS TRUE);

ALTER TABLE public.billing_choice_policies
    DROP CONSTRAINT billing_choice_policies_allowlist_check,
    ADD CONSTRAINT billing_choice_policies_allowlist_check CHECK (
        allowlist <@ ARRAY['direct','prepaid','postpaid']::text[] AND
        cardinality(allowlist) = (('direct'=ANY(allowlist))::int +
            ('prepaid'=ANY(allowlist))::int + ('postpaid'=ANY(allowlist))::int));

-- Legacy checkout sessions keep their own recovery protocol. Backend orders
-- have one live attempt, and an append-only chain of approved alternatives.
CREATE TABLE public.billing_route_attempts (
    application_id uuid NOT NULL,
    order_id uuid NOT NULL,
    id uuid NOT NULL,
    previous_id uuid,
    strategy text NOT NULL CHECK (strategy IN ('direct','prepaid','postpaid')),
    decision jsonb NOT NULL CHECK ((decision->>'strategy'=strategy) IS TRUE),
    actor_type text NOT NULL CHECK (btrim(actor_type)<>''),
    actor_id text NOT NULL CHECK (btrim(actor_id)<>''),
    status text NOT NULL CHECK (status IN ('pending','uncertain','denied','charged')),
    denial_code text CHECK (status='denied' OR denial_code IS NULL),
    charge_id uuid UNIQUE REFERENCES public.billing_ledger_entries(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id,id),
    UNIQUE (application_id,order_id,id),
    UNIQUE (application_id,order_id,previous_id),
    FOREIGN KEY (application_id,order_id) REFERENCES public.billing_orders(application_id,id),
    FOREIGN KEY (application_id,order_id,previous_id)
        REFERENCES public.billing_route_attempts(application_id,order_id,id),
    CHECK ((charge_id IS NOT NULL) = (status='charged' AND strategy<>'direct')),
    CHECK (strategy='direct' OR status IN ('denied','charged')),
    CHECK (previous_id IS DISTINCT FROM id)
);
CREATE UNIQUE INDEX billing_route_initial ON public.billing_route_attempts(application_id,order_id) WHERE previous_id IS NULL;
CREATE UNIQUE INDEX billing_route_active ON public.billing_route_attempts(application_id,order_id) WHERE status<>'denied';
ALTER TABLE public.billing_route_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_route_attempts USING
    (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_route_attempts
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.guard_route_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NOT EXISTS (
            SELECT FROM public.billing_orders o JOIN public.billing_snapshots s
              ON s.application_id=o.application_id AND s.id=o.snapshot_id
            WHERE o.application_id=NEW.application_id AND o.id=NEW.order_id
              AND s.source_type='order' AND o.routing_snapshot IS NOT NULL
              AND o.settled_attempt_id IS NULL AND o.fulfillment_source_id IS NULL
              AND ((NEW.previous_id IS NULL AND NEW.strategy=o.strategy) OR EXISTS (
                SELECT FROM public.billing_route_attempts a WHERE a.application_id=o.application_id
                AND a.order_id=o.id AND a.id=NEW.previous_id AND a.status='denied'))
              AND (NEW.charge_id IS NULL OR EXISTS (
                SELECT FROM public.billing_ledger_entries e WHERE e.application_id=o.application_id
                AND e.id=NEW.charge_id AND e.order_id=o.id AND e.attempt_id=NEW.id AND e.kind='charge'
                AND e.amount=s.total_minor AND e.merchant_id=(s.seller->>'merchant_id')::uuid
                AND e.subject_id=s.subject_id AND e.subject_type=s.subject_type
                AND e.unit=CASE WHEN NEW.strategy='prepaid' THEN 'MONEY_'||s.currency ELSE s.currency END))
        ) THEN
            RAISE EXCEPTION 'invalid payment association' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='UPDATE' AND OLD.status IN ('pending','uncertain')
       AND NEW.status IN ('uncertain','denied','charged')
       AND to_jsonb(OLD)-'status'=to_jsonb(NEW)-'status' THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'immutable payment attempt' USING ERRCODE='23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER route_attempt_guard BEFORE INSERT OR UPDATE OR DELETE ON public.billing_route_attempts
    FOR EACH ROW EXECUTE FUNCTION public.guard_route_attempt();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_route_attempts) OR
       EXISTS (SELECT FROM public.billing_orders WHERE routing_snapshot IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot discard recorded payment decisions';
    END IF;
END $$;
-- +goose StatementEnd
DROP TABLE public.billing_route_attempts;
DROP FUNCTION public.guard_route_attempt();
ALTER TABLE public.billing_choice_policies DROP CONSTRAINT billing_choice_policies_allowlist_check,
    ADD CONSTRAINT billing_choice_policies_allowlist_check CHECK (
        allowlist IN ('{}','{direct}','{prepaid}','{direct,prepaid}','{prepaid,direct}'));
ALTER TABLE public.billing_orders DROP COLUMN routing_snapshot,
    DROP CONSTRAINT billing_orders_strategy_check,
    ADD CONSTRAINT billing_orders_strategy_check CHECK (strategy='direct');
