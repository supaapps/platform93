-- +goose Up
-- Populated by the invoicing adapter, not by a checkout caller.
CREATE TABLE public.billing_invoice_readiness (
    application_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    ready boolean NOT NULL,
    oldest_unpaid_due_at timestamptz,
    PRIMARY KEY (application_id,profile_id,merchant_id,currency),
    FOREIGN KEY (application_id,profile_id) REFERENCES public.billing_profiles(application_id,id) ON DELETE CASCADE,
    FOREIGN KEY (application_id,merchant_id) REFERENCES public.billing_merchants(application_id,id)
);
ALTER TABLE public.billing_invoice_readiness ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_invoice_readiness USING
    (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_invoice_readiness
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.invoice_ready(app uuid, profile uuid, merchant uuid) RETURNS boolean
LANGUAGE sql VOLATILE AS $$
    SELECT EXISTS (
        SELECT FROM public.billing_invoice_readiness r JOIN public.billing_postpaid_policies p
          USING(application_id,profile_id,currency)
        WHERE r.application_id=app AND r.profile_id=profile AND r.merchant_id=merchant
          AND r.ready AND p.approved AND (NOT p.suspension_enabled OR r.oldest_unpaid_due_at IS NULL
          OR r.oldest_unpaid_due_at + p.grace_period_days * interval '24 hours' > clock_timestamp()))
$$;
-- +goose StatementEnd

ALTER TABLE public.billing_route_attempts
    DROP CONSTRAINT billing_route_attempts_check3,
    ADD COLUMN reserve_requested boolean NOT NULL DEFAULT false,
    ADD COLUMN hold_id uuid UNIQUE REFERENCES public.billing_holds(entry_id),
    ADD CONSTRAINT local_payment_state CHECK (
        (NOT reserve_requested AND hold_id IS NULL AND (strategy='direct' OR status IN ('denied','charged'))) OR
        (reserve_requested AND strategy='postpaid' AND status<>'uncertain' AND
         (hold_id IS NOT NULL OR status='denied')));

DROP TRIGGER route_attempt_guard ON public.billing_route_attempts;
CREATE TRIGGER route_attempt_guard BEFORE INSERT OR DELETE ON public.billing_route_attempts
    FOR EACH ROW EXECUTE FUNCTION public.guard_route_attempt();
CREATE TRIGGER route_normal_update BEFORE UPDATE ON public.billing_route_attempts
    FOR EACH ROW WHEN (OLD.hold_id IS NULL) EXECUTE FUNCTION public.guard_route_attempt();

-- +goose StatementBegin
CREATE FUNCTION public.guard_reserved_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' AND NEW.status='pending' AND EXISTS (
        SELECT FROM public.billing_ledger_entries e JOIN public.billing_holds h
          ON h.application_id=e.application_id AND h.entry_id=e.id
        JOIN public.billing_orders o ON o.application_id=e.application_id AND o.id=e.order_id
        JOIN public.billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
        WHERE e.application_id=NEW.application_id AND e.order_id=NEW.order_id AND e.attempt_id=NEW.id
          AND e.id=NEW.hold_id AND h.status='held' AND e.to_account='postpaid_reserved'
          AND e.amount=s.total_minor AND e.unit=s.currency AND e.subject_id=s.subject_id
          AND e.subject_type=s.subject_type AND e.merchant_id=(s.seller->>'merchant_id')::uuid
    ) THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD.status='pending'
       AND to_jsonb(OLD)-ARRAY['status','charge_id']=to_jsonb(NEW)-ARRAY['status','charge_id']
       AND EXISTS (
        SELECT FROM public.billing_holds h JOIN public.billing_ledger_entries r ON r.id=h.entry_id
        WHERE h.entry_id=OLD.hold_id AND h.application_id=OLD.application_id AND
        ((NEW.status='denied' AND h.status IN ('released','expired')) OR
         (NEW.status='charged' AND h.status='captured' AND EXISTS (
            SELECT FROM public.billing_ledger_entries e WHERE e.id=NEW.charge_id AND e.kind='charge'
              AND e.to_account='postpaid_receivable' AND e.amount=h.captured
              AND (e.application_id,e.order_id,e.attempt_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)
                = (r.application_id,r.order_id,r.attempt_id,r.merchant_id,r.subject_type,r.subject_id,r.unit)))))
    THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'invalid reserved payment' USING ERRCODE='23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER reserved_start BEFORE INSERT ON public.billing_route_attempts
    FOR EACH ROW WHEN (NEW.hold_id IS NOT NULL) EXECUTE FUNCTION public.guard_reserved_attempt();
CREATE TRIGGER reserved_finish BEFORE UPDATE ON public.billing_route_attempts
    FOR EACH ROW WHEN (OLD.hold_id IS NOT NULL) EXECUTE FUNCTION public.guard_reserved_attempt();

-- The expiry worker owns no order lock. Close the pending attempt in the
-- same transaction as the reversal so a new approval can name it.
-- +goose StatementBegin
CREATE FUNCTION public.close_reserved_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.billing_route_attempts SET status='denied'
      WHERE application_id=NEW.application_id AND hold_id=NEW.entry_id AND status='pending';
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER close_reserved_attempt AFTER UPDATE ON public.billing_holds
    FOR EACH ROW WHEN (NEW.status IN ('released','expired')) EXECUTE FUNCTION public.close_reserved_attempt();

-- Fulfilled service facts for billing runs. Use the actual charge, not the
-- ceiling on the snapshot. The charge ID is the stable allocation key.
CREATE VIEW public.billing_postpaid_services WITH (security_invoker=true) AS
 SELECT a.application_id,a.order_id,a.id AS attempt_id,a.charge_id,o.snapshot_id,
        e.merchant_id,e.subject_type,e.subject_id,e.unit AS currency,e.amount AS amount_minor,
        e.created_at AS delivered_at,a.decision->'approval' AS approval
 FROM public.billing_route_attempts a JOIN public.billing_orders o
   ON o.application_id=a.application_id AND o.id=a.order_id AND o.fulfillment_source_id=a.charge_id
 JOIN public.billing_ledger_entries e ON e.application_id=a.application_id AND e.id=a.charge_id
 WHERE a.strategy='postpaid' AND a.status='charged';

-- A generic hold capture must not commit outside the order transaction.
-- +goose StatementBegin
CREATE FUNCTION public.require_postpaid_service() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT FROM public.billing_route_attempts a
        WHERE a.application_id=NEW.application_id AND a.hold_id=NEW.entry_id
          AND NOT EXISTS (SELECT FROM public.billing_postpaid_services s
              WHERE s.application_id=a.application_id AND s.attempt_id=a.id)
    ) THEN
        RAISE EXCEPTION 'missing order fulfillment' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER postpaid_service_required AFTER UPDATE ON public.billing_holds
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.status='captured')
    EXECUTE FUNCTION public.require_postpaid_service();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_route_attempts WHERE reserve_requested)
       OR EXISTS (SELECT FROM public.billing_postpaid_services)
       OR EXISTS (SELECT FROM public.billing_invoice_readiness) THEN
        RAISE EXCEPTION 'cannot discard postpaid state';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER postpaid_service_required ON public.billing_holds;
DROP FUNCTION public.require_postpaid_service();
DROP VIEW public.billing_postpaid_services;
DROP TRIGGER close_reserved_attempt ON public.billing_holds;
DROP FUNCTION public.close_reserved_attempt();
DROP TRIGGER reserved_start ON public.billing_route_attempts;
DROP TRIGGER reserved_finish ON public.billing_route_attempts;
DROP FUNCTION public.guard_reserved_attempt();
DROP TRIGGER route_normal_update ON public.billing_route_attempts;
DROP TRIGGER route_attempt_guard ON public.billing_route_attempts;
CREATE TRIGGER route_attempt_guard BEFORE INSERT OR UPDATE OR DELETE ON public.billing_route_attempts
    FOR EACH ROW EXECUTE FUNCTION public.guard_route_attempt();
ALTER TABLE public.billing_route_attempts DROP COLUMN hold_id, DROP COLUMN reserve_requested,
    ADD CONSTRAINT billing_route_attempts_check3 CHECK (strategy='direct' OR status IN ('denied','charged'));
DROP FUNCTION public.invoice_ready(uuid,uuid,uuid);
DROP TABLE public.billing_invoice_readiness;
