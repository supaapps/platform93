-- +goose Up
-- An operation is a final decision about a Stripe authorization, not a local
-- ledger reservation. Keep its replay fence after the HTTP cache expires.
ALTER TABLE public.payments ADD CONSTRAINT payment_tenant_key UNIQUE(application_id,id);
CREATE TABLE public.payment_operations (
 id uuid PRIMARY KEY,
 application_id uuid NOT NULL,
 payment_id uuid NOT NULL,
 UNIQUE(application_id,payment_id),
 FOREIGN KEY(application_id,payment_id) REFERENCES public.payments(application_id,id),
 actor_type text NOT NULL CHECK(actor_type IN ('client','control_user')),
 actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 8 AND 255),
 request_hash bytea NOT NULL,
 UNIQUE(application_id,actor_type,actor_id,request_key),
 action text NOT NULL CHECK(action IN ('capture','release')),
 reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 500),
 currency text NOT NULL,
 initial_minor bigint NOT NULL CHECK(initial_minor>0),
 amount_minor bigint NOT NULL CHECK(amount_minor BETWEEN 0 AND initial_minor),
 fulfill_entitlement boolean NOT NULL DEFAULT false,
 CHECK((action='release' AND amount_minor=0 AND NOT fulfill_entitlement)
    OR (action='capture' AND amount_minor>0)),
 provider_connection_id uuid NOT NULL,
 provider_payment_id text NOT NULL,
 provider_customer_id text NOT NULL,
 snapshot_id uuid NOT NULL,
 FOREIGN KEY(application_id,snapshot_id) REFERENCES public.billing_snapshots(application_id,id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_until timestamptz NOT NULL,
 dispatched_at timestamptz,
 completed_at timestamptz,
 CHECK(completed_at IS NULL OR dispatched_at IS NOT NULL)
);
CREATE INDEX payment_operations_unresolved ON public.payment_operations(application_id,lease_until)
 WHERE completed_at IS NULL;
ALTER TABLE public.payment_operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.payment_operations USING
 (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.payment_operations
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.guard_payment_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR OLD.completed_at IS NOT NULL OR
    (OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at) OR
    (to_jsonb(OLD)-ARRAY['lease_until','dispatched_at','completed_at']) IS DISTINCT FROM
    (to_jsonb(NEW)-ARRAY['lease_until','dispatched_at','completed_at']) THEN
    RAISE EXCEPTION 'immutable payment decision' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER payment_decision_guard BEFORE UPDATE OR DELETE ON public.payment_operations
 FOR EACH ROW EXECUTE FUNCTION public.guard_payment_decision();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.payment_operations) THEN
    RAISE EXCEPTION 'cannot discard payment decisions';
 END IF;
END $$;
-- +goose StatementEnd
DROP TABLE public.payment_operations;
DROP FUNCTION public.guard_payment_decision();
ALTER TABLE public.payments DROP CONSTRAINT payment_tenant_key;
