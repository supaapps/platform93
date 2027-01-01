-- +goose Up
ALTER TABLE public.custom_checkout_policies
 ADD COLUMN allow_manual_capture boolean NOT NULL DEFAULT false,
 ADD COLUMN allow_partial_capture boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT custom_partial_requires_manual CHECK (NOT allow_partial_capture OR allow_manual_capture);

-- Use the existing tenant-scoped session and payment lifecycle. Only an
-- approved custom attempt may substitute for a catalog price.
ALTER TABLE public.checkout_sessions ALTER COLUMN price_id DROP NOT NULL,
 ADD COLUMN custom_customer_id text,
 ADD COLUMN custom_attempt_id uuid GENERATED ALWAYS AS (CASE WHEN price_id IS NULL THEN id END) STORED,
 ADD CONSTRAINT custom_attempt_fk FOREIGN KEY(application_id,custom_attempt_id)
 REFERENCES public.custom_checkouts(application_id,attempt_id),
 ADD CONSTRAINT custom_card_shape CHECK (
 (price_id IS NOT NULL AND custom_customer_id IS NULL) OR
 (price_id IS NULL AND order_id IS NOT NULL AND provider_connection_id IS NOT NULL
 AND provider_session_id IS NOT NULL AND custom_customer_id IS NOT NULL AND custom_customer_id<>''
 AND payment_methods=ARRAY['card'] AND policy_snapshot @> '{"source":"custom_checkout","capture_method":"manual"}'));

DROP TRIGGER order_attempt_guard ON public.checkout_sessions;
CREATE TRIGGER order_attempt_guard BEFORE INSERT OR UPDATE OF order_id,subject_id,subject_type,price_id,policy_snapshot
 ON public.checkout_sessions FOR EACH ROW WHEN (NEW.price_id IS NOT NULL) EXECUTE FUNCTION public.guard_order_attempt();

-- +goose StatementBegin
CREATE FUNCTION public.guard_custom_card() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND (OLD.price_id IS NULL OR NEW.price_id IS NULL) AND
   (OLD.id,OLD.order_id,OLD.custom_customer_id,OLD.provider_connection_id,OLD.provider_session_id,OLD.policy_snapshot,OLD.price_id)
   IS DISTINCT FROM (NEW.id,NEW.order_id,NEW.custom_customer_id,NEW.provider_connection_id,NEW.provider_session_id,NEW.policy_snapshot,NEW.price_id)
 THEN RAISE EXCEPTION 'immutable custom card association' USING ERRCODE='23514'; END IF;
 IF NEW.price_id IS NULL AND NOT EXISTS (
   SELECT FROM public.custom_checkouts x
   JOIN public.billing_orders o ON o.application_id=x.application_id AND o.id=x.order_id
   JOIN public.billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
   JOIN public.billing_customers b ON b.application_id=s.application_id AND b.provider_connection_id=x.provider_connection_id
    AND (b.subject_type,b.subject_id)=(s.subject_type,s.subject_id)
   WHERE x.application_id=NEW.application_id AND x.attempt_id=NEW.id AND x.order_id=NEW.order_id
    AND x.provider_connection_id=NEW.provider_connection_id AND x.session_id=NEW.provider_session_id
    AND b.provider_customer_id=NEW.custom_customer_id AND o.policy_snapshot=NEW.policy_snapshot
    AND o.purpose='purchase' AND o.strategy='direct' AND s.source_type='order'
    AND (s.subject_type,s.subject_id)=(NEW.subject_type,NEW.subject_id)
    AND NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) l WHERE l->>'fulfillment_mode' IS DISTINCT FROM 'payment_only')
 ) THEN RAISE EXCEPTION 'invalid custom card association' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER custom_card_guard BEFORE INSERT OR UPDATE OF id,order_id,subject_type,subject_id,price_id,policy_snapshot,custom_customer_id,provider_connection_id,provider_session_id
 ON public.checkout_sessions FOR EACH ROW EXECUTE FUNCTION public.guard_custom_card();

-- Computed on read so a stopped worker cannot hide missed recording windows.
CREATE VIEW public.custom_card_tax_review WITH (security_invoker=true) AS
 SELECT x.application_id,x.order_id,x.attempt_id,p.id AS payment_id,l.created_at AS captured_at,
        CASE WHEN p.captured_minor<>p.authorized_minor THEN 'partial_capture' ELSE 'window_elapsed' END AS reason
 FROM public.custom_checkouts x
 JOIN public.payments p ON p.application_id=x.application_id AND p.checkout_session_id=x.attempt_id
  AND p.provider_connection_id=x.provider_connection_id AND p.provider_payment_id=x.intent_id
 JOIN public.billing_orders o ON o.application_id=x.application_id AND o.id=x.order_id AND o.snapshot_id=p.authorization_snapshot_id
 LEFT JOIN public.payment_lifecycle l ON l.application_id=p.application_id AND l.payment_id=p.id AND l.event_type='payment.captured'
 WHERE p.status='succeeded' AND x.tax_transaction_id IS NULL
 AND (p.captured_minor<>p.authorized_minor OR l.created_at<=clock_timestamp()-interval '20 hours');

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.checkout_sessions WHERE price_id IS NULL) THEN
   RAISE EXCEPTION 'cannot discard custom card history or configuration: checkout sessions without a price';
 END IF;
 IF EXISTS(SELECT FROM public.billing_orders WHERE policy_snapshot @> '{"source":"custom_checkout","capture_method":"manual"}')
 OR EXISTS(SELECT FROM public.custom_checkout_policies WHERE allow_manual_capture) THEN
   RAISE EXCEPTION 'cannot discard custom card history or configuration';
 END IF;
END $$;
-- +goose StatementEnd
DROP VIEW public.custom_card_tax_review;
DROP TRIGGER custom_card_guard ON public.checkout_sessions;
DROP FUNCTION public.guard_custom_card();
DROP TRIGGER order_attempt_guard ON public.checkout_sessions;
CREATE TRIGGER order_attempt_guard BEFORE INSERT OR UPDATE OF order_id,subject_id,subject_type,price_id,policy_snapshot
 ON public.checkout_sessions FOR EACH ROW EXECUTE FUNCTION public.guard_order_attempt();
ALTER TABLE public.checkout_sessions DROP COLUMN custom_attempt_id,DROP COLUMN custom_customer_id,ALTER COLUMN price_id SET NOT NULL;
ALTER TABLE public.custom_checkout_policies DROP COLUMN allow_manual_capture,DROP COLUMN allow_partial_capture;
