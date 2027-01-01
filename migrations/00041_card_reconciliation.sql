-- +goose Up
ALTER TABLE public.payment_operations DROP CONSTRAINT payment_operations_actor_type_check,
 ADD CONSTRAINT payment_operations_actor_type_check CHECK(actor_type IN ('client','control_user','scheduler')),
 ADD CONSTRAINT scheduled_collection_only CHECK(actor_type<>'scheduler' OR NOT fulfill_entitlement);
ALTER TABLE public.checkout_sessions ADD COLUMN card_check_after timestamptz NOT NULL DEFAULT now(),
 ADD COLUMN card_check_result text,
 ADD COLUMN expiry_capture_actor uuid;
-- Free-form historical checkout JSON can never serve as proof of consent.
CREATE TRIGGER immutable_expiry_payer BEFORE UPDATE OF expiry_capture_actor ON public.checkout_sessions
 FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();
ALTER TABLE public.payments ADD COLUMN authorization_observed_at timestamptz;
CREATE INDEX card_check_due ON public.checkout_sessions(card_check_after,id)
 WHERE policy_snapshot->>'capture_method'='manual';

-- Do not depend on outbox retention for replay protection.
CREATE TABLE public.payment_lifecycle (
 application_id uuid NOT NULL,
 payment_id uuid NOT NULL,
 event_type text NOT NULL CHECK(event_type IN ('payment.authorized','payment.authorization_expiring','payment.authorization_expired','payment.authorization_released','payment.captured','payment.capture_failed','payment.action_required')),
 event_id uuid NOT NULL UNIQUE,
 entry_id uuid UNIQUE REFERENCES public.billing_ledger_entries(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(application_id,payment_id,event_type),
 FOREIGN KEY(application_id,payment_id) REFERENCES public.payments(application_id,id),
 CHECK((event_type='payment.captured')=(entry_id IS NOT NULL))
);
ALTER TABLE public.payment_lifecycle ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.payment_lifecycle
 USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.payment_lifecycle
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();
CREATE TRIGGER lifecycle_immutable BEFORE UPDATE OR DELETE ON public.payment_lifecycle
 FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
 SELECT gen_random_uuid(),NULL,name,'Manual card payment: ' || name,'1.0','platform93','active',
 'payment/01900000-0000-7000-8000-000000000033','{"type":"object","required":["payment_id","merchant_id","currency","authorized_minor","captured_minor","capture_before","reason"],"properties":{"payment_id":{"type":"string","format":"uuid"},"merchant_id":{"type":"string","format":"uuid"},"currency":{"type":"string"},"authorized_minor":{"type":"integer","minimum":1},"captured_minor":{"type":"integer","minimum":0},"capture_before":{"type":["string","null"]},"reason":{"type":"string","minLength":1}},"additionalProperties":false}'::jsonb,
 '{"payment_id":"01900000-0000-7000-8000-000000000033","merchant_id":"01900000-0000-7000-8000-000000000034","currency":"EUR","authorized_minor":1000,"captured_minor":0,"capture_before":"2026-10-19T10:00:00Z","reason":"authorized"}'::jsonb || jsonb_build_object('reason',split_part(name,'.',2),
 'captured_minor',CASE WHEN name='payment.captured' THEN 750 ELSE 0 END),1
 FROM unnest(ARRAY['payment.authorized','payment.authorization_expiring','payment.authorization_expired','payment.authorization_released','payment.captured','payment.capture_failed','payment.action_required']) AS names(name);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.payment_lifecycle) OR EXISTS(SELECT FROM public.payment_operations WHERE actor_type='scheduler')
 OR EXISTS(SELECT FROM public.checkout_sessions WHERE expiry_capture_actor IS NOT NULL) THEN
   RAISE EXCEPTION 'cannot discard payment lifecycle history';
 END IF;
END $$;
-- +goose StatementEnd
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND source='platform93' AND name IN ('payment.authorized','payment.authorization_expiring','payment.authorization_expired','payment.authorization_released','payment.captured','payment.capture_failed','payment.action_required');
DROP TABLE public.payment_lifecycle;
DROP TRIGGER immutable_expiry_payer ON public.checkout_sessions;
ALTER TABLE public.checkout_sessions DROP COLUMN card_check_after,DROP COLUMN card_check_result,DROP COLUMN expiry_capture_actor;
ALTER TABLE public.payments DROP COLUMN authorization_observed_at;
ALTER TABLE public.payment_operations DROP CONSTRAINT scheduled_collection_only,DROP CONSTRAINT payment_operations_actor_type_check,
 ADD CONSTRAINT payment_operations_actor_type_check CHECK(actor_type IN ('client','control_user'));
