-- +goose Up
ALTER TABLE public.payment_method_consents
 DROP CONSTRAINT payment_method_consents_check1,
 ADD COLUMN catalog_price_id uuid REFERENCES public.prices(id),
 ADD CONSTRAINT consent_schedule CHECK (
   ((purpose,timing) IN (('invoice','on_due_date'),('subscription','on_renewal')) AND catalog_price_id IS NULL)
   OR (purpose='catalog' AND timing='once' AND catalog_price_id IS NOT NULL));

ALTER TABLE public.checkout_sessions
 ADD COLUMN saved_method_id uuid REFERENCES public.payment_method_consents(id),
 ADD COLUMN saved_intent_id text,
 ADD COLUMN saved_status text CHECK (saved_status IN ('pending','action_required','declined','succeeded')),
 ADD CONSTRAINT saved_charge_shape CHECK (
   (saved_method_id IS NULL AND saved_status IS NULL AND saved_intent_id IS NULL) OR
   (saved_method_id IS NOT NULL AND saved_status IS NOT NULL AND order_id IS NOT NULL
    AND provider_connection_id IS NOT NULL AND provider_session_id IS NULL
    AND external_reference IS NOT NULL AND request_key IS NOT NULL AND request_hash IS NOT NULL));
CREATE UNIQUE INDEX saved_once ON public.checkout_sessions(saved_method_id) WHERE saved_method_id IS NOT NULL;
CREATE UNIQUE INDEX saved_request ON public.checkout_sessions(application_id,request_key) WHERE saved_method_id IS NOT NULL;
CREATE UNIQUE INDEX saved_reference ON public.checkout_sessions(application_id,external_reference) WHERE saved_method_id IS NOT NULL;
CREATE UNIQUE INDEX saved_intent ON public.checkout_sessions(provider_connection_id,saved_intent_id) WHERE saved_intent_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION public.guard_catalog_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='payment_method_consents' THEN
   IF TG_OP='UPDATE' AND NEW.catalog_price_id IS DISTINCT FROM OLD.catalog_price_id THEN
     RAISE EXCEPTION 'immutable catalog consent';
   END IF;
   IF TG_OP='INSERT' AND NEW.catalog_price_id IS NOT NULL AND NOT EXISTS (
     SELECT FROM public.prices p JOIN public.products b ON b.id=p.product_id AND b.application_id=p.application_id
     WHERE p.application_id=NEW.application_id AND p.id=NEW.catalog_price_id AND p.active
       AND p.mode='one_time' AND p.capture_method='automatic' AND b.status='active' AND b.credit_balance IS NULL
       AND p.amount_minor=NEW.max_amount_minor AND p.currency=NEW.currency) THEN
     RAISE EXCEPTION 'invalid catalog consent' USING ERRCODE='23514';
   END IF;
 ELSIF TG_OP='INSERT' THEN
   IF NEW.saved_method_id IS NOT NULL AND NOT EXISTS (
     SELECT FROM public.payment_method_consents m WHERE m.application_id=NEW.application_id
       AND m.id=NEW.saved_method_id AND m.catalog_price_id=NEW.price_id AND m.subject_type=NEW.subject_type
       AND m.subject_id=NEW.subject_id AND m.provider_connection_id=NEW.provider_connection_id
       AND m.activated_at IS NOT NULL AND m.revoked_at IS NULL) THEN
     RAISE EXCEPTION 'invalid catalog binding';
   END IF;
 ELSIF NEW.saved_method_id IS DISTINCT FROM OLD.saved_method_id OR
   (OLD.saved_method_id IS NOT NULL AND (
    (NEW.id,NEW.provider_connection_id,NEW.subject_type,NEW.subject_id,NEW.price_id,NEW.external_reference,NEW.request_hash,NEW.request_key)
    IS DISTINCT FROM (OLD.id,OLD.provider_connection_id,OLD.subject_type,OLD.subject_id,OLD.price_id,OLD.external_reference,OLD.request_hash,OLD.request_key)
    OR (OLD.saved_intent_id IS NOT NULL AND NEW.saved_intent_id IS DISTINCT FROM OLD.saved_intent_id)
    OR (OLD.saved_status='succeeded' AND NEW.saved_status<>'succeeded'))) THEN
   RAISE EXCEPTION 'immutable catalog charge';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER catalog_consent BEFORE INSERT OR UPDATE OF catalog_price_id ON public.payment_method_consents
 FOR EACH ROW EXECUTE FUNCTION public.guard_catalog_binding();
CREATE TRIGGER catalog_binding BEFORE INSERT OR UPDATE ON public.checkout_sessions
 FOR EACH ROW EXECUTE FUNCTION public.guard_catalog_binding();
CREATE TRIGGER immutable_catalog_tenant BEFORE UPDATE OF application_id ON public.checkout_sessions
 FOR EACH ROW WHEN (OLD.saved_method_id IS NOT NULL) EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.payment_method_consents WHERE catalog_price_id IS NOT NULL) THEN
   RAISE EXCEPTION 'cannot discard catalog consent or charge history';
 END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER immutable_catalog_tenant ON public.checkout_sessions;
DROP TRIGGER catalog_binding ON public.checkout_sessions;
DROP TRIGGER catalog_consent ON public.payment_method_consents;
DROP FUNCTION public.guard_catalog_binding();
ALTER TABLE public.checkout_sessions DROP COLUMN saved_status, DROP COLUMN saved_intent_id, DROP COLUMN saved_method_id;
ALTER TABLE public.payment_method_consents DROP CONSTRAINT consent_schedule, DROP COLUMN catalog_price_id,
 ADD CONSTRAINT payment_method_consents_check1 CHECK ((purpose,timing) IN (('invoice','on_due_date'),('subscription','on_renewal')));
