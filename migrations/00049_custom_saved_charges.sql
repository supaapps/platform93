-- +goose Up
ALTER TABLE public.custom_checkout_policies ADD COLUMN saved_charges_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE public.payment_method_consents
 ADD COLUMN custom_digest bytea,
 ADD COLUMN custom_method text,
 ADD COLUMN sepa_mandate text,
 DROP CONSTRAINT consent_schedule,
 DROP CONSTRAINT payment_method_consents_check2,
 ADD CONSTRAINT consent_schedule CHECK (
   ((purpose,timing) IN (('invoice','on_due_date'),('subscription','on_renewal')) AND catalog_price_id IS NULL)
   OR (purpose='catalog' AND timing='once' AND catalog_price_id IS NOT NULL)
   OR (purpose='custom' AND timing='once' AND catalog_price_id IS NULL)),
 ADD CONSTRAINT custom_terms CHECK (
   (purpose<>'custom' AND custom_digest IS NULL AND custom_method IS NULL AND sepa_mandate IS NULL)
   OR (purpose='custom' AND custom_digest IS NOT NULL AND octet_length(custom_digest)=32
       AND custom_method IS NOT NULL AND custom_method IN ('card','sepa_debit')
       AND (custom_method='card' OR currency='EUR') AND NOT is_default)),
 ADD CONSTRAINT activated_method CHECK (
   (activated_at IS NULL AND sepa_mandate IS NULL) OR
   (activated_at IS NOT NULL AND provider_customer_id IS NOT NULL AND provider_session_id IS NOT NULL
    AND setup_intent_id IS NOT NULL AND payment_method_id IS NOT NULL AND brand IS NOT NULL AND last_four IS NOT NULL
    AND ((coalesce(custom_method,'card')='card' AND exp_month IS NOT NULL AND exp_year IS NOT NULL AND sepa_mandate IS NULL)
      OR (custom_method IS NOT DISTINCT FROM 'sepa_debit' AND sepa_mandate IS NOT NULL AND exp_month IS NULL AND exp_year IS NULL))));

ALTER TABLE public.custom_checkouts
 ADD COLUMN saved_method_id uuid UNIQUE REFERENCES public.payment_method_consents(id),
 ADD COLUMN saved_status text,
 ADD CONSTRAINT custom_saved_shape CHECK (
   (saved_method_id IS NULL AND saved_status IS NULL) OR
   (saved_method_id IS NOT NULL AND saved_status IS NOT NULL AND saved_status IN ('pending','action_required','succeeded','declined')
    AND session_id IS NULL AND url_ciphertext IS NULL AND calculation_id IS NOT NULL
    AND paid=(saved_status='succeeded') AND (saved_status='pending' OR intent_id IS NOT NULL)));

-- +goose StatementBegin
CREATE FUNCTION public.guard_custom_saved() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='payment_method_consents' THEN
   IF (NEW.custom_digest,NEW.custom_method) IS DISTINCT FROM (OLD.custom_digest,OLD.custom_method)
     OR (OLD.activated_at IS NOT NULL AND NEW.sepa_mandate IS DISTINCT FROM OLD.sepa_mandate) THEN
     RAISE EXCEPTION 'immutable custom agreement' USING ERRCODE='23514';
   END IF;
 ELSIF TG_OP='INSERT' THEN
   IF NEW.saved_method_id IS NOT NULL AND NOT EXISTS (
     SELECT FROM public.payment_method_consents m JOIN public.billing_orders o
      ON o.application_id=m.application_id AND o.id=NEW.order_id
     JOIN public.billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
     WHERE m.application_id=NEW.application_id AND m.id=NEW.saved_method_id AND m.purpose='custom'
       AND m.provider_connection_id=NEW.provider_connection_id AND m.profile_id=s.profile_id
       AND m.currency=s.currency AND m.max_amount_minor=s.total_minor AND s.external_reference=NEW.external_reference
       AND m.activated_at IS NOT NULL AND m.revoked_at IS NULL AND NEW.saved_status='pending') THEN
     RAISE EXCEPTION 'invalid custom agreement' USING ERRCODE='23514';
   END IF;
 ELSIF NEW.saved_method_id IS DISTINCT FROM OLD.saved_method_id OR
   (OLD.saved_method_id IS NOT NULL AND (
     (to_jsonb(NEW)-ARRAY['intent_id','saved_status','paid','tax_transaction_id'])
       IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['intent_id','saved_status','paid','tax_transaction_id'])
     OR (OLD.intent_id IS NOT NULL AND NEW.intent_id IS DISTINCT FROM OLD.intent_id)
     OR (OLD.tax_transaction_id IS NOT NULL AND NEW.tax_transaction_id IS DISTINCT FROM OLD.tax_transaction_id)
     OR (OLD.saved_status='succeeded' AND NEW.saved_status<>'succeeded'))) THEN
   RAISE EXCEPTION 'immutable custom charge' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER custom_saved_consent BEFORE UPDATE ON public.payment_method_consents
 FOR EACH ROW EXECUTE FUNCTION public.guard_custom_saved();
CREATE TRIGGER custom_saved_attempt BEFORE INSERT OR UPDATE ON public.custom_checkouts
 FOR EACH ROW EXECUTE FUNCTION public.guard_custom_saved();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.payment_method_consents WHERE purpose='custom')
 OR EXISTS(SELECT FROM public.custom_checkout_policies WHERE saved_charges_enabled) THEN
   RAISE EXCEPTION 'cannot discard custom payment agreements or policy';
 END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER custom_saved_attempt ON public.custom_checkouts;
DROP TRIGGER custom_saved_consent ON public.payment_method_consents;
DROP FUNCTION public.guard_custom_saved();
ALTER TABLE public.custom_checkouts DROP COLUMN saved_status, DROP COLUMN saved_method_id;
ALTER TABLE public.custom_checkout_policies DROP COLUMN saved_charges_enabled;
ALTER TABLE public.payment_method_consents
 DROP CONSTRAINT consent_schedule, DROP COLUMN custom_digest, DROP COLUMN custom_method, DROP COLUMN sepa_mandate,
 ADD CONSTRAINT consent_schedule CHECK (
   ((purpose,timing) IN (('invoice','on_due_date'),('subscription','on_renewal')) AND catalog_price_id IS NULL)
   OR (purpose='catalog' AND timing='once' AND catalog_price_id IS NOT NULL)),
 ADD CONSTRAINT payment_method_consents_check2 CHECK (activated_at IS NULL OR (provider_customer_id IS NOT NULL AND provider_session_id IS NOT NULL
   AND setup_intent_id IS NOT NULL AND payment_method_id IS NOT NULL AND brand IS NOT NULL
   AND last_four IS NOT NULL AND exp_month IS NOT NULL AND exp_year IS NOT NULL));
