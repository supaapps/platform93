-- +goose Up
-- Do not infer opt-in from historical free-form checkout JSON.
ALTER TABLE public.prices
 ADD COLUMN capture_method text NOT NULL DEFAULT 'automatic',
 ADD COLUMN allow_partial_capture boolean NOT NULL DEFAULT false,
 ADD COLUMN expiry_action text CHECK (expiry_action IN ('release','capture')),
 ADD CONSTRAINT price_capture_policy CHECK (
  (capture_method='automatic' AND NOT allow_partial_capture AND expiry_action IS NULL) OR
  (capture_method='manual' AND mode='one_time' AND amount_minor>0 AND
    (NOT checkout_config ? 'payment_methods' OR checkout_config->'payment_methods' IN ('[]'::jsonb,'["card"]'::jsonb)))
 );
-- +goose StatementBegin
CREATE FUNCTION public.guard_price_capture() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.capture_method,NEW.allow_partial_capture,NEW.expiry_action) IS DISTINCT FROM
    (OLD.capture_method,OLD.allow_partial_capture,OLD.expiry_action) THEN
    RAISE EXCEPTION 'immutable price capture policy' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER price_capture_guard BEFORE UPDATE ON public.prices
 FOR EACH ROW EXECUTE FUNCTION public.guard_price_capture();

ALTER TABLE public.billing_choice_policies
 ADD COLUMN default_expiry_action text NOT NULL DEFAULT 'release',
 ADD COLUMN allow_capture_on_expiry boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT expiry_policy CHECK (default_expiry_action='release' OR
   (default_expiry_action='capture' AND allow_capture_on_expiry));

-- Keep the existing payment and its tenant policy. Seller and line terms are
-- owned by the immutable snapshot, not by the customer's current profile.
ALTER TABLE public.checkout_sessions ADD COLUMN manual_intent_id text,
 ADD UNIQUE (provider_connection_id,manual_intent_id);
ALTER TABLE public.payments
 ADD COLUMN authorization_snapshot_id uuid,
 ADD COLUMN authorized_minor bigint,
 ADD COLUMN capturable_minor bigint,
 ADD COLUMN captured_minor bigint,
 ADD COLUMN capture_before timestamptz,
 ADD FOREIGN KEY (application_id,authorization_snapshot_id) REFERENCES public.billing_snapshots(application_id,id),
 ADD CONSTRAINT payment_authorization CHECK (
   (authorization_snapshot_id IS NULL AND authorized_minor IS NULL AND capturable_minor IS NULL AND captured_minor IS NULL AND capture_before IS NULL)
   OR (authorization_snapshot_id IS NOT NULL AND checkout_session_id IS NOT NULL AND
       authorized_minor IS NOT NULL AND capturable_minor IS NOT NULL AND captured_minor IS NOT NULL AND
       authorized_minor>0 AND captured_minor>=0 AND capturable_minor>=0 AND
       capturable_minor<=authorized_minor-captured_minor AND
       (capturable_minor=0 OR capture_before IS NOT NULL))
 );
CREATE UNIQUE INDEX one_live_authorization ON public.payments(application_id,authorization_snapshot_id)
 WHERE authorization_snapshot_id IS NOT NULL AND status IN ('requires_capture','succeeded');
CREATE INDEX authorization_deadline ON public.payments(application_id,capture_before)
 WHERE capturable_minor>0;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.prices WHERE capture_method='manual') OR
    EXISTS(SELECT FROM public.payments WHERE authorization_snapshot_id IS NOT NULL) OR
    EXISTS(SELECT FROM public.billing_choice_policies WHERE allow_capture_on_expiry) THEN
    RAISE EXCEPTION 'cannot discard manual capture policy or authorizations';
 END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE public.payments DROP COLUMN authorization_snapshot_id,DROP COLUMN authorized_minor,
 DROP COLUMN capturable_minor,DROP COLUMN captured_minor,DROP COLUMN capture_before;
ALTER TABLE public.checkout_sessions DROP COLUMN manual_intent_id;
ALTER TABLE public.billing_choice_policies DROP COLUMN default_expiry_action,DROP COLUMN allow_capture_on_expiry;
DROP TRIGGER price_capture_guard ON public.prices;
DROP FUNCTION public.guard_price_capture();
ALTER TABLE public.prices DROP COLUMN capture_method,DROP COLUMN allow_partial_capture,DROP COLUMN expiry_action;
