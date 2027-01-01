-- +goose Up
ALTER TABLE public.products ADD COLUMN fulfillment_mode text NOT NULL DEFAULT 'entitlement'
 CHECK (fulfillment_mode IN ('entitlement','payment_only','credit_balance'));
UPDATE public.products SET fulfillment_mode='credit_balance' WHERE credit_balance IS NOT NULL;
ALTER TABLE public.products ADD CONSTRAINT product_credit_fulfillment
 CHECK ((fulfillment_mode='credit_balance') = (credit_balance IS NOT NULL));

-- The product's role is part of every published price. A different role
-- requires a new product, not reinterpreting a previously offered price.
-- +goose StatementBegin
CREATE FUNCTION public.guard_product_fulfillment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='products' THEN
   IF OLD.fulfillment_mode IS DISTINCT FROM NEW.fulfillment_mode THEN
     RAISE EXCEPTION 'immutable product fulfillment' USING ERRCODE='23514';
   END IF;
 ELSIF TG_TABLE_NAME='prices' THEN
   IF EXISTS(SELECT FROM public.products p WHERE p.application_id=NEW.application_id AND p.id=NEW.product_id
     AND ((p.fulfillment_mode='credit_balance' AND NEW.capture_method='manual')
       OR (p.fulfillment_mode<>'entitlement' AND NEW.mode='local'))) THEN
     RAISE EXCEPTION 'incompatible fulfillment and price' USING ERRCODE='23514';
   END IF;
 ELSIF NEW.product_id IS NOT NULL AND NOT EXISTS(SELECT FROM public.products p
     WHERE p.application_id=NEW.application_id AND p.id=NEW.product_id AND p.fulfillment_mode='entitlement') THEN
   RAISE EXCEPTION 'product cannot grant access' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER product_fulfillment_guard BEFORE UPDATE OF fulfillment_mode ON public.products
 FOR EACH ROW EXECUTE FUNCTION public.guard_product_fulfillment();
CREATE TRIGGER price_fulfillment_guard BEFORE INSERT OR UPDATE OF mode,product_id,capture_method ON public.prices
 FOR EACH ROW EXECUTE FUNCTION public.guard_product_fulfillment();
CREATE TRIGGER grant_fulfillment_guard BEFORE INSERT OR UPDATE OF product_id ON public.entitlement_grants
 FOR EACH ROW EXECUTE FUNCTION public.guard_product_fulfillment();

-- Private grant data is guarded by snapshot_guard and is not part of the
-- public line projection. NULL identifies snapshots made before this migration.
ALTER TABLE public.billing_snapshots ADD COLUMN entitlement_terms jsonb;

-- Only historical catalog lines can use the missing-mode fallback.
-- +goose StatementBegin
CREATE FUNCTION public.eligible_entitlement_line(lines jsonb, price uuid) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(jsonb_array_length(lines)=1 AND lines#>>'{0,quantity}'='1'
   AND lines#>>'{0,mode}'='one_time' AND lines#>>'{0,price_id}'=price::text
   AND nullif(lines#>>'{0,product_id}','') IS NOT NULL
   AND NOT (lines->0 ? 'credit_balance')
   AND (NOT (lines->0 ? 'fulfillment_mode') OR lines#>>'{0,fulfillment_mode}'='entitlement'),false)
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.products WHERE fulfillment_mode='payment_only')
   OR EXISTS(SELECT FROM public.billing_snapshots WHERE lines @> '[{"fulfillment_mode":"payment_only"}]')
   OR EXISTS(SELECT FROM public.billing_snapshots WHERE entitlement_terms IS NOT NULL) THEN
   RAISE EXCEPTION 'cannot discard frozen fulfillment terms';
 END IF;
END $$;
-- +goose StatementEnd
DROP FUNCTION public.eligible_entitlement_line(jsonb,uuid);
DROP TRIGGER grant_fulfillment_guard ON public.entitlement_grants;
DROP TRIGGER price_fulfillment_guard ON public.prices;
DROP TRIGGER product_fulfillment_guard ON public.products;
DROP FUNCTION public.guard_product_fulfillment();
ALTER TABLE public.billing_snapshots DROP COLUMN entitlement_terms;
ALTER TABLE public.products DROP COLUMN fulfillment_mode;
