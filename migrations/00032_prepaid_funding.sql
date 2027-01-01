-- +goose Up
ALTER TABLE public.products ADD COLUMN credit_balance jsonb
    CHECK (jsonb_typeof(credit_balance)='object');
-- order_guard already freezes all columns except settlement and fulfillment.
ALTER TABLE public.billing_orders ADD COLUMN purpose text NOT NULL DEFAULT 'purchase'
    CHECK (purpose IN ('purchase','recharge'));
-- A completed session can identify an intent before payment is confirmed.
ALTER TABLE public.checkout_sessions ADD COLUMN recharge_intent_id text;
CREATE UNIQUE INDEX recharge_intent ON public.checkout_sessions(provider_connection_id,recharge_intent_id)
    WHERE recharge_intent_id IS NOT NULL;

-- A reference identifies a funding order, not an attempt or a later spend.
CREATE UNIQUE INDEX recharge_reference ON public.billing_snapshots
    (application_id,subject_type,subject_id,external_reference)
    WHERE source_type='checkout' AND lines->0 ? 'credit_balance';

-- +goose Down
-- Removing the marker with outstanding recharges could grant entitlements.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_orders WHERE purpose='recharge')
       OR EXISTS (SELECT FROM public.products WHERE credit_balance IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot remove prepaid funding while funding records exist';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX public.recharge_reference;
ALTER TABLE public.checkout_sessions DROP COLUMN recharge_intent_id;
ALTER TABLE public.billing_orders DROP COLUMN purpose;
ALTER TABLE public.products DROP COLUMN credit_balance;
