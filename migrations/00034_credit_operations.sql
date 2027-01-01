-- +goose Up
CREATE TABLE public.billing_credit_receipts (
    application_id uuid NOT NULL REFERENCES public.applications(id),
    client_id uuid NOT NULL,
    request_key text NOT NULL,
    request_hash bytea NOT NULL,
    receipt jsonb NOT NULL,
    PRIMARY KEY (application_id,client_id,request_key)
);

CREATE TABLE public.billing_credit_notices (
    application_id uuid NOT NULL REFERENCES public.applications(id),
    notice_key text NOT NULL,
    event_id uuid NOT NULL UNIQUE REFERENCES public.domain_events(id),
    PRIMARY KEY (application_id,notice_key)
);

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_credit_receipts','billing_credit_notices'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
        EXECUTE format('CREATE TRIGGER credit_immutable BEFORE UPDATE OR DELETE ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

CREATE INDEX prepaid_due_promotions ON public.billing_ledger_entries(prepaid_expires_at,id)
    WHERE prepaid_expires_at IS NOT NULL;
CREATE INDEX prepaid_order_reservations ON public.billing_ledger_entries(application_id,order_id)
    WHERE kind='reservation' AND from_account='customer' AND order_id IS NOT NULL;

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
SELECT gen_random_uuid(),NULL,event_name,description,'1.0','platform93','active',
'ledger/01900000-0000-7000-8000-000000000004',
'{"type":"object","required":["entry_id","unit","available","merchant_id","subject_type","subject_id"],
"properties":{"entry_id":{"type":"string","format":"uuid"},"unit":{"type":"string"},"available":{"type":"string"},
"merchant_id":{"type":"string","format":"uuid"},"subject_type":{"enum":["user","workspace"]},"subject_id":{"type":"string","format":"uuid"}},"additionalProperties":false}'::jsonb,
'{"entry_id":"01900000-0000-7000-8000-000000000004","unit":"UNIT_SEAT","available":"0","merchant_id":"01900000-0000-7000-8000-000000000005","subject_type":"user","subject_id":"01900000-0000-7000-8000-000000000006"}'::jsonb,1
FROM (VALUES ('billing.credit.low_balance','Spendable credit is at or below one whole unit.'),
             ('billing.credit.expired','A promotional credit lot reached its expiry.')) events(event_name,description);

DROP TRIGGER prepaid_hold_deadline ON public.billing_holds;
-- Only a validated capture can look back to the reservation instant. Its
-- inner allocation filter still caps every lot at the originally held amount.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.prepaid_allocate() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    lot record;
    needed bigint := NEW.amount;
    idx integer := 0;
    held uuid;
    instant timestamptz := clock_timestamp();
BEGIN
    IF NOT EXISTS (SELECT FROM public.billing_prepaid_accounts p
       WHERE (p.application_id,p.merchant_id,p.subject_type,p.subject_id,p.unit)=
             (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit)) THEN
        IF NEW.kind='prepaid_credit' THEN
            RAISE EXCEPTION 'missing prepaid account' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.kind='prepaid_credit' AND NEW.to_account='customer'
       AND NEW.from_account IN ('promotional','purchased','adjusted') THEN
        -- The ledger projection runs first. Even a full release must fit bigint.
        IF (SELECT sum(b.balance) FROM public.billing_ledger_balances b
            WHERE (b.application_id,b.merchant_id,b.subject_type,b.subject_id,b.unit)=
                  (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit)
              AND b.account IN ('customer','reserved')) > 9223372036854775807 THEN
            RAISE EXCEPTION 'prepaid principal overflow' USING ERRCODE='22003';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.kind='reversal' AND NEW.from_account='reserved' AND NEW.to_account='customer'
       AND EXISTS (SELECT FROM public.billing_holds WHERE entry_id=NEW.original_id AND status<>'held') THEN
        RETURN NEW;
    END IF;
    IF NOT ((NEW.kind='reservation' AND NEW.from_account='customer' AND NEW.to_account='reserved')
        OR (NEW.kind='charge' AND NEW.from_account='customer' AND NEW.to_account='revenue')) THEN
        RAISE EXCEPTION 'unsupported prepaid movement' USING ERRCODE='23514';
    END IF;

    -- Capture follows a full hold reversal in the same transaction. Use
    -- the reserved prefix even if a newer promotion now has priority.
    IF NEW.kind='charge' AND NEW.idempotency_key LIKE 'hold-charge:%' THEN
        SELECT h.entry_id,e.created_at INTO STRICT held,instant FROM public.billing_holds h
        JOIN public.billing_ledger_entries e ON e.id=h.entry_id
        WHERE h.entry_id=split_part(NEW.idempotency_key,':',2)::uuid
          AND NEW.idempotency_key='hold-charge:'||h.entry_id::text
          AND h.status='captured' AND h.captured=NEW.amount
          AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)=
              (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit);
    END IF;
    FOR lot IN
        SELECT l.lot_id,least(l.available,COALESCE(a.amount,l.available)) AS available
        FROM public.prepaid_available(NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,
                                     NEW.unit,instant) l
        LEFT JOIN public.billing_prepaid_allocations a ON a.entry_id=held AND a.lot_id=l.lot_id
        WHERE l.available>0 AND (held IS NULL OR a.entry_id IS NOT NULL)
        ORDER BY a.position, CASE l.source WHEN 'promotional' THEN 1 WHEN 'purchased' THEN 2 ELSE 3 END,
                 l.expires_at NULLS LAST,l.created_at,l.lot_id
    LOOP
        idx := idx+1;
        INSERT INTO public.billing_prepaid_allocations(application_id,entry_id,lot_id,position,amount,hold_id)
            VALUES(NEW.application_id,NEW.id,lot.lot_id,idx,least(needed,lot.available),
                   CASE WHEN NEW.kind='reservation' THEN NEW.id END);
        needed := needed-least(needed,lot.available);
        EXIT WHEN needed=0;
    END LOOP;
    IF needed<>0 THEN
        RAISE EXCEPTION 'insufficient spendable lots' USING ERRCODE='P9301';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_credit_receipts) OR EXISTS (SELECT FROM public.billing_credit_notices)
       OR EXISTS (SELECT FROM public.billing_holds h JOIN public.billing_prepaid_allocations a ON a.entry_id=h.entry_id
          JOIN public.billing_ledger_entries e ON e.id=a.lot_id WHERE h.status='held' AND e.prepaid_expires_at<h.expires_at) THEN
        RAISE EXCEPTION 'cannot discard credit receipts, events or pinned reservations';
    END IF;
END $$;
-- +goose StatementEnd
DROP TABLE public.billing_credit_receipts,public.billing_credit_notices;
DROP INDEX public.prepaid_due_promotions;
DROP INDEX public.prepaid_order_reservations;
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND source='platform93'
    AND name IN ('billing.credit.low_balance','billing.credit.expired');
CREATE TRIGGER prepaid_hold_deadline AFTER INSERT ON public.billing_holds
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_hold_deadline();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.prepaid_allocate() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    lot record;
    needed bigint := NEW.amount;
    idx integer := 0;
    held uuid;
    instant timestamptz := clock_timestamp();
BEGIN
    IF NOT EXISTS (SELECT FROM public.billing_prepaid_accounts p
       WHERE (p.application_id,p.merchant_id,p.subject_type,p.subject_id,p.unit)=
             (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit)) THEN
        IF NEW.kind='prepaid_credit' THEN
            RAISE EXCEPTION 'missing prepaid account' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.kind='prepaid_credit' AND NEW.to_account='customer'
       AND NEW.from_account IN ('promotional','purchased','adjusted') THEN
        -- The ledger projection runs first. Even a full release must fit bigint.
        IF (SELECT sum(b.balance) FROM public.billing_ledger_balances b
            WHERE (b.application_id,b.merchant_id,b.subject_type,b.subject_id,b.unit)=
                  (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit)
              AND b.account IN ('customer','reserved')) > 9223372036854775807 THEN
            RAISE EXCEPTION 'prepaid principal overflow' USING ERRCODE='22003';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.kind='reversal' AND NEW.from_account='reserved' AND NEW.to_account='customer'
       AND EXISTS (SELECT FROM public.billing_holds WHERE entry_id=NEW.original_id AND status<>'held') THEN
        RETURN NEW;
    END IF;
    IF NOT ((NEW.kind='reservation' AND NEW.from_account='customer' AND NEW.to_account='reserved')
        OR (NEW.kind='charge' AND NEW.from_account='customer' AND NEW.to_account='revenue')) THEN
        RAISE EXCEPTION 'unsupported prepaid movement' USING ERRCODE='23514';
    END IF;

    -- Capture follows a full hold reversal in the same transaction. Use
    -- the reserved prefix even if a newer promotion now has priority.
    IF NEW.kind='charge' AND NEW.idempotency_key LIKE 'hold-charge:%' THEN
        SELECT h.entry_id,h.closed_at INTO STRICT held,instant FROM public.billing_holds h
        JOIN public.billing_ledger_entries e ON e.id=h.entry_id
        WHERE h.entry_id=split_part(NEW.idempotency_key,':',2)::uuid
          AND NEW.idempotency_key='hold-charge:'||h.entry_id::text
          AND h.status='captured' AND h.captured=NEW.amount
          AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)=
              (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit);
    END IF;
    FOR lot IN
        SELECT l.lot_id,least(l.available,COALESCE(a.amount,l.available)) AS available
        FROM public.prepaid_available(NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,
                                     NEW.unit,instant) l
        LEFT JOIN public.billing_prepaid_allocations a ON a.entry_id=held AND a.lot_id=l.lot_id
        WHERE l.available>0 AND (held IS NULL OR a.entry_id IS NOT NULL)
        ORDER BY a.position, CASE l.source WHEN 'promotional' THEN 1 WHEN 'purchased' THEN 2 ELSE 3 END,
                 l.expires_at NULLS LAST,l.created_at,l.lot_id
    LOOP
        idx := idx+1;
        INSERT INTO public.billing_prepaid_allocations(application_id,entry_id,lot_id,position,amount,hold_id)
            VALUES(NEW.application_id,NEW.id,lot.lot_id,idx,least(needed,lot.available),
                   CASE WHEN NEW.kind='reservation' THEN NEW.id END);
        needed := needed-least(needed,lot.available);
        EXIT WHEN needed=0;
    END LOOP;
    IF needed<>0 THEN
        RAISE EXCEPTION 'insufficient spendable lots' USING ERRCODE='P9301';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
