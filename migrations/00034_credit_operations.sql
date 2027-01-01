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

ALTER TABLE public.payments ADD COLUMN funding_charge_id text;
CREATE UNIQUE INDEX funding_charge ON public.payments(provider_connection_id,funding_charge_id)
    WHERE funding_charge_id IS NOT NULL;

CREATE TABLE public.billing_prepaid_returns (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES public.applications(id),
    lot_id uuid NOT NULL REFERENCES public.billing_ledger_entries(id),
    legacy_entry_id uuid UNIQUE REFERENCES public.billing_ledger_entries(id),
    payment_id uuid NOT NULL REFERENCES public.payments(id),
    provider_connection_id uuid NOT NULL REFERENCES public.provider_connections(id),
    provider_payment_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('refund','chargeback')),
    provider_id text,
    request_key text,
    amount_minor bigint NOT NULL CHECK (amount_minor>0),
    atoms bigint NOT NULL CHECK (atoms>=0),
    state text NOT NULL CHECK (state IN ('held','review','posted','released')),
    status text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (provider_id IS NOT NULL OR request_key IS NOT NULL),
    UNIQUE (provider_connection_id,kind,provider_id),
    UNIQUE (application_id,request_key)
);
CREATE INDEX prepaid_returns_lot ON public.billing_prepaid_returns(lot_id);
ALTER TABLE public.billing_prepaid_returns ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_prepaid_returns USING
    (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_prepaid_returns
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- A historical refund may have only the local payment FK. Quarantine
-- unmatched historical losses instead of inventing a compensating posting.
INSERT INTO public.billing_prepaid_returns(id,application_id,lot_id,payment_id,provider_connection_id,
    provider_payment_id,kind,provider_id,amount_minor,atoms,state,status,legacy_entry_id)
SELECT gen_random_uuid(),p.application_id,o.fulfillment_source_id,p.id,p.provider_connection_id,
    p.provider_payment_id,r.kind,r.provider_id,r.amount_minor,coalesce(d.amount,0),
    CASE WHEN d.id IS NULL THEN 'review' ELSE 'posted' END,r.status,d.id
FROM public.payments p JOIN public.billing_orders o ON o.application_id=p.application_id
    AND o.settled_connection_id=p.provider_connection_id AND o.provider_intent_id=p.provider_payment_id
JOIN (
    SELECT application_id,provider_connection_id,payment_id,provider_payment_id,provider_refund_id AS provider_id,
        amount_minor,currency,status,'refund' AS kind FROM public.refunds WHERE status NOT IN ('failed','canceled')
    UNION ALL SELECT application_id,provider_connection_id,payment_id,provider_payment_id,provider_dispute_id,
        amount_minor,currency,status,'chargeback' FROM public.disputes WHERE status NOT IN ('won','warning_closed','prevented')
) r ON r.application_id=p.application_id AND r.provider_connection_id=p.provider_connection_id
    AND (r.payment_id=p.id OR (r.payment_id IS NULL AND r.provider_payment_id=p.provider_payment_id))
-- Stock prepaid accounts rejected generic payment compensations. For imported
-- history require actual lot consumption, not just a matching cash reference.
LEFT JOIN LATERAL (
    SELECT (array_agg(e.id))[1] AS id,max(e.amount) AS amount
    FROM public.billing_ledger_entries l
    JOIN public.billing_prepaid_allocations a ON a.lot_id=l.id AND a.application_id=l.application_id
    JOIN public.billing_ledger_entries e ON e.id=a.entry_id AND e.amount=a.amount
    WHERE l.id=o.fulfillment_source_id AND l.application_id=p.application_id
      AND l.kind='prepaid_credit' AND l.from_account='purchased'
      AND l.order_id=o.id AND l.attempt_id=o.settled_attempt_id AND l.attempt_id=p.checkout_session_id
      AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.order_id,e.attempt_id)=
          (l.application_id,l.merchant_id,l.subject_type,l.subject_id,l.unit,l.order_id,l.attempt_id)
      AND e.kind='original_payment_refund' AND e.from_account='customer' AND e.to_account=r.kind
      AND e.external_reference=r.provider_id AND (r.kind,r.status) IN (('refund','succeeded'),('chargeback','lost'))
      AND p.status='succeeded' AND r.currency=p.currency AND r.amount_minor BETWEEN 1 AND p.amount_received_minor
      AND (r.provider_payment_id IS NULL OR r.provider_payment_id=p.provider_payment_id)
      AND e.amount=ceil(l.amount::numeric*r.amount_minor/nullif(p.amount_received_minor,0))
      AND NOT EXISTS (SELECT FROM public.billing_prepaid_allocations x WHERE x.entry_id=e.id AND x.lot_id<>l.id)
      AND NOT EXISTS (SELECT FROM public.billing_ledger_entries x WHERE x.original_id=e.id)
    HAVING count(*)=1
) d ON true
WHERE o.purpose='recharge' AND o.fulfillment_source_id IS NOT NULL AND r.amount_minor>0;

-- +goose StatementBegin
CREATE FUNCTION public.prepaid_return_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' OR OLD.state='released'
       OR (OLD.state='posted' AND NEW.state<>'released')
       OR (OLD.state='review' AND NEW.state NOT IN ('review','released'))
       OR (OLD.provider_id IS NOT NULL AND NEW.provider_id IS DISTINCT FROM OLD.provider_id)
       OR (to_jsonb(OLD)-ARRAY['provider_id','status','state','updated_at'])
          IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['provider_id','status','state','updated_at']) THEN
        RAISE EXCEPTION 'immutable prepaid return' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER prepaid_return_guard BEFORE UPDATE OR DELETE ON public.billing_prepaid_returns
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_return_guard();

-- A payment can fund many partial compensations. Keep original_id unique
-- for exact reversals, and use the case FK for a partial lot debit.
ALTER TABLE public.billing_ledger_entries
    ADD COLUMN return_id uuid REFERENCES public.billing_prepaid_returns(id),
    DROP CONSTRAINT billing_ledger_entries_check1,
    ADD CONSTRAINT ledger_compensation_link CHECK (
        (original_id IS NOT NULL) = (kind IN ('postpaid_waiver','reversal')
            OR (kind='original_payment_refund' AND return_id IS NULL))
        AND (return_id IS NULL OR kind IN ('original_payment_refund','reversal')));
CREATE UNIQUE INDEX prepaid_return_once ON public.billing_ledger_entries(return_id,kind)
    WHERE return_id IS NOT NULL;

ALTER FUNCTION public.prepaid_available(uuid,uuid,text,uuid,text,timestamptz) RENAME TO prepaid_unheld;
-- Both direct spends and captures use this function, even when the capture
-- looks back to a reservation instant for promotional expiry.
-- +goose StatementBegin
CREATE FUNCTION public.prepaid_available(app uuid,seller uuid,subject text,owner_id uuid,asset text,instant timestamptz)
RETURNS TABLE(lot_id uuid,source text,expires_at timestamptz,created_at timestamptz,available bigint)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT l.lot_id,l.source,l.expires_at,l.created_at,
      greatest(0,l.available-coalesce((SELECT sum(r.atoms)::bigint FROM public.billing_prepaid_returns r
        WHERE r.application_id=app AND r.lot_id=l.lot_id AND r.state='held'),0))
    FROM public.prepaid_unheld(app,seller,subject,owner_id,asset,instant) l
    WHERE NOT EXISTS (SELECT FROM public.billing_prepaid_returns r
      JOIN public.billing_ledger_entries e ON e.id=r.lot_id
      WHERE r.application_id=app AND r.state='review'
        AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)=(app,seller,subject,owner_id,asset))
    ORDER BY CASE l.source WHEN 'promotional' THEN 1 WHEN 'purchased' THEN 2 ELSE 3 END,
             l.expires_at NULLS LAST,l.created_at,l.lot_id
$$;
-- +goose StatementEnd

DROP TRIGGER prepaid_allocate ON public.billing_ledger_entries;
CREATE TRIGGER prepaid_allocate AFTER INSERT ON public.billing_ledger_entries
    FOR EACH ROW WHEN (NEW.return_id IS NULL) EXECUTE FUNCTION public.prepaid_allocate();
-- +goose StatementBegin
CREATE FUNCTION public.prepaid_return_allocate() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE target uuid;
BEGIN
    SELECT r.lot_id INTO STRICT target FROM public.billing_prepaid_returns r
    JOIN public.billing_ledger_entries e ON e.id=r.lot_id
    JOIN public.billing_orders o ON o.id=e.order_id AND o.application_id=e.application_id
    JOIN public.payments p ON p.id=r.payment_id AND p.application_id=r.application_id
    WHERE r.id=NEW.return_id AND r.application_id=NEW.application_id AND e.from_account='purchased'
      AND e.kind='prepaid_credit' AND o.purpose='recharge' AND o.fulfillment_source_id=e.id
      AND o.settled_attempt_id=e.attempt_id AND p.checkout_session_id=e.attempt_id
      AND p.provider_payment_id=r.provider_payment_id AND o.provider_intent_id=r.provider_payment_id
      AND p.provider_connection_id=r.provider_connection_id AND o.settled_connection_id=r.provider_connection_id
      AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.order_id,e.attempt_id)=
          (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit,NEW.order_id,NEW.attempt_id)
      AND r.atoms=NEW.amount AND r.provider_id=NEW.external_reference
      AND ((NEW.kind='original_payment_refund' AND NEW.from_account='customer' AND NEW.to_account=r.kind AND r.state='posted')
        OR (NEW.kind='reversal' AND r.state='released' AND EXISTS (
            SELECT FROM public.billing_ledger_entries x WHERE x.id=NEW.original_id
              AND (x.return_id=r.id OR x.id=r.legacy_entry_id))));
    IF NEW.kind='original_payment_refund' THEN
        IF NOT EXISTS (SELECT FROM public.prepaid_unheld(NEW.application_id,NEW.merchant_id,
            NEW.subject_type,NEW.subject_id,NEW.unit,clock_timestamp()) WHERE lot_id=target AND available>=NEW.amount) THEN
            RAISE EXCEPTION 'insufficient original credit' USING ERRCODE='P9301';
        END IF;
        INSERT INTO public.billing_prepaid_allocations(application_id,entry_id,lot_id,position,amount)
            VALUES(NEW.application_id,NEW.id,target,1,NEW.amount);
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER prepaid_return_allocate AFTER INSERT ON public.billing_ledger_entries
    FOR EACH ROW WHEN (NEW.return_id IS NOT NULL) EXECUTE FUNCTION public.prepaid_return_allocate();

-- One row per economic movement, not per lot allocation or webhook.
CREATE VIEW public.prepaid_accounting WITH (security_invoker=true) AS
SELECT e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.id AS entry_id,
       e.order_id,e.attempt_id,e.created_at,e.external_reference,
       CASE WHEN e.kind='reversal' THEN r.kind||'_reversal'
            WHEN r.kind='refund' THEN 'original_payment_refund'
            WHEN r.kind='chargeback' THEN r.kind
            WHEN e.kind='charge' THEN 'consumption'
            WHEN e.from_account='purchased' THEN 'funding' ELSE 'adjustment' END AS category,
       CASE WHEN e.from_account='customer' THEN -e.amount ELSE e.amount END AS atoms,
       coalesce(r.lot_id,CASE WHEN e.kind='prepaid_credit' THEN e.id END) AS lot_id,
       p.provider_connection_id,p.provider_payment_id,r.provider_id,
       p.currency,CASE WHEN e.kind='prepaid_credit' THEN p.amount_received_minor
                       WHEN e.kind='reversal' THEN r.amount_minor ELSE -r.amount_minor END AS cash_minor
FROM public.billing_ledger_entries e
JOIN public.billing_prepaid_accounts a USING(application_id,merchant_id,subject_type,subject_id,unit)
LEFT JOIN public.billing_prepaid_returns r ON r.application_id=e.application_id
    AND (r.id=e.return_id OR r.legacy_entry_id=e.id)
LEFT JOIN public.billing_orders o ON o.id=e.order_id AND o.application_id=e.application_id
    AND o.purpose='recharge' AND o.fulfillment_source_id=coalesce(r.lot_id,e.id)
LEFT JOIN public.payments p ON p.application_id=e.application_id AND p.provider_connection_id=o.settled_connection_id
    AND p.provider_payment_id=o.provider_intent_id
WHERE e.kind IN ('prepaid_credit','charge') OR r.id IS NOT NULL;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_prepaid_returns) THEN
        RAISE EXCEPTION 'cannot discard prepaid return history';
    END IF;
END $$;
-- +goose StatementEnd
DROP VIEW public.prepaid_accounting;
DROP TRIGGER prepaid_return_allocate ON public.billing_ledger_entries;
DROP FUNCTION public.prepaid_return_allocate();
DROP TRIGGER prepaid_allocate ON public.billing_ledger_entries;
CREATE TRIGGER prepaid_allocate AFTER INSERT ON public.billing_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_allocate();
DROP FUNCTION public.prepaid_available(uuid,uuid,text,uuid,text,timestamptz);
ALTER FUNCTION public.prepaid_unheld(uuid,uuid,text,uuid,text,timestamptz) RENAME TO prepaid_available;
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT ledger_compensation_link,
    DROP COLUMN return_id, ADD CONSTRAINT billing_ledger_entries_check1 CHECK
    ((original_id IS NOT NULL) = (kind IN ('original_payment_refund','postpaid_waiver','reversal')));
DROP TABLE public.billing_prepaid_returns;
DROP FUNCTION public.prepaid_return_guard();
ALTER TABLE public.payments DROP COLUMN funding_charge_id;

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
