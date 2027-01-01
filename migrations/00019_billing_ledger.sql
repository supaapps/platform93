-- +goose Up
CREATE INDEX billing_ledger_outbox_event ON public.outbox(event_id);

-- One row encodes both legs: -amount to from_account, +amount to to_account.
CREATE TABLE public.billing_ledger_entries (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('user','workspace')),
    subject_id uuid NOT NULL,
    unit text NOT NULL CHECK (unit ~ '^[A-Z][A-Z0-9_]{0,31}$'),
    from_account text NOT NULL CHECK (from_account ~ '^[a-z][a-z0-9_]{0,63}$'),
    to_account text NOT NULL CHECK (to_account ~ '^[a-z][a-z0-9_]{0,63}$'),
    amount bigint NOT NULL CHECK (amount > 0),
    kind text NOT NULL CHECK (kind IN ('reservation','charge','payment','original_payment_refund','postpaid_waiver','reversal')),
    original_id uuid UNIQUE REFERENCES public.billing_ledger_entries(id),
    order_id uuid,
    attempt_id uuid,
    actor_type text NOT NULL CHECK (btrim(actor_type) <> ''),
    actor_id text NOT NULL CHECK (btrim(actor_id) <> ''),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    external_reference text NOT NULL CHECK (btrim(external_reference) <> ''),
    idempotency_key text NOT NULL CHECK (length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    event_id uuid NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (application_id,merchant_id) REFERENCES public.billing_merchants(application_id,id),
    UNIQUE (application_id,merchant_id,subject_type,subject_id,unit,idempotency_key),
    CHECK (from_account <> to_account),
    CHECK ((original_id IS NOT NULL) = (kind IN ('original_payment_refund','postpaid_waiver','reversal')))
);

CREATE TABLE public.billing_ledger_balances (
    application_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    subject_type text NOT NULL,
    subject_id uuid NOT NULL,
    unit text NOT NULL,
    account text NOT NULL,
    balance bigint NOT NULL,
    PRIMARY KEY (application_id,merchant_id,subject_type,subject_id,unit,account)
);

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_ledger_entries','billing_ledger_balances'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.billing_ledger_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='billing_ledger_balances' AND pg_trigger_depth()=2 AND TG_OP IN ('INSERT','UPDATE') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'ledger history and derived balances cannot be edited' USING ERRCODE='42501';
END $$;
-- +goose StatementEnd
CREATE TRIGGER ledger_immutable BEFORE UPDATE OR DELETE ON public.billing_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();
CREATE TRIGGER ledger_derived BEFORE INSERT OR UPDATE OR DELETE ON public.billing_ledger_balances
    FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();

-- +goose StatementBegin
CREATE FUNCTION public.billing_ledger_project() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Check the live binding only when posting; history survives profile retirement.
    IF NOT EXISTS (SELECT FROM public.billing_profiles p WHERE p.application_id=NEW.application_id
        AND p.merchant_id=NEW.merchant_id AND p.subject_type=NEW.subject_type AND p.subject_id=NEW.subject_id)
    OR NOT EXISTS (SELECT FROM public.domain_events e JOIN public.outbox o ON o.event_id=e.id
        WHERE e.id=NEW.event_id AND e.application_id=NEW.application_id AND e.event_type='billing.ledger.posted'
        AND e.data->>'entry_id'=NEW.id::text) THEN
        RAISE EXCEPTION 'ledger posting requires a bound profile and event' USING ERRCODE='23514';
    END IF;
    IF NEW.original_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM public.billing_ledger_entries e WHERE e.id=NEW.original_id AND e.id<>NEW.id
        AND (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.from_account,e.to_account,e.amount)
          = (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit,NEW.to_account,NEW.from_account,NEW.amount)
        AND e.order_id IS NOT DISTINCT FROM NEW.order_id AND e.attempt_id IS NOT DISTINCT FROM NEW.attempt_id
        AND (NEW.kind='reversal' OR (NEW.kind='original_payment_refund' AND e.kind='payment')
          OR (NEW.kind='postpaid_waiver' AND e.kind='charge'))
    ) THEN
        RAISE EXCEPTION 'invalid ledger compensation' USING ERRCODE='23514';
    END IF;
    INSERT INTO public.billing_ledger_balances AS b
        (application_id,merchant_id,subject_type,subject_id,unit,account,balance)
    SELECT NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit,leg.account,leg.delta
    FROM (VALUES (NEW.from_account,-NEW.amount),(NEW.to_account,NEW.amount)) leg(account,delta)
    ORDER BY leg.account
    ON CONFLICT (application_id,merchant_id,subject_type,subject_id,unit,account)
    DO UPDATE SET balance=b.balance+EXCLUDED.balance;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER ledger_projection AFTER INSERT ON public.billing_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_project();

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
VALUES(gen_random_uuid(),NULL,'billing.ledger.posted','A balanced billing entry was recorded.','1.0','platform93','active',
'ledger/01900000-0000-7000-8000-000000000004',
'{"type":"object","required":["entry_id"],"properties":{"entry_id":{"type":"string","format":"uuid"}},"additionalProperties":false}'::jsonb,
'{"entry_id":"01900000-0000-7000-8000-000000000004"}'::jsonb,1);

-- +goose Down
DROP INDEX public.billing_ledger_outbox_event;
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND name='billing.ledger.posted' AND source='platform93';
DROP TABLE public.billing_ledger_balances, public.billing_ledger_entries;
DROP FUNCTION public.billing_ledger_project(), public.billing_ledger_guard();
