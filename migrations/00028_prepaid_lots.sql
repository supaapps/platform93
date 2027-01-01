-- +goose Up
-- The ledger unit is namespaced so a service named EUR cannot spend money.
CREATE TABLE public.billing_prepaid_units (
    application_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    denomination text NOT NULL CHECK (denomination IN ('currency','service')),
    name text NOT NULL,
    precision_digits smallint NOT NULL CHECK (precision_digits BETWEEN 0 AND 18),
    unit text GENERATED ALWAYS AS
        ((CASE denomination WHEN 'currency' THEN 'MONEY_' ELSE 'UNIT_' END) || name) STORED,
    CHECK ((denomination='currency' AND precision_digits<=6 AND name ~ '^[A-Z]{3}$')
        OR (denomination='service' AND name ~ '^[A-Z][A-Z0-9_]{0,26}$')),
    FOREIGN KEY (application_id,merchant_id) REFERENCES public.billing_merchants(application_id,id),
    PRIMARY KEY (application_id,merchant_id,unit)
);

CREATE TABLE public.billing_prepaid_accounts (
    application_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('user','workspace')),
    subject_id uuid NOT NULL,
    unit text NOT NULL,
    FOREIGN KEY (application_id,merchant_id,unit)
        REFERENCES public.billing_prepaid_units(application_id,merchant_id,unit),
    PRIMARY KEY (application_id,merchant_id,subject_type,subject_id,unit)
);

-- A lot is one immutable credit, not a second mutable balance.
ALTER TABLE public.billing_ledger_entries
    DROP CONSTRAINT billing_ledger_entries_kind_check,
    ADD CONSTRAINT billing_ledger_entries_kind_check CHECK
        (kind IN ('reservation','charge','payment','original_payment_refund','postpaid_waiver','reversal','prepaid_credit')),
    ADD COLUMN prepaid_expires_at timestamptz,
    ADD CONSTRAINT prepaid_expiry CHECK (prepaid_expires_at IS NULL OR
        (kind='prepaid_credit' AND from_account='promotional' AND isfinite(prepaid_expires_at)
            AND prepaid_expires_at>created_at));

CREATE TABLE public.billing_prepaid_allocations (
    application_id uuid NOT NULL,
    entry_id uuid NOT NULL REFERENCES public.billing_ledger_entries(id),
    lot_id uuid NOT NULL REFERENCES public.billing_ledger_entries(id),
    -- ApplyHold inserts the hold after its journal entry in the same transaction.
    hold_id uuid REFERENCES public.billing_holds(entry_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK (hold_id IS NULL OR hold_id=entry_id),
    position integer NOT NULL CHECK (position>0),
    amount bigint NOT NULL CHECK (amount>0),
    PRIMARY KEY (entry_id,lot_id),
    UNIQUE (entry_id,position)
);
CREATE INDEX prepaid_lot_usage ON public.billing_prepaid_allocations(lot_id);
CREATE INDEX prepaid_lot_partition ON public.billing_ledger_entries
    (application_id,merchant_id,subject_type,subject_id,unit) WHERE kind='prepaid_credit';

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_prepaid_units','billing_prepaid_accounts','billing_prepaid_allocations'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
        EXECUTE format('CREATE TRIGGER prepaid_immutable BEFORE UPDATE OR DELETE ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.prepaid_open_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM public.billing_profiles WHERE application_id=NEW.application_id AND merchant_id=NEW.merchant_id
        AND subject_type=NEW.subject_type AND subject_id=NEW.subject_id FOR UPDATE;
    IF NOT FOUND OR EXISTS (SELECT FROM public.billing_ledger_entries e
        WHERE (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)=
        (NEW.application_id,NEW.merchant_id,NEW.subject_type,NEW.subject_id,NEW.unit)) THEN
        RAISE EXCEPTION 'a new prepaid account requires an empty, seller-bound partition' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER prepaid_open BEFORE INSERT ON public.billing_prepaid_accounts
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_open_guard();

-- A hold reversal restores exactly its original allocations. Charges remain
-- spent. Evaluate expiry at one instant after obtaining the profile lock.
-- +goose StatementBegin
CREATE FUNCTION public.prepaid_available(app uuid,seller uuid,subject text,owner_id uuid,asset text,instant timestamptz)
RETURNS TABLE(lot_id uuid,source text,expires_at timestamptz,created_at timestamptz,available bigint)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT e.id,e.from_account,e.prepaid_expires_at,e.created_at,
           e.amount-COALESCE((SELECT sum(a.amount)::bigint FROM public.billing_prepaid_allocations a
                 WHERE a.application_id=app AND a.lot_id=e.id AND NOT EXISTS
                   (SELECT FROM public.billing_ledger_entries r WHERE r.original_id=a.entry_id)),0)
    FROM public.billing_ledger_entries e
    WHERE (e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit)=(app,seller,subject,owner_id,asset)
      AND e.kind='prepaid_credit' AND (e.prepaid_expires_at IS NULL OR e.prepaid_expires_at>instant)
    ORDER BY CASE e.from_account WHEN 'promotional' THEN 1 WHEN 'purchased' THEN 2 ELSE 3 END,
             e.prepaid_expires_at NULLS LAST,e.created_at,e.id
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.prepaid_allocate() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER prepaid_allocate AFTER INSERT ON public.billing_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_allocate();

-- +goose StatementBegin
CREATE FUNCTION public.prepaid_hold_deadline() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM public.billing_prepaid_allocations a
        JOIN public.billing_ledger_entries l ON l.id=a.lot_id
        WHERE a.entry_id=NEW.entry_id AND l.prepaid_expires_at<NEW.expires_at) THEN
        RAISE EXCEPTION 'reservation outlives prepaid lot' USING ERRCODE='P9302';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER prepaid_hold_deadline AFTER INSERT ON public.billing_holds
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_hold_deadline();

-- +goose StatementBegin
CREATE FUNCTION public.prepaid_derived() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF pg_trigger_depth()<>2 THEN
        RAISE EXCEPTION 'allocations are derived from the ledger' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER prepaid_derived BEFORE INSERT ON public.billing_prepaid_allocations
    FOR EACH ROW EXECUTE FUNCTION public.prepaid_derived();

-- +goose Down
-- Do not discard lot history or make expired promotional value spendable.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_prepaid_accounts) THEN
        RAISE EXCEPTION 'cannot downgrade configured prepaid accounts';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER prepaid_hold_deadline ON public.billing_holds;
DROP TRIGGER prepaid_allocate ON public.billing_ledger_entries;
DROP TABLE public.billing_prepaid_allocations,public.billing_prepaid_accounts,public.billing_prepaid_units;
DROP FUNCTION public.prepaid_allocate(),public.prepaid_open_guard(),public.prepaid_hold_deadline(),
    public.prepaid_derived(),public.prepaid_available(uuid,uuid,text,uuid,text,timestamptz);
DROP INDEX public.prepaid_lot_partition;
ALTER TABLE public.billing_ledger_entries
    DROP CONSTRAINT prepaid_expiry, DROP COLUMN prepaid_expires_at,
    DROP CONSTRAINT billing_ledger_entries_kind_check,
    ADD CONSTRAINT billing_ledger_entries_kind_check CHECK
        (kind IN ('reservation','charge','payment','original_payment_refund','postpaid_waiver','reversal'));
