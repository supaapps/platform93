-- +goose Up
-- Internal reclassification, not another charge or payment.
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT billing_ledger_entries_kind_check,
    ADD CONSTRAINT billing_ledger_entries_kind_check CHECK (
        kind IN ('reservation','charge','payment','original_payment_refund','postpaid_waiver','reversal','prepaid_credit')
        OR (kind='invoice_transfer' AND order_id IS NOT NULL AND
            (from_account,to_account) IN (('postpaid_receivable','postpaid_invoiced'),
                                         ('postpaid_invoiced','postpaid_receivable'))));

CREATE TABLE public.billing_external_invoices (
    application_id uuid NOT NULL,
    id uuid NOT NULL,
    run_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    source text NOT NULL,
    external_key bytea NOT NULL,
    number_key bytea NOT NULL,
    request_hash bytea NOT NULL,
    kind text NOT NULL CHECK (kind IN ('invoice','credit_note')),
    corrects_id uuid,
    status text NOT NULL CHECK (status IN ('matched','review')),
    imported_by uuid NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    metadata_ciphertext text,
    original_ciphertext text,
    PRIMARY KEY (application_id,id),
    FOREIGN KEY (application_id,run_id) REFERENCES public.billing_runs(application_id,id),
    FOREIGN KEY (application_id,corrects_id) REFERENCES public.billing_external_invoices(application_id,id),
    CHECK (kind='invoice' OR corrects_id IS NOT NULL),
    CHECK (corrects_id IS DISTINCT FROM id),
    CHECK ((metadata_ciphertext IS NULL)=(original_ciphertext IS NULL)),
    UNIQUE (application_id,merchant_id,source,external_key),
    UNIQUE (application_id,merchant_id,source,kind,number_key)
);
CREATE INDEX external_invoice_profile ON public.billing_external_invoices(application_id,profile_id);

-- Only fully reconciled documents claim lines. A correction run has its own
-- entry ID and points back to the same order line.
CREATE TABLE public.billing_invoice_allocations (
    application_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    order_id uuid NOT NULL,
    order_line_id uuid NOT NULL,
    amount_minor bigint NOT NULL CHECK (amount_minor<>0),
    transfer_id uuid,
    PRIMARY KEY (application_id,entry_id,order_line_id),
    UNIQUE (application_id,transfer_id),
    FOREIGN KEY (application_id,invoice_id) REFERENCES public.billing_external_invoices(application_id,id),
    FOREIGN KEY (application_id,entry_id) REFERENCES public.billing_run_entries(application_id,entry_id),
    FOREIGN KEY (application_id,transfer_id) REFERENCES public.billing_ledger_entries(application_id,id),
    CHECK ((amount_minor>0)=(transfer_id IS NOT NULL))
);

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_external_invoices','billing_invoice_allocations'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

CREATE TRIGGER invoice_line_guard BEFORE UPDATE OR DELETE ON public.billing_invoice_allocations
    FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();

-- +goose StatementBegin
CREATE FUNCTION public.guard_external_invoice() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND NEW.metadata_ciphertext IS NULL AND NEW.original_ciphertext IS NULL
       AND to_jsonb(NEW)-ARRAY['metadata_ciphertext','original_ciphertext']=to_jsonb(OLD)-ARRAY['metadata_ciphertext','original_ciphertext']
       AND NOT EXISTS (SELECT FROM public.billing_profiles WHERE application_id=OLD.application_id AND id=OLD.profile_id)
    THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'external invoices are immutable' USING ERRCODE='23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER external_invoice_guard BEFORE UPDATE OR DELETE ON public.billing_external_invoices
    FOR EACH ROW EXECUTE FUNCTION public.guard_external_invoice();

-- +goose StatementBegin
CREATE FUNCTION public.redact_external_invoices() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.billing_external_invoices SET metadata_ciphertext=NULL,original_ciphertext=NULL
    WHERE application_id=OLD.application_id AND profile_id=OLD.id;
    RETURN OLD;
END $$;
-- +goose StatementEnd
CREATE TRIGGER redact_external_invoices AFTER DELETE ON public.billing_profiles
    FOR EACH ROW EXECUTE FUNCTION public.redact_external_invoices();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_external_invoices) THEN
        RAISE EXCEPTION 'cannot discard external invoice allocations';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER redact_external_invoices ON public.billing_profiles;
DROP TABLE public.billing_invoice_allocations,public.billing_external_invoices;
DROP FUNCTION public.redact_external_invoices(),public.guard_external_invoice();
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT billing_ledger_entries_kind_check,
    ADD CONSTRAINT billing_ledger_entries_kind_check CHECK
        (kind IN ('reservation','charge','payment','original_payment_refund','postpaid_waiver','reversal','prepaid_credit'));
