-- +goose Up
-- Gross document amounts are not necessarily the amounts that entered
-- exposure. Keep both; the encrypted original remains authoritative.
CREATE TABLE public.billing_settlement_lines (
    application_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    order_line_id uuid NOT NULL,
    gross_minor bigint NOT NULL CHECK (gross_minor>0),
    due_on date,
    PRIMARY KEY (application_id,invoice_id,order_line_id),
    FOREIGN KEY (application_id,invoice_id) REFERENCES public.billing_external_invoices(application_id,id)
);

CREATE TABLE public.billing_settlements (
    application_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    source text NOT NULL,
    reference_key bytea NOT NULL,
    request_hash bytea NOT NULL,
    evidence_ciphertext text NOT NULL,
    actor_type text NOT NULL CHECK (actor_type IN ('control_user','client')),
    actor_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('payment','waiver','credit','reversal')),
    amount_minor bigint NOT NULL CHECK (amount_minor>0),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    ledger_id uuid,
    reverses_id uuid,
    waiver_id uuid,
    credit_note_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id,id),
    UNIQUE (application_id,invoice_id,id),
    UNIQUE (application_id,merchant_id,source,reference_key),
    UNIQUE (application_id,ledger_id),
    UNIQUE (application_id,reverses_id),
    UNIQUE (application_id,waiver_id),
    UNIQUE (application_id,credit_note_id),
    FOREIGN KEY (application_id,invoice_id) REFERENCES public.billing_external_invoices(application_id,id),
    FOREIGN KEY (application_id,credit_note_id) REFERENCES public.billing_external_invoices(application_id,id),
    FOREIGN KEY (application_id,ledger_id) REFERENCES public.billing_ledger_entries(application_id,id),
    FOREIGN KEY (application_id,invoice_id,reverses_id) REFERENCES public.billing_settlements(application_id,invoice_id,id),
    FOREIGN KEY (application_id,invoice_id,waiver_id) REFERENCES public.billing_settlements(application_id,invoice_id,id),
    CHECK ((kind='reversal')=(reverses_id IS NOT NULL)),
    CHECK ((kind='credit')=(credit_note_id IS NOT NULL)),
    CHECK (waiver_id IS NULL OR (kind='credit' AND ledger_id IS NULL)),
    CHECK (kind<>'waiver' OR actor_type='control_user')
);
CREATE TABLE public.billing_settlement_parts (
    application_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    settlement_id uuid NOT NULL,
    order_line_id uuid NOT NULL,
    amount_minor bigint NOT NULL CHECK (amount_minor>0),
    exposure_minor bigint NOT NULL CHECK (exposure_minor>=0 AND exposure_minor<=amount_minor),
    PRIMARY KEY (application_id,invoice_id,order_line_id,settlement_id),
    FOREIGN KEY (application_id,invoice_id,settlement_id) REFERENCES public.billing_settlements(application_id,invoice_id,id),
    FOREIGN KEY (application_id,invoice_id,order_line_id) REFERENCES public.billing_settlement_lines(application_id,invoice_id,order_line_id)
);

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_settlement_lines','billing_settlements','billing_settlement_parts'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
        EXECUTE format('CREATE TRIGGER immutable_settlement BEFORE UPDATE OR DELETE ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

-- Partial invoice compensations link through the settlement journal instead
-- of reversing the entire original charge. Require the link at commit.
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT ledger_compensation_link,
    ADD CONSTRAINT ledger_compensation_link CHECK (
      ((original_id IS NOT NULL) = (kind IN ('postpaid_waiver','reversal')
          OR (kind='original_payment_refund' AND return_id IS NULL))
       AND (return_id IS NULL OR kind IN ('original_payment_refund','reversal')))
      OR (original_id IS NULL AND return_id IS NULL AND from_account='postpaid_invoiced' AND
         ((kind='postpaid_waiver' AND to_account='invoice_waived') OR
          (kind='reversal' AND to_account='invoice_credited'))));

-- +goose StatementBegin
CREATE FUNCTION public.require_invoice_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.original_id IS NOT NULL THEN
        IF EXISTS (SELECT FROM public.billing_settlements orig WHERE orig.application_id=NEW.application_id
            AND orig.ledger_id=NEW.original_id AND NOT EXISTS (
              SELECT FROM public.billing_settlements rev WHERE rev.application_id=orig.application_id
                AND rev.reverses_id=orig.id AND rev.ledger_id=NEW.id)) THEN
            RAISE EXCEPTION 'missing settlement reversal' USING ERRCODE='23514';
        END IF;
    ELSIF NOT EXISTS (SELECT FROM public.billing_settlements s WHERE s.application_id=NEW.application_id AND s.ledger_id=NEW.id
       AND s.kind=CASE NEW.kind WHEN 'postpaid_waiver' THEN 'waiver' WHEN 'payment' THEN 'payment' ELSE 'credit' END) THEN
        RAISE EXCEPTION 'missing settlement' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER settlement_required AFTER INSERT ON public.billing_ledger_entries
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.original_id IS NOT NULL OR
        NEW.kind IN ('postpaid_waiver','reversal') OR (NEW.from_account='postpaid_invoiced' AND NEW.to_account='invoice_settled'))
    EXECUTE FUNCTION public.require_invoice_settlement();

-- Follow service corrections only to the next exported correction: a later
-- restored service belongs to a different run. Do not count its note again.
CREATE VIEW public.invoice_line_outstanding WITH (security_invoker=true) AS
WITH RECURSIVE chain AS (
 SELECT a.application_id,a.invoice_id,a.order_line_id,a.entry_id,a.amount_minor,true AS positive,
        false AS exported,'charge'::text AS kind
 FROM public.billing_invoice_allocations a WHERE a.amount_minor>0
 UNION ALL
 SELECT c.application_id,c.invoice_id,c.order_line_id,e.id,c.amount_minor,NOT c.positive,
        r.entry_id IS NOT NULL,e.kind
 FROM chain c JOIN public.billing_ledger_entries e ON e.application_id=c.application_id AND e.original_id=c.entry_id
 LEFT JOIN public.billing_run_entries r ON r.application_id=e.application_id AND r.entry_id=e.id
 WHERE NOT c.exported
), parts AS (
 SELECT p.application_id,p.invoice_id,p.order_line_id,
    sum(p.amount_minor) FILTER (WHERE s.kind='payment') AS paid,
    sum(p.amount_minor) FILTER (WHERE s.kind='waiver') AS waived,
    sum(p.amount_minor) FILTER (WHERE s.kind='credit') AS credited,
    sum(p.exposure_minor) AS released
 FROM public.billing_settlement_parts p JOIN public.billing_settlements s
   ON s.application_id=p.application_id AND s.id=p.settlement_id
 WHERE NOT EXISTS (SELECT FROM public.billing_settlements x WHERE x.application_id=s.application_id AND x.reverses_id=s.id)
 GROUP BY 1,2,3
)
SELECT c.application_id,c.invoice_id,c.order_line_id,l.due_on,l.gross_minor,
 (CASE WHEN c.positive THEN c.amount_minor-coalesce(p.released,0) ELSE 0 END)::bigint AS exposure_minor,
 coalesce(p.paid,0)::bigint AS paid_minor,
 (coalesce(p.waived,0)+CASE WHEN NOT c.positive AND c.kind='postpaid_waiver' THEN l.gross_minor ELSE 0 END)::bigint AS waived_minor,
 (coalesce(p.credited,0)+CASE WHEN NOT c.positive AND c.kind<>'postpaid_waiver' THEN l.gross_minor ELSE 0 END)::bigint AS credited_minor
FROM chain c JOIN public.billing_settlement_lines l USING(application_id,invoice_id,order_line_id)
LEFT JOIN parts p USING(application_id,invoice_id,order_line_id)
WHERE c.exported OR NOT EXISTS (SELECT FROM public.billing_ledger_entries e WHERE e.application_id=c.application_id AND e.original_id=c.entry_id);

CREATE VIEW public.invoice_settlement_status WITH (security_invoker=true) AS
WITH totals AS (
 SELECT i.application_id,i.id AS invoice_id,i.status AS imported,min(l.due_on) AS due_on,
 coalesce(sum(l.gross_minor-l.paid_minor-l.waived_minor-l.credited_minor),0)::bigint AS open_minor,
 coalesce(sum(l.paid_minor),0)::bigint AS paid_minor,
 coalesce(sum(l.credited_minor),0)::bigint AS credited_minor,
 coalesce(sum(l.waived_minor),0)::bigint AS waived_minor
 FROM public.billing_external_invoices i LEFT JOIN public.invoice_line_outstanding l
 ON l.application_id=i.application_id AND l.invoice_id=i.id
 WHERE i.kind='invoice' GROUP BY i.application_id,i.id
)
SELECT application_id,invoice_id,CASE
 WHEN imported='review' OR open_minor<0 OR open_minor+paid_minor+credited_minor+waived_minor=0 THEN 'review'
 WHEN open_minor=0 AND waived_minor>0 THEN 'waived'
 WHEN open_minor=0 AND credited_minor>0 THEN 'credited'
 WHEN open_minor=0 THEN 'paid'
 WHEN due_on<(now() AT TIME ZONE 'UTC')::date THEN 'overdue'
 WHEN paid_minor>0 THEN 'partially_paid'
 ELSE 'open' END AS status,open_minor,paid_minor,credited_minor,waived_minor FROM totals;

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
VALUES(gen_random_uuid(),NULL,'billing.invoice.status_changed','Invoice settlement status updated.','1.0','platform93','active',
'invoices/01900000-0000-7000-8000-000000000004',
'{"type":"object","required":["invoice_id","status"],"properties":{"invoice_id":{"type":"string","format":"uuid"},"status":{"type":"string","enum":["open","partially_paid","paid","overdue","credited","waived","review"]}},"additionalProperties":false}'::jsonb,
'{"invoice_id":"01900000-0000-7000-8000-000000000004","status":"partially_paid"}'::jsonb,1);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM public.billing_settlements) THEN RAISE EXCEPTION 'cannot discard settlement journal'; END IF;
END $$;
-- +goose StatementEnd
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND name='billing.invoice.status_changed' AND source='platform93';
DROP VIEW public.invoice_settlement_status,public.invoice_line_outstanding;
DROP TRIGGER settlement_required ON public.billing_ledger_entries;
DROP FUNCTION public.require_invoice_settlement();
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT ledger_compensation_link,
    ADD CONSTRAINT ledger_compensation_link CHECK (
        (original_id IS NOT NULL) = (kind IN ('postpaid_waiver','reversal')
            OR (kind='original_payment_refund' AND return_id IS NULL))
        AND (return_id IS NULL OR kind IN ('original_payment_refund','reversal')));
DROP TABLE public.billing_settlement_parts,public.billing_settlements,public.billing_settlement_lines;
