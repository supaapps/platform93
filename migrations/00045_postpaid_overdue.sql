-- +goose Up
-- Due dates are inclusive UTC calendar dates. Neither job execution nor
-- payment/reversal timestamps participate in the cutoff.
CREATE VIEW public.postpaid_overdue_lines WITH (security_invoker=true) AS
SELECT i.application_id,i.id AS invoice_id,i.profile_id,i.merchant_id,r.currency,
       l.order_line_id,l.gross_minor-l.paid_minor-l.credited_minor-l.waived_minor AS open_minor,
       d.overdue_at,
       CASE WHEN p.suspension_enabled THEN d.overdue_at + p.grace_period_days * interval '24 hours' END AS grace_ends_at
FROM public.billing_external_invoices i
JOIN public.billing_runs r ON r.application_id=i.application_id AND r.id=i.run_id
JOIN public.invoice_line_outstanding l ON l.application_id=i.application_id AND l.invoice_id=i.id
LEFT JOIN public.billing_postpaid_policies p ON p.application_id=i.application_id
 AND p.profile_id=i.profile_id AND p.currency=r.currency
CROSS JOIN LATERAL (SELECT (l.due_on+1)::timestamp AT TIME ZONE 'UTC' AS overdue_at) d
WHERE i.kind='invoice' AND i.status='matched' AND d.overdue_at<=statement_timestamp()
 AND l.gross_minor>l.paid_minor+l.credited_minor+l.waived_minor;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.invoice_ready(app uuid, profile uuid, merchant uuid) RETURNS boolean
LANGUAGE sql VOLATILE AS $$
    SELECT EXISTS (
        SELECT FROM public.billing_invoice_readiness r JOIN public.billing_postpaid_policies p
          USING(application_id,profile_id,currency)
        WHERE r.application_id=app AND r.profile_id=profile AND r.merchant_id=merchant
          AND r.ready AND p.approved AND (NOT p.suspension_enabled OR r.oldest_unpaid_due_at IS NULL
          OR r.oldest_unpaid_due_at + p.grace_period_days * interval '24 hours' > clock_timestamp())
          AND NOT EXISTS (SELECT FROM public.postpaid_overdue_lines l
             WHERE l.application_id=app AND l.profile_id=profile AND l.merchant_id=merchant
             AND l.currency=r.currency AND l.grace_ends_at<=statement_timestamp()))
$$;
-- +goose StatementEnd

-- Preserve the raw grant journal. Only effective reads filter these IDs.
CREATE VIEW public.suspended_postpaid_grants WITH (security_invoker=true) AS
SELECT g.application_id,g.id FROM public.postpaid_overdue_lines l
JOIN public.billing_profiles b ON b.application_id=l.application_id AND b.id=l.profile_id AND b.merchant_id=l.merchant_id
JOIN public.entitlement_grants g ON g.application_id=b.application_id AND g.subject_type=b.subject_type
 AND g.subject_id=b.subject_id AND g.source_type='system' AND g.source_id=l.order_line_id
WHERE l.grace_ends_at<=statement_timestamp();

-- Delivery state only; never consulted for authorization.
CREATE TABLE public.billing_overdue_notices (
 application_id uuid NOT NULL,
 invoice_id uuid NOT NULL,
 reminded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 restricted boolean NOT NULL,
 PRIMARY KEY(application_id,invoice_id),
 FOREIGN KEY(application_id,invoice_id) REFERENCES public.billing_external_invoices(application_id,id)
);
ALTER TABLE public.billing_overdue_notices ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_overdue_notices USING
 (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_overdue_notices
 FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

CREATE VIEW public.pending_overdue_notices WITH (security_invoker=true) AS
WITH due AS (
 SELECT application_id,invoice_id,bool_or(grace_ends_at<=statement_timestamp()) AS restricted
 FROM public.postpaid_overdue_lines GROUP BY application_id,invoice_id
)
SELECT application_id,invoice_id,n.invoice_id IS NULL AS remind,coalesce(d.restricted,false) AS restricted
FROM due d FULL JOIN public.billing_overdue_notices n USING(application_id,invoice_id)
WHERE n.restricted IS DISTINCT FROM coalesce(d.restricted,false);

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
VALUES(gen_random_uuid(),NULL,'billing.invoice.overdue','Invoice reminder or overdue access transition.','1.0','platform93','active',
'invoices/01900000-0000-7000-8000-000000000004',
'{"type":"object","required":["invoice_id","stage"],"properties":{"invoice_id":{"type":"string","format":"uuid"},"stage":{"type":"string","enum":["reminder","restricted","restored"]}},"additionalProperties":false}'::jsonb,
'{"invoice_id":"01900000-0000-7000-8000-000000000004","stage":"reminder"}'::jsonb,1);

-- +goose Down
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND name='billing.invoice.overdue' AND source='platform93';
DROP VIEW public.pending_overdue_notices,public.suspended_postpaid_grants;
DROP TABLE public.billing_overdue_notices;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.invoice_ready(app uuid, profile uuid, merchant uuid) RETURNS boolean
LANGUAGE sql VOLATILE AS $$
    SELECT EXISTS (
        SELECT FROM public.billing_invoice_readiness r JOIN public.billing_postpaid_policies p
          USING(application_id,profile_id,currency)
        WHERE r.application_id=app AND r.profile_id=profile AND r.merchant_id=merchant
          AND r.ready AND p.approved AND (NOT p.suspension_enabled OR r.oldest_unpaid_due_at IS NULL
          OR r.oldest_unpaid_due_at + p.grace_period_days * interval '24 hours' > clock_timestamp()))
$$;
-- +goose StatementEnd
DROP VIEW public.postpaid_overdue_lines;
