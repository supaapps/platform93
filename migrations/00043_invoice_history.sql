-- +goose Up
-- Seek within one customer's non-erased history and check the immutable
-- allocations without scanning all invoices in the tenant.
CREATE INDEX billing_invoice_history ON public.billing_external_invoices(application_id,profile_id,id DESC)
    WHERE metadata_ciphertext IS NOT NULL;
CREATE INDEX billing_invoice_history_lines ON public.billing_invoice_allocations(application_id,invoice_id,entry_id);

-- +goose Down
DROP INDEX public.billing_invoice_history_lines;
DROP INDEX public.billing_invoice_history;
