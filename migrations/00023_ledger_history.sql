-- +goose Up
CREATE INDEX billing_ledger_history ON public.billing_ledger_entries
    (application_id, merchant_id, subject_type, subject_id, created_at DESC, id DESC);

-- +goose Down
DROP INDEX public.billing_ledger_history;
