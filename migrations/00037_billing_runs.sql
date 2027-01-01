-- +goose Up
CREATE TABLE public.billing_runs (
    application_id uuid NOT NULL REFERENCES public.applications(id),
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    merchant_id uuid NOT NULL,
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    timezone text NOT NULL,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    json_ciphertext text,
    csv_ciphertext text,
    CHECK ((json_ciphertext IS NULL) = (csv_ciphertext IS NULL)),
    PRIMARY KEY (application_id,id),
    FOREIGN KEY (application_id,merchant_id) REFERENCES public.billing_merchants(application_id,id)
);
CREATE INDEX billing_runs_profile ON public.billing_runs(application_id,profile_id);

-- One entry allocates every line of that service atomically. A correction
-- has its own entry; never release an allocation on profile erasure.
CREATE TABLE public.billing_run_entries (
    application_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    run_id uuid NOT NULL,
    PRIMARY KEY (application_id,entry_id),
    FOREIGN KEY (application_id,run_id) REFERENCES public.billing_runs(application_id,id)
);
ALTER TABLE public.billing_ledger_entries ADD UNIQUE(application_id,id);
ALTER TABLE public.billing_run_entries ADD FOREIGN KEY (application_id,entry_id)
    REFERENCES public.billing_ledger_entries(application_id,id);

-- +goose StatementBegin
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['billing_runs','billing_run_entries'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format($policy$CREATE POLICY tenant ON public.%I USING
            (public.p93_scope()='installation' OR public.p93_app(application_id))$policy$,t);
        EXECUTE format('CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant()',t);
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.guard_billing_run() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND NEW.json_ciphertext IS NULL AND NEW.csv_ciphertext IS NULL
       AND to_jsonb(NEW)-ARRAY['json_ciphertext','csv_ciphertext']=to_jsonb(OLD)-ARRAY['json_ciphertext','csv_ciphertext']
       AND NOT EXISTS (SELECT FROM public.billing_profiles WHERE application_id=OLD.application_id AND id=OLD.profile_id)
    THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'billing runs are immutable' USING ERRCODE='23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER run_guard BEFORE UPDATE OR DELETE ON public.billing_runs
    FOR EACH ROW EXECUTE FUNCTION public.guard_billing_run();
CREATE TRIGGER allocation_guard BEFORE UPDATE OR DELETE ON public.billing_run_entries
    FOR EACH ROW EXECUTE FUNCTION public.billing_ledger_guard();

-- +goose StatementBegin
CREATE FUNCTION public.redact_billing_runs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.billing_runs SET json_ciphertext=NULL,csv_ciphertext=NULL
    WHERE application_id=OLD.application_id AND profile_id=OLD.id;
    RETURN OLD;
END $$;
-- +goose StatementEnd
CREATE TRIGGER redact_runs AFTER DELETE ON public.billing_profiles
    FOR EACH ROW EXECUTE FUNCTION public.redact_billing_runs();

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
VALUES(gen_random_uuid(),NULL,'billing.run.ready','A non-invoice report is available to billing administrators.','1.0','platform93','active',
'billing-runs/01900000-0000-7000-8000-000000000004',
'{"type":"object","required":["run_id"],"properties":{"run_id":{"type":"string","format":"uuid"}},"additionalProperties":false}'::jsonb,
'{"run_id":"01900000-0000-7000-8000-000000000004"}'::jsonb,1);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM public.billing_runs) THEN
        RAISE EXCEPTION 'cannot discard finalized allocations';
    END IF;
END $$;
-- +goose StatementEnd
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND name='billing.run.ready' AND source='platform93';
DROP TRIGGER redact_runs ON public.billing_profiles;
DROP TABLE public.billing_run_entries, public.billing_runs;
ALTER TABLE public.billing_ledger_entries DROP CONSTRAINT billing_ledger_entries_application_id_id_key;
DROP FUNCTION public.redact_billing_runs(), public.guard_billing_run();
