-- +goose Up
CREATE TABLE public.billing_snapshots (
    application_id uuid NOT NULL REFERENCES public.applications(id),
    id uuid NOT NULL,
    source_type text NOT NULL CHECK (btrim(source_type) <> ''),
    source_id uuid NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('user','workspace')),
    subject_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    seller jsonb NOT NULL,
    customer jsonb,
    currency text NOT NULL,
    total_minor bigint NOT NULL CHECK (total_minor >= 0),
    lines jsonb NOT NULL CHECK (jsonb_typeof(lines)='array' AND jsonb_array_length(lines)>0),
    external_reference text,
    corrects_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (application_id,id),
    UNIQUE (application_id,source_type,source_id),
    UNIQUE (application_id,subject_type,subject_id,id),
    CHECK (corrects_id <> id),
    FOREIGN KEY (application_id,subject_type,subject_id,corrects_id)
        REFERENCES public.billing_snapshots(application_id,subject_type,subject_id,id)
);
CREATE INDEX billing_snapshot_profile ON public.billing_snapshots(application_id,profile_id);
ALTER TABLE public.billing_snapshots ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_snapshots
    USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_snapshots
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.guard_billing_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='UPDATE' AND NEW.customer IS NULL AND OLD.customer IS NOT NULL
       AND to_jsonb(NEW)-'customer'=to_jsonb(OLD)-'customer'
       AND NOT EXISTS (SELECT FROM public.billing_profiles WHERE application_id=OLD.application_id AND id=OLD.profile_id)
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'billing snapshots are immutable' USING ERRCODE='23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER snapshot_guard BEFORE UPDATE OR DELETE ON public.billing_snapshots
    FOR EACH ROW EXECUTE FUNCTION public.guard_billing_snapshot();

-- +goose StatementBegin
CREATE FUNCTION public.redact_billing_snapshots() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.billing_snapshots SET customer=NULL
    WHERE application_id=OLD.application_id AND profile_id=OLD.id AND customer IS NOT NULL;
    RETURN OLD;
END $$;
-- +goose StatementEnd
CREATE TRIGGER redact_snapshots AFTER DELETE ON public.billing_profiles
    FOR EACH ROW EXECUTE FUNCTION public.redact_billing_snapshots();

-- +goose Down
DROP TRIGGER redact_snapshots ON public.billing_profiles;
DROP FUNCTION public.redact_billing_snapshots();
DROP TABLE public.billing_snapshots;
DROP FUNCTION public.guard_billing_snapshot();
