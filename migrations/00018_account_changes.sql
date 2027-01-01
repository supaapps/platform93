-- +goose Up
CREATE TABLE public.account_changes (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES public.applications(id),
    user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    user_version bigint NOT NULL,
    action text NOT NULL CHECK (action IN ('email','password','mfa_removal','unlink','recovery')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','cancelled','applied')),
    request_digest bytea NOT NULL,
    evidence_ciphertext text,
    cancel_digest bytea,
    alert_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    apply_after timestamptz NOT NULL,
    delay_seconds integer NOT NULL CHECK (delay_seconds>0),
    completed_at timestamptz,
    CHECK (apply_after > created_at),
    CHECK ((status='pending' AND evidence_ciphertext IS NOT NULL AND cancel_digest IS NOT NULL AND completed_at IS NULL)
        OR (status<>'pending' AND evidence_ciphertext IS NULL AND cancel_digest IS NULL AND completed_at IS NOT NULL))
);
CREATE UNIQUE INDEX account_changes_active ON public.account_changes(application_id,user_id,action) WHERE status='pending';
CREATE INDEX account_changes_due ON public.account_changes(apply_after,id) WHERE status='pending';
ALTER TABLE public.account_changes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.account_changes USING (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.account_changes
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

INSERT INTO public.event_type_definitions(id,application_id,name,description,schema_version,source,status,example_subject,data_schema,example_data,version)
SELECT gen_random_uuid(),NULL,'account.change.'||state,'Account change '||state||'.','1.0','platform93','active',
'user/01900000-0000-7000-8000-000000000004',
'{"type":"object","additionalProperties":false,"required":["user_id","change_id","action"],"properties":{"user_id":{"type":"string","format":"uuid"},"change_id":{"type":"string","format":"uuid"},"action":{"enum":["email","password","mfa_removal","unlink","recovery"]}}}'::jsonb,
'{"user_id":"01900000-0000-7000-8000-000000000004","change_id":"01900000-0000-7000-8000-000000000005","action":"email"}'::jsonb,1
FROM (VALUES ('pending'),('cancelled'),('applied')) AS states(state);

-- +goose Down
DELETE FROM public.event_type_definitions WHERE application_id IS NULL AND name IN
('account.change.pending','account.change.cancelled','account.change.applied') AND schema_version='1.0' AND source='platform93';
DROP TABLE public.account_changes;
