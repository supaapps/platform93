-- +goose Up
-- The reservation entry is the immutable source of the partition, amount,
-- strategy (account pair), actor and order/attempt. Do not copy those fields.
CREATE TABLE public.billing_holds (
    entry_id uuid PRIMARY KEY REFERENCES public.billing_ledger_entries(id),
    application_id uuid NOT NULL REFERENCES public.applications(id),
    -- Ledger reversals need a live profile, history does not.
    active_profile_id uuid,
    FOREIGN KEY (application_id,active_profile_id) REFERENCES public.billing_profiles(application_id,id),
    ttl_ms bigint NOT NULL CHECK (ttl_ms > 0),
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'held' CHECK (status IN ('held','captured','released','expired')),
    captured bigint NOT NULL DEFAULT 0 CHECK (captured >= 0),
    closed_at timestamptz,
    CHECK ((status = 'held') = (closed_at IS NULL)),
    CHECK ((status = 'held') = (active_profile_id IS NOT NULL)),
    CHECK ((status = 'captured') = (captured > 0)),
    CHECK (status <> 'captured' OR closed_at < expires_at),
    CHECK (status <> 'expired' OR closed_at >= expires_at)
);
CREATE INDEX billing_holds_due ON public.billing_holds(expires_at,entry_id) WHERE status='held';
CREATE INDEX billing_holds_active_profile ON public.billing_holds(active_profile_id) WHERE active_profile_id IS NOT NULL;
ALTER TABLE public.billing_holds ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.billing_holds USING
    (public.p93_scope()='installation' OR public.p93_app(application_id));
CREATE TRIGGER immutable_tenant BEFORE UPDATE OF application_id ON public.billing_holds
    FOR EACH ROW EXECUTE FUNCTION public.p93_immutable_tenant();

-- +goose StatementBegin
CREATE FUNCTION public.billing_hold_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'cannot delete hold' USING ERRCODE='42501';
    END IF;
    IF TG_OP='INSERT' THEN
        SELECT p.id INTO NEW.active_profile_id FROM public.billing_ledger_entries e
        JOIN public.billing_profiles p ON p.application_id=e.application_id AND p.merchant_id=e.merchant_id
          AND p.subject_type=e.subject_type AND p.subject_id=e.subject_id
        WHERE e.application_id=NEW.application_id AND e.id=NEW.entry_id AND e.kind='reservation'
          AND (e.from_account,e.to_account) IN (('customer','reserved'),('postpaid_available','postpaid_reserved'));
        IF NEW.status<>'held' OR NOT FOUND THEN
            RAISE EXCEPTION 'invalid local reservation' USING ERRCODE='23514';
        END IF;
        NEW.expires_at := clock_timestamp() + NEW.ttl_ms * interval '1 millisecond';
    ELSIF OLD.status<>'held' OR NEW.status='held'
        OR (NEW.application_id,NEW.entry_id,NEW.ttl_ms,NEW.expires_at)
           IS DISTINCT FROM (OLD.application_id,OLD.entry_id,OLD.ttl_ms,OLD.expires_at)
        OR NEW.captured > (SELECT amount FROM public.billing_ledger_entries WHERE id=NEW.entry_id) THEN
        RAISE EXCEPTION 'invalid hold transition' USING ERRCODE='23514';
    ELSE
        NEW.active_profile_id := NULL;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER local_hold_transition BEFORE INSERT OR UPDATE OR DELETE ON public.billing_holds
    FOR EACH ROW EXECUTE FUNCTION public.billing_hold_guard();

-- Generic ledger reversals must not bypass settlement or re-open a released hold.
-- +goose StatementBegin
CREATE FUNCTION public.billing_hold_reversal_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM public.billing_holds WHERE entry_id=NEW.original_id AND status='held')
       OR EXISTS (SELECT FROM public.billing_ledger_entries r JOIN public.billing_holds h ON h.entry_id=r.original_id
                  WHERE r.id=NEW.original_id) THEN
        RAISE EXCEPTION 'managed reservation requires a terminal transition' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER managed_hold_reversal BEFORE INSERT ON public.billing_ledger_entries
    FOR EACH ROW WHEN (NEW.original_id IS NOT NULL) EXECUTE FUNCTION public.billing_hold_reversal_guard();

-- +goose Down
DROP TRIGGER managed_hold_reversal ON public.billing_ledger_entries;
DROP FUNCTION public.billing_hold_reversal_guard();
DROP TABLE public.billing_holds;
DROP FUNCTION public.billing_hold_guard();
