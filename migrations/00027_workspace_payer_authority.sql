-- +goose Up
-- Existing workspace RLS applies. Neither value is writable through metadata.
ALTER TABLE public.workspaces
    ADD COLUMN payer_generation bigint NOT NULL DEFAULT 1 CHECK (payer_generation > 0),
    ADD COLUMN billing_review_required boolean NOT NULL DEFAULT false;

-- Even a transfer back to the original owner must not revive old consent.
-- +goose StatementBegin
CREATE FUNCTION public.guard_workspace_payer_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id AND
       (OLD.billing_review_required OR NEW.billing_review_required) THEN
        RAISE EXCEPTION 'Workspace billing review required' USING ERRCODE='23514';
    END IF;
    IF NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id OR
       (NEW.billing_review_required AND NOT OLD.billing_review_required) THEN
        NEW.payer_generation := OLD.payer_generation + 1;
    ELSE
        NEW.payer_generation := OLD.payer_generation;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER workspace_payer_generation
    BEFORE UPDATE OF owner_user_id,payer_generation,billing_review_required ON public.workspaces
    FOR EACH ROW EXECUTE FUNCTION public.guard_workspace_payer_generation();

-- Do not allow moving an existing legal account to or from a workspace.
-- +goose StatementBegin
CREATE FUNCTION public.guard_workspace_billing_subject() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.subject_type='workspace' OR NEW.subject_type='workspace') AND
       (OLD.application_id,OLD.subject_type,OLD.subject_id,OLD.id) IS DISTINCT FROM
       (NEW.application_id,NEW.subject_type,NEW.subject_id,NEW.id) THEN
        RAISE EXCEPTION 'Workspace billing account cannot be reassigned' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER workspace_billing_subject BEFORE UPDATE OF application_id,subject_type,subject_id,id
    ON public.billing_profiles FOR EACH ROW EXECUTE FUNCTION public.guard_workspace_billing_subject();
CREATE TRIGGER workspace_billing_subject BEFORE UPDATE OF application_id,subject_type,subject_id,id
    ON public.billing_customers FOR EACH ROW EXECUTE FUNCTION public.guard_workspace_billing_subject();

-- +goose Down
DROP TRIGGER workspace_billing_subject ON public.billing_customers;
DROP TRIGGER workspace_billing_subject ON public.billing_profiles;
DROP FUNCTION public.guard_workspace_billing_subject();
DROP TRIGGER workspace_payer_generation ON public.workspaces;
DROP FUNCTION public.guard_workspace_payer_generation();
ALTER TABLE public.workspaces DROP COLUMN billing_review_required, DROP COLUMN payer_generation;
