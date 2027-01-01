package billingorder

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/kernel"
)

// Each paid line is a unique source. A recurring price buys one interval,
// not an automatically renewing subscription.
func (r Router) grant(ctx context.Context, tx pgx.Tx, p purchase, l billingsnapshot.Line) error {
	if l.Mode == "recurring" && (l.Interval == nil || l.IntervalCount == nil || *l.IntervalCount <= 0) && l.ServiceEnd == nil {
		return ErrOperation
	}
	id := kernel.NewID().String()
	tag, err := tx.Exec(ctx, `WITH period AS (SELECT coalesce($9::timestamptz,statement_timestamp()) AS starts)
 INSERT INTO entitlement_grants
 (id,application_id,subject_type,subject_id,product_id,price_id,source_type,source_id,feature_values,configuration,starts_at,expires_at,external_reference)
 SELECT $1,p.application_id,$3,$4,p.product_id,p.id,'system',$7,
 coalesce((SELECT jsonb_object_agg(f.key,coalesce(to_jsonb(pf.boolean_value),to_jsonb(pf.quantity_value),pf.free_form_value))
 FROM price_features pf JOIN features f ON f.id=pf.feature_id AND f.application_id=p.application_id
 WHERE pf.price_id=p.id),'{}'),p.entitlement_config,starts,
 least($10::timestamptz, starts + $11::bigint * interval '1 second',
 starts + $12::int * CASE $13::text WHEN 'day' THEN interval '1 day' WHEN 'week' THEN interval '1 week'
 WHEN 'month' THEN interval '1 month' WHEN 'year' THEN interval '1 year' END),$8
 FROM prices p CROSS JOIN period WHERE p.application_id=$2 AND p.product_id=$5 AND p.id=$6`,
		id, p.ApplicationID, p.SubjectType, p.SubjectID, l.ProductID, l.PriceID, l.ID, l.Reference, l.ServiceStart, l.ServiceEnd, l.ValiditySeconds, l.IntervalCount, l.Interval)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	actor := map[string]any{"type": "system"}
	data := map[string]any{"grant_id": id, "subject_type": p.SubjectType, "subject_id": p.SubjectID.String(), "external_reference": l.Reference}
	_, err = r.Book.App.Emit(ctx, tx, &p.ApplicationID, "entitlement.granted", "entitlement/"+id, actor,
		map[string]any{"grant_id": id, "subject_type": p.SubjectType, "subject_id": p.SubjectID.String(), "external_reference": l.Reference, "reason": "postpaid", "status": "active"})
	if err != nil {
		return err
	}
	_, err = r.Book.App.Emit(ctx, tx, &p.ApplicationID, "entitlement.effective_changed", p.SubjectType+"/"+p.SubjectID.String(), actor, data)
	return err
}
