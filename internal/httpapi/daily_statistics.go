package httpapi

import (
	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/kernel"
	"net/http"
)

func (s *Server) dailyStatistics(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	days := 28
	if q.Get("days") == "7" {
		days = 7
	} else if q.Has("days") && q.Get("days") != "28" {
		kernel.WriteProblem(w, r, 400, "invalid_range", "Choose 7 or 28 days.")
		return
	}
	var app, org *uuid.UUID
	for key, target := range map[string]**uuid.UUID{"application_id": &app, "organization_id": &org} {
		if q.Has(key) {
			id, err := uuid.Parse(q.Get(key))
			if err != nil || (q.Has("application_id") && q.Has("organization_id")) {
				kernel.WriteProblem(w, r, 400, "invalid_scope", "Specify one valid application or organization ID.")
				return
			}
			*target = &id
		}
	}
	var body []byte
	err := s.app.DB.QueryRow(r.Context(), dailyStatisticsSQL, actor(r).ID, app, org, days).Scan(&body)
	if err != nil {
		kernel.WriteProblem(w, r, 500, "statistics_unavailable", "Daily statistics unavailable.")
		return
	}
	if len(body) == 0 {
		kernel.WriteProblem(w, r, 403, "statistics_forbidden", "No access to this overview.")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

const dailyStatisticsSQL = `WITH bounds AS (
 SELECT (now() AT TIME ZONE 'UTC')::date AS today
), access AS (
 SELECT EXISTS(SELECT FROM installation_control_user_roles WHERE control_user_id=$1)
 OR EXISTS(SELECT FROM organization_memberships m WHERE m.control_user_id=$1 AND
 (m.organization_id=$3::uuid OR m.organization_id=(SELECT organization_id FROM applications WHERE id=$2::uuid))) AS allowed
), apps AS (
 SELECT a.id,a.name FROM applications a JOIN organizations o ON o.id=a.organization_id
 WHERE a.deleted_at IS NULL AND o.deleted_at IS NULL AND (SELECT allowed FROM access)
 AND ($2 IS NULL OR a.id=$2) AND ($3 IS NULL OR o.id=$3)
), counts AS (
 SELECT a.id application_id,a.name,b.today-i AS day,
 (SELECT count(*) FROM users u WHERE u.application_id=a.id
 AND u.created_at>=((b.today-i)::timestamp AT TIME ZONE 'UTC')
 AND u.created_at<((b.today-i+1)::timestamp AT TIME ZONE 'UTC')) signups,
 (SELECT count(*) FROM daily_user_activity d WHERE d.application_id=a.id AND d.day=b.today-i) active
 FROM apps a CROSS JOIN bounds b CROSS JOIN generate_series(0,$4::int-1) i
)
SELECT CASE WHEN allowed THEN json_build_object('tracking_started_at',(SELECT started_at FROM daily_activity_start),
'items',COALESCE((SELECT json_agg(c ORDER BY name,application_id,day) FROM counts c),'[]'::json)) END FROM access`
