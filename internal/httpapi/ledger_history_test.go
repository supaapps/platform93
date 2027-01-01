package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

func TestLedgerHistoryRequiresBillingRead(t *testing.T) {
	app := uuid.NewString()
	r := requestWithRoute(t, http.MethodGet, "/", nil, map[string]string{"application_id": app},
		kernel.Actor{Type: "client", ID: uuid.NewString(), ApplicationID: app})
	w := httptest.NewRecorder()
	(&Server{}).ledgerHistory(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unprivileged machine client: %d", w.Code)
	}
}

func TestLedgerHistoryAccess(t *testing.T) {
	b := newBillingReviewFixture(t)
	merchant := uuid.New()
	b.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')", merchant, b.application)
	b.exec("INSERT INTO billing_profiles(application_id,subject_type,subject_id,merchant_id) VALUES($1,'user',$2,$3)", b.application, b.user, merchant)
	p := ledger.Partition{ApplicationID: uuid.MustParse(b.application), MerchantID: merchant, SubjectType: "user", SubjectID: uuid.MustParse(b.user), Unit: "USD"}
	cmd := ledger.Command{Partition: p, Kind: ledger.Payment, IdempotencyKey: "not-public", From: "clearing", To: "customer", Amount: 200,
		ActorType: "client", ActorID: b.client, Reason: "settled", ExternalReference: "processor-123", AttemptID: uuid.New()}
	book := ledger.Service{App: b.httpApp}
	ctx := database.Application(t.Context(), b.application)
	id, err := book.Post(ctx, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := book.Post(ctx, cmd); err != nil || retry != id {
		t.Fatal("retry failed", err)
	}
	token := b.machineToken()
	path := "/subjects/user/" + b.user + "/billing/ledger"
	scoped := path + "?merchant_id=" + merchant.String()
	b.profileCall("GET", scoped, b.accessToken(false), nil, 403)
	b.profileCall("GET", path, token, nil, 422)
	for _, bad := range []string{"limit=0", "limit=101", "limit=abc", "cursor=bad", "unit=usd", "kind=invalid", "attempt_id=bad", "external_reference="} {
		b.profileCall("GET", scoped+"&"+bad, token, nil, 422)
	}
	page := b.profileCall("GET", scoped+"&external_reference=processor-123&unit=USD&kind=payment&attempt_id="+cmd.AttemptID.String(), token, nil, 200)
	items := page["items"].([]any)
	if len(items) != 1 || page["next_cursor"] != nil {
		t.Fatal(page)
	}
	entry := items[0].(map[string]any)
	if entry["id"] != id.String() || entry["amount"] != "200" || entry["attempt_id"] != cmd.AttemptID.String() || entry["order_id"] != nil || entry["idempotency_key"] != nil {
		t.Fatal(entry)
	}
	for _, other := range []string{path + "?merchant_id=" + uuid.NewString(), "/subjects/workspace/" + b.workspace + "/billing/ledger?merchant_id=" + merchant.String()} {
		page = b.profileCall("GET", other, token, nil, 200)
		if len(page["items"].([]any)) != 0 || len(page["totals"].([]any)) != 0 {
			t.Fatal("scope leaked", page)
		}
	}
}
