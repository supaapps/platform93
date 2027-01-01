package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/sdk/go/client"
)

func orderInput(b *billingReviewFixture) client.BillingOrderCreate {
	merchant := uuid.NewString()
	b.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Example')", merchant, b.application)
	b.exec(`INSERT INTO billing_profiles(application_id,subject_type,subject_id,merchant_id,tax_id) VALUES($1,'user',$2,$3,'private-tax')`, b.application, b.user, merchant)
	amount, exponent := int64(125), 2
	return client.BillingOrderCreate{MerchantID: merchant, SubjectType: "user", SubjectID: b.user, Currency: "EUR", TotalMinor: 1250,
		ExternalReference: "reference", Lines: []client.BillingOrderItem{
			{ProductID: b.product, PriceID: b.price, Quantity: 1, Unit: "seat"},
			{Description: "Support", Quantity: 2, Unit: "hour", TaxBehavior: "exclusive", UnitAmountMinor: &amount, CurrencyExponent: &exponent, InvoiceLineReference: "line-A"},
		}}
}

func TestBillingOrderControlAccess(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.customerAdmin("GET", "orders", nil, 200)
	for _, role := range []string{"member", "auditor"} {
		b.exec("UPDATE organization_memberships SET role=$1 WHERE control_user_id=$2", role, b.controlUser)
		b.customerAdmin("GET", "orders", nil, 403)
		b.customerAdmin("GET", "orders/"+uuid.NewString(), nil, 403)
		b.customerAdmin("POST", "orders", map[string]any{}, 403)
	}
}

func TestBillingOrderAPI(t *testing.T) {
	b := newBillingReviewFixture(t)
	input := orderInput(b)
	token := b.machineToken()
	server := httptest.NewServer(b.router)
	defer server.Close()
	api := client.Client{BaseURL: server.URL, ApplicationID: b.application, AccessToken: func(context.Context) (string, error) { return token, nil }}
	ctx := t.Context()
	const path = "/billing/orders"
	if w := b.jsonCall(path, input, b.accessToken(false), "user-denied"); w.Code != 403 {
		t.Fatalf("user pricing: %d", w.Code)
	}
	if w := b.jsonCall(path, input, token, ""); w.Code != 400 {
		t.Fatalf("missing key: %d", w.Code)
	}
	const key = "order-creation"
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			order, err := api.CreateBillingOrder(ctx, input, key)
			if err != nil {
				t.Error(err)
				return
			}
			ids <- order.ID
		}()
	}
	wg.Wait()
	close(ids)
	id := <-ids
	for other := range ids {
		if other != id {
			t.Fatal("duplicate order")
		}
	}
	if id == "" {
		t.Fatal("missing order")
	}
	b.exec("UPDATE products SET name='Changed' WHERE id=$1", b.product)
	order, err := api.GetBillingOrder(ctx, id)
	if err != nil || len(order.Lines) != 2 || order.Lines[0].ProductName != "Billing" || order.Lines[1].ProductID != "" ||
		order.Lines[1].InvoiceLineReference != "line-A" || order.Lines[1].ID == "" || order.Strategy != "direct" || order.TotalMinor != 1250 ||
		order.SettlementStatus != "pending" || order.FulfillmentStatus != "pending" || len(order.Attempts) != 0 {
		t.Fatalf("read order: %+v %v", order, err)
	}
	input.ExternalReference = "changed"
	if w := b.jsonCall(path, input, token, key); w.Code != 409 {
		t.Fatalf("conflict: %d", w.Code)
	}
	raw, _ := json.Marshal(input)
	req := httptest.NewRequest("POST", "/v1/control/applications/"+b.application+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+b.controlToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "admin-create")
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, req)
	if w.Code != 201 || bytes.Contains(w.Body.Bytes(), []byte("private-tax")) {
		t.Fatalf("admin create: %d", w.Code)
	}
	page, err := api.ListBillingOrders(ctx, "", 1)
	if err != nil || len(page.Items) != 1 || page.NextCursor == nil || page.Items[0].ID == id {
		t.Fatalf("first page: %+v %v", page, err)
	}
	page, err = api.ListBillingOrders(ctx, *page.NextCursor, 1)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != id || page.NextCursor != nil {
		t.Fatalf("second page: %+v %v", page, err)
	}
	if _, err = b.app.DB.Exec(ctx, "UPDATE billing_orders SET strategy='prepaid' WHERE id=$1", id); err == nil {
		t.Fatal("changed strategy")
	}
	if _, err = b.app.DB.Exec(ctx, "UPDATE billing_orders SET policy_snapshot='{}' WHERE id=$1", id); err == nil {
		t.Fatal("changed policy")
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		var n int
		if err = b.httpApp.DB.QueryRow(database.Application(ctx, uuid.NewString()), "SELECT count(*) FROM billing_orders").Scan(&n); err != nil || n != 0 {
			t.Fatal("cross-app read", n, err)
		}
	}
	input.Lines[0].UnitAmountMinor = input.Lines[1].UnitAmountMinor
	if w = b.jsonCall(path, input, token, "price-override"); w.Code != 422 {
		t.Fatal(w.Code)
	}
	input.Lines[0].UnitAmountMinor = nil
	input.TotalMinor++
	if w = b.jsonCall(path, input, token, "wrong-total"); w.Code != 422 {
		t.Fatal(w.Code)
	}
	input.TotalMinor--
	foreign := uuid.NewString()
	b.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Other')", foreign, b.application)
	original := input.MerchantID
	input.MerchantID = foreign
	if w = b.jsonCall(path, input, token, "wrong-seller"); w.Code != 422 {
		t.Fatal(w.Code)
	}
	otherApp, otherMerchant := uuid.NewString(), uuid.NewString()
	b.exec("INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2", otherApp, b.application)
	b.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Foreign')", otherMerchant, otherApp)
	input.MerchantID = otherMerchant
	if w = b.jsonCall(path, input, token, "foreign-seller"); w.Code != 422 {
		t.Fatal(w.Code)
	}
	var count int
	if err = b.app.DB.QueryRow(ctx, `SELECT count(*) FROM billing_snapshots WHERE application_id=$1`, b.application).Scan(&count); err != nil || count != 2 {
		t.Fatal("unexpected snapshots", count, err)
	}
	scoped := database.Application(ctx, b.application)
	tx, err := b.httpApp.DB.Begin(scoped)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	book := ledger.Service{App: b.httpApp}
	posting := ledger.Command{Partition: ledger.Partition{ApplicationID: uuid.MustParse(b.application), MerchantID: uuid.MustParse(foreign), SubjectType: "user", SubjectID: uuid.MustParse(b.user), Unit: "EUR"},
		Kind: ledger.Reservation, From: "customer", To: "reserved", Amount: 1250, ActorType: "client", ActorID: b.client, Reason: "hold", ExternalReference: "hold", IdempotencyKey: "hold", OrderID: uuid.MustParse(id)}
	if _, err = billingorder.Post(scoped, tx, book, posting); !errors.Is(err, ledger.ErrInvalid) {
		t.Fatal(err)
	}
	posting.MerchantID = uuid.MustParse(original)
	if _, err = billingorder.Post(scoped, tx, book, posting); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	order, err = api.GetBillingOrder(ctx, id)
	if err != nil || order.SettlementStatus != "pending" || order.Status != "open" {
		t.Fatal("reservation recognized as revenue", err)
	}
}

func TestBillingOrderConcurrentCheckout(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.exec("UPDATE prices SET checkout_config='{}' WHERE id=$1", b.price)
	token := b.accessToken(false)
	var calls atomic.Int32
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return billingProviderJSON(map[string]string{"id": "cs_only", "status": "open", "url": "https://checkout.stripe.com/only"}, 200), nil
	})
	start := make(chan struct{})
	results := make(chan int, 12)
	for range cap(results) {
		go func() {
			<-start
			results <- b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), token, "one-checkout").Code
		}()
	}
	close(start)
	for range cap(results) {
		if code := <-results; code != 201 && code != 409 {
			t.Errorf("concurrent checkout: %d", code)
		}
	}
	var ok bool
	if err := b.app.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM billing_orders)=1 AND (SELECT count(*) FROM checkout_sessions WHERE order_id IS NOT NULL)=1`).Scan(&ok); err != nil || !ok || calls.Load() != 1 {
		t.Fatal("duplicate checkout", err, calls.Load())
	}
}

func TestBillingOrderIntentWithoutMetadata(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.exec("UPDATE prices SET mode='one_time',interval_count=NULL,interval_unit=NULL,checkout_config='{}' WHERE id=$1", b.price)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		return billingProviderJSON(map[string]string{"id": "cs_unlinked", "status": "open", "url": "https://checkout.stripe.com/only"}, 200), nil
	})
	w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), b.accessToken(false), "unlinked-checkout")
	var checkout struct{ ID string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &checkout) != nil {
		t.Fatal(w.Code)
	}
	ctx := t.Context()
	intent := map[string]any{"id": "pi_unlinked", "status": "succeeded", "amount": 1000, "amount_received": 1000, "currency": "eur"}
	if err := b.s.normalizeStripePayment(ctx, b.application, b.provider, intent); err != nil {
		t.Fatal(err)
	}
	if err := b.s.normalizeStripeCheckout(ctx, b.application, b.provider, map[string]any{
		"id": "cs_unlinked", "payment_status": "paid", "payment_intent": "pi_unlinked",
	}, true); err != nil {
		t.Fatal(err)
	}
	var orderID string
	if err := b.app.DB.QueryRow(ctx, "SELECT order_id FROM checkout_sessions WHERE id=$1", checkout.ID).Scan(&orderID); err != nil {
		t.Fatal(err)
	}
	result := b.profileCall("GET", "/billing/orders/"+orderID, b.machineToken(), nil, 200)
	if result["status"] != "completed" || len(result["attempts"].([]any)[0].(map[string]any)["payment_ids"].([]any)) != 1 {
		t.Fatal("unlinked intent", result)
	}
	intent["status"] = "processing"
	if err := b.s.normalizeStripePayment(ctx, b.application, b.provider, intent); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := b.app.DB.QueryRow(ctx, "SELECT status FROM payments WHERE provider_payment_id='pi_unlinked'").Scan(&status); err != nil || status != "succeeded" {
		t.Fatal(status, err)
	}
}

func TestBillingOrderAttemptRollback(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.exec("ALTER TABLE checkout_sessions ADD CONSTRAINT reject_order CHECK(order_id IS NULL)")
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("contacted provider after rollback")
		return nil, nil
	})
	w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), b.accessToken(false), "rollback-order")
	if w.Code < 400 {
		t.Fatal(w.Code)
	}
	var n int
	if err := b.app.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM billing_orders)+(SELECT count(*) FROM billing_snapshots)+(SELECT count(*) FROM checkout_sessions)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("orphaned terms or order", n, err)
	}
}

func TestBillingOrderCheckoutRetryAndEvents(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.exec("UPDATE prices SET mode='one_time',interval_count=NULL,interval_unit=NULL,checkout_config='{}' WHERE id=$1", b.price)
	token := b.accessToken(false)
	calls := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return billingProviderJSON(map[string]string{"error": "rejected"}, 400), nil
		}
		return billingProviderJSON(map[string]string{"id": "cs_order", "status": "open", "url": "https://checkout.stripe.com/order"}, 200), nil
	})
	checkout := func() *httptest.ResponseRecorder {
		return b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), token, "retry-order")
	}
	if w := checkout(); w.Code != 502 {
		t.Fatalf("rejected: %d %s", w.Code, w.Body)
	}
	w := checkout()
	if w.Code != 201 || calls != 2 || bytes.Contains(w.Body.Bytes(), []byte("order_id")) {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	var result struct{ ID string }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var n int
	if err := b.app.DB.QueryRow(ctx, `SELECT count(*) FROM billing_orders o JOIN checkout_sessions c ON c.order_id=o.id
 WHERE o.application_id=$1 AND o.id=(SELECT order_id FROM checkout_sessions WHERE id=$2)`, b.application, result.ID).Scan(&n); err != nil || n != 2 {
		t.Fatal("attempts", n, err)
	}
	metadata := map[string]any{"platform93_checkout_id": result.ID}
	b.exec("UPDATE prices SET validity_seconds=3600 WHERE id=$1", b.price)
	payment := func(id, status string) error {
		return b.s.normalizeStripePayment(ctx, b.application, b.provider, map[string]any{"id": id, "status": status, "currency": "eur", "amount": 1000, "amount_received": 1000, "metadata": metadata})
	}
	if err := payment("pi_order", "succeeded"); err != nil {
		t.Fatal(err)
	}
	if err := payment("pi_order", "requires_payment_method"); err != nil {
		t.Fatal(err)
	}
	if err := payment("pi_double", "succeeded"); !errors.Is(err, billingorder.ErrConflict) {
		t.Fatal("second settlement", err)
	}
	completed := map[string]any{"id": "cs_order", "payment_status": "paid", "payment_intent": "pi_order", "metadata": metadata}
	for _, paid := range []bool{true, true, false} {
		if err := b.s.normalizeStripeCheckout(ctx, b.application, b.provider, completed, paid); err != nil {
			t.Fatal(err)
		}
	}
	var ok bool
	if err := b.app.DB.QueryRow(ctx, `SELECT o.settled_attempt_id=$1 AND o.fulfillment_source_id=$1
 AND o.provider_intent_id='pi_order' AND (SELECT count(*) FROM payments WHERE checkout_session_id=$1)=1
 AND (SELECT status FROM payments WHERE checkout_session_id=$1)='succeeded'
 AND (SELECT count(*) FROM entitlement_grants WHERE source_id=$1 AND expires_at IS NULL)=1
 AND (SELECT count(*) FROM billing_orders WHERE application_id=$2)=1
 FROM billing_orders o WHERE o.application_id=$2`, result.ID, b.application).Scan(&ok); err != nil || !ok {
		t.Fatal("duplicate or lost outcome", err)
	}
}
