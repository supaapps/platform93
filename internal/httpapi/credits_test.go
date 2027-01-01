package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

func (f *routeFixture) credit(action string, body map[string]any, token, key string, status int) map[string]any {
	f.t.Helper()
	w := f.jsonCall("/billing/credits/"+action, body, token, key)
	if w.Code != status {
		f.t.Fatalf("%s: %d %s", action, w.Code, w.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *routeFixture) serviceCredits(amount string) map[string]any {
	f.t.Helper()
	a := ledger.PrepaidAccount{Partition: f.p, Denomination: ledger.ServiceUnit}
	a.Unit = "COMPUTE"
	if err := f.router.Book.ConfigurePrepaid(f.ctx, a); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.router.Book.ApplyPrepaid(f.ctx, ledger.PrepaidCommand{Account: a, Action: ledger.Purchased, Amount: amount,
		ActorType: "client", ActorID: f.client, Reason: "Fund service", ExternalReference: "fund", IdempotencyKey: "fund"}); err != nil {
		f.t.Fatal(err)
	}
	return map[string]any{"service": map[string]any{"merchant_id": a.MerchantID, "subject_type": a.SubjectType, "subject_id": a.SubjectID, "unit": a.Unit, "precision": 0}, "amount": amount, "reason": "Internal operation", "external_reference": "private-ref"}
}

func TestCreditMachineScope(t *testing.T) {
	app := uuid.NewString()
	for _, permission := range []string{"/applications/" + app + "/billing/read", "/applications/" + uuid.NewString() + "/billing/write"} {
		r := requestWithRoute(t, http.MethodPost, "/", nil, map[string]string{"application_id": app}, kernel.Actor{Type: "client", ID: uuid.NewString(), Permissions: []string{permission}})
		w := httptest.NewRecorder()
		(&Server{}).creditOperation("consume")(w, r)
		if w.Code != 403 {
			t.Fatalf("%d: %s", w.Code, w.Body)
		}
	}
}

func TestCreditOperations(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	token, user := f.machineToken(), f.accessToken(false)
	body := f.serviceCredits("500")
	body["ttl_seconds"] = 60
	f.credit("reserve", body, user, "user-denied", 403)
	f.credit("reserve", body, token, "", 400)
	reserved := f.credit("reserve", body, token, "reserve-key", 200)
	if reserved["reserved"] != "500" {
		t.Fatal(reserved)
	}
	capture := map[string]any{"service": body["service"], "hold_id": reserved["hold_id"], "amount": "320", "reason": "Internal operation", "external_reference": "private-ref"}
	f.credit("consume", capture, token, "bad-shape", 422)
	capture["amount"] = "501"
	f.credit("capture", capture, token, "capture-key", 409)
	capture["amount"] = "320"
	for range 2 {
		r := f.credit("capture", capture, token, "capture-key", 200)
		if r["released"] != "180" || r["consumed"] != "320" || r["reserved"] != "0" {
			t.Fatal(r)
		}
	}
	if f.credit("reserve", body, token, "reserve-key", 200)["hold_id"] != reserved["hold_id"] {
		t.Fatal("lost original receipt")
	}
	capture["amount"] = "319"
	f.credit("capture", capture, token, "capture-key", 409)
	delete(capture, "amount")
	f.credit("release", capture, token, "other-key", 409)
	body["amount"] = "180"
	capture["hold_id"] = f.credit("reserve", body, token, "reserve-two", 200)["hold_id"]
	for range 2 {
		if f.credit("release", capture, token, "release-key", 200)["released"] != "180" {
			t.Fatal("release")
		}
	}
	check := func(result map[string]any) {
		t.Helper()
		totals := result["totals"].([]any)
		if len(totals) != 2 {
			t.Fatal(result)
		}
		units := totals[1].(map[string]any)
		if units["unit"] != "UNIT_COMPUTE" || units["available"] != "180" || units["reserved"] != "0" || units["consumed"] != "320" {
			t.Fatal(totals)
		}
	}
	history := f.customerAdmin("GET", f.path+"/credits", nil, 200)
	check(history)
	cursor := history["items"].([]any)[0].(map[string]any)["id"].(string)
	check(f.customerAdmin("GET", f.path+"/credits?cursor="+cursor, nil, 200))
	for _, invalid := range []string{"not-an-id", uuid.NewString(), cursor} {
		r := httptest.NewRequest("GET", "/v1/applications/"+f.application+"/me/billing/credits?cursor="+invalid, nil)
		r.Header.Set("Authorization", "Bearer "+user)
		w := httptest.NewRecorder()
		f.billingReviewFixture.router.ServeHTTP(w, r)
		if w.Code != 422 || !strings.Contains(w.Body.String(), "invalid_credit_query") {
			t.Fatal(w.Code, w.Body)
		}
	}
	for path, auth := range map[string]string{"/subjects/workspace/" + f.workspace + "/billing/credits": token, "/workspaces/" + f.workspace + "/billing/credits": user, "/me/billing/credits": user} {
		r := httptest.NewRequest("GET", "/v1/applications/"+f.application+path, nil)
		r.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		f.billingReviewFixture.router.ServeHTTP(w, r)
		var result map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), "private-ref") || strings.Contains(w.Body.String(), "Internal operation") {
			t.Fatal(w.Code, w.Body)
		}
		if strings.HasPrefix(path, "/me/") {
			if len(result["items"].([]any)) != 0 {
				t.Fatal("leaked workspace history")
			}
		} else {
			check(result)
		}
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		for _, table := range []string{"billing_credit_receipts", "billing_credit_notices"} {
			var count int
			if err := f.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
				t.Fatal(count, err)
			}
			if _, err := f.app.DB.Exec(f.ctx, "UPDATE "+table+" SET application_id=$1", uuid.New()); err == nil {
				t.Fatal("mutable tenant", table)
			}
		}
	}
}

func TestCreditConcurrentSpend(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	token := f.machineToken()
	body := f.serviceCredits("30")
	body["amount"] = "50"
	if result := f.credit("consume", body, token, "consume-key", 409); !strings.Contains(fmt.Sprint(result), "insufficient_balance") {
		t.Fatal(result)
	}
	body["amount"] = "30"
	results := make(chan int, 8)
	for i := range 8 {
		go func() {
			results <- f.jsonCall("/billing/credits/consume", body, token, fmt.Sprintf("concurrent-%d", i)).Code
		}()
	}
	successes := 0
	for range 8 {
		switch status := <-results; status {
		case 200:
			successes++
		case 409:
		default:
			t.Fatal(status)
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
	var count int
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*) FROM billing_credit_notices`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestCreditPolicyAndRetry(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	token := f.machineToken()
	body := f.serviceCredits("500")
	body["ttl_seconds"] = 60
	responses := make(chan string, 4)
	for range 4 {
		go func() {
			w := f.jsonCall("/billing/credits/reserve", body, token, "same-reserve")
			responses <- w.Body.String()
		}()
	}
	var receipt struct {
		Hold string `json:"hold_id"`
	}
	first := <-responses
	if err := json.Unmarshal([]byte(first), &receipt); err != nil || receipt.Hold == "" {
		t.Fatal(first)
	}
	for range 3 {
		if raw := <-responses; raw != first {
			t.Fatal(raw)
		}
	}
	delete(body, "ttl_seconds")
	body["hold_id"] = receipt.Hold
	f.exec("UPDATE workspaces SET billing_review_required=true WHERE id=$1", f.workspace)
	f.credit("capture", body, token, "policy-change", 409)
	delete(body, "amount")
	f.credit("release", body, token, "free-credit", 200)
}

func TestCreditDeadline(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	token := f.machineToken()
	body := f.serviceCredits("30")
	body["ttl_seconds"] = 1
	r := f.credit("reserve", body, token, "timeout-key", 200)
	delete(body, "ttl_seconds")
	body["hold_id"] = r["hold_id"]
	time.Sleep(1100 * time.Millisecond)
	f.credit("capture", body, token, "timeout-capture", 409)
	if n, err := f.router.Book.ExpireDue(f.ctx, 10); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	delete(body, "hold_id")
	f.credit("consume", body, token, "timeout-consume", 200)
}

func TestCreditOrderAttemptHistory(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	token := f.machineToken()
	f.fund("20", "extra")
	w := f.jsonCall("/billing/orders", f.input(), token, "history-order")
	var order struct{ ID string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &order) != nil {
		t.Fatal(w.Code, w.Body)
	}
	body := map[string]any{"order_id": order.ID, "reason": "Service", "external_reference": "history-ref"}
	var ids []string
	check := func(statuses ...string) {
		t.Helper()
		get := f.profileCall("GET", "/billing/orders/"+order.ID, token, nil, 200)
		page := f.profileCall("GET", "/billing/orders", token, nil, 200)
		if !reflect.DeepEqual(page["items"], []any{get}) {
			t.Fatal("list/get mismatch", page, get)
		}
		attempts := get["attempts"].([]any)
		if len(attempts) != len(statuses) {
			t.Fatal(attempts, statuses)
		}
		for i, want := range statuses {
			a := attempts[i].(map[string]any)
			if a["id"] != ids[i] || a["strategy"] != "prepaid" || a["status"] != want || len(a["payment_ids"].([]any)) != 0 {
				t.Fatal(a, ids[i], want)
			}
		}
		if len(statuses) > 0 && statuses[len(statuses)-1] == "charged" {
			if get["settlement_status"] != "settled" || get["settled_attempt_id"] != ids[len(ids)-1] {
				t.Fatal(get)
			}
		} else if get["settlement_status"] != "pending" || get["settled_attempt_id"] != nil {
			t.Fatal(get)
		}
	}
	reserve := func(key string) {
		t.Helper()
		delete(body, "hold_id")
		body["ttl_seconds"] = 60
		receipt := f.credit("reserve", body, token, key, 200)
		if !reflect.DeepEqual(receipt, f.credit("reserve", body, token, key, 200)) {
			t.Fatal("unstable reservation")
		}
		delete(body, "ttl_seconds")
		body["hold_id"] = receipt["hold_id"]
		var id string
		if err := f.app.DB.QueryRow(f.ctx, "SELECT attempt_id FROM billing_ledger_entries WHERE application_id=$1 AND id=$2", f.application, body["hold_id"]).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	check()
	reserve("first-hold")
	check("pending")
	for range 2 {
		f.credit("release", body, token, "release-first", 200)
	}
	f.credit("capture", body, token, "after-release", 409)
	check("released")

	f.exec(`CREATE FUNCTION short_hold() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN NEW.ttl_ms:=1; RETURN NEW; END $$`)
	f.exec("CREATE TRIGGER fast_expiry BEFORE INSERT ON billing_holds FOR EACH ROW EXECUTE FUNCTION short_hold()")
	reserve("second-hold")
	f.exec("DROP TRIGGER fast_expiry ON billing_holds")
	f.exec("SELECT pg_sleep(0.01)")
	for _, want := range []int{1, 0} {
		if n, err := f.router.Book.ExpireDue(f.ctx, 1); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	check("released", "expired")
	reserve("third-hold")
	check("released", "expired", "pending")
	results := make(chan int, 2)
	for _, key := range []string{"capture-first", "capture-second"} {
		go func() { results <- f.jsonCall("/billing/credits/capture", body, token, key).Code }()
	}
	a, b := <-results, <-results
	if !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatal(a, b)
	}
	check("released", "expired", "charged")
	f.credit("release", body, token, "after-capture", 409)
	delete(body, "hold_id")
	f.credit("consume", body, token, "after-consume", 409)
	check("released", "expired", "charged")
	var count int
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*) FROM billing_ledger_entries WHERE application_id=$1 AND order_id=$2 AND kind='charge'`, f.application, order.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestCreditOrders(t *testing.T) {
	for _, reserve := range []bool{false, true} {
		t.Run(fmt.Sprint(reserve), func(t *testing.T) {
			f := newRouteFixture(t, "prepaid")
			token := f.machineToken()
			if w := f.jsonCall("/billing/orders", f.input(), token, "order-test"); w.Code != 409 || !strings.Contains(w.Body.String(), "insufficient_balance") {
				t.Fatal(w.Code, w.Body)
			}
			f.noCollection()
			f.fund("20", "extra")
			w := f.jsonCall("/billing/orders", f.input(), token, "order-test")
			var order struct{ ID string }
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &order) != nil {
				t.Fatal(w.Code, w.Body)
			}
			body := map[string]any{"order_id": order.ID, "reason": "Order settlement", "external_reference": "order-ref"}
			if _, err := f.router.Book.ApplyPrepaid(f.ctx, ledger.PrepaidCommand{Account: f.account, Action: ledger.Spend, Amount: "20", IdempotencyKey: "other", Reason: "Another purchase", ExternalReference: "another", ActorType: "client", ActorID: f.client}); err != nil {
				t.Fatal(err)
			}
			action := "consume"
			if reserve {
				action = "reserve"
				body["ttl_seconds"] = 30
			}
			if out := f.credit(action, body, token, "order-key", 409); !strings.Contains(fmt.Sprint(out), "insufficient_balance") {
				t.Fatal(out)
			}
			var count int
			if err := f.app.DB.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM billing_credit_receipts)+(SELECT count(*) FROM billing_route_attempts)+(SELECT count(*) FROM billing_holds)`).Scan(&count); err != nil || count != 0 {
				t.Fatal(count, err)
			}
			f.fund("20", "recharge")
			key := "order-key"
			if reserve {
				held := f.credit("reserve", body, token, key, 200)
				delete(body, "ttl_seconds")
				f.credit("consume", body, token, "second-order", 409)
				body["hold_id"] = held["hold_id"]
				action, key = "capture", "capture-order"
			}
			for range 2 {
				if result := f.credit(action, body, token, key, 200); result["consumed"] != "5000" {
					t.Fatal(result)
				}
			}
			delete(body, "hold_id")
			f.credit("consume", body, token, "extra-order", 409)
			if err := f.app.DB.QueryRow(f.ctx, "SELECT count(*) FROM billing_route_attempts WHERE status='charged'").Scan(&count); err != nil || count != 1 {
				t.Fatal(count, err)
			}
		})
	}
}
