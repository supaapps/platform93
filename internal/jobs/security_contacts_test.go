package jobs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type failingSMS struct{ calls int }

func (s *failingSMS) Send(_ context.Context, app, id, phone, message string) error {
	s.calls++
	return errors.New("private provider failure " + phone)
}

func TestSecurityWebhookValidation(t *testing.T) {
	app := &platform.App{}
	for _, address := range []string{"http://8.8.8.8", "https://127.0.0.1", "https://[::1]", "https://169.254.169.254/", "https://user:pass@8.8.8.8/", "https://8.8.8.8/?token=test", "https://8.8.8.8/#fragment", "https://8.8.8.8:8080"} {
		if app.ValidContact(t.Context(), "webhook", platform.ContactDestination{Address: address, SigningKey: strings.Repeat("x", 32)}) {
			t.Errorf("accepted %s", address)
		}
	}
}

func TestSecurityDeliveryPostgres(t *testing.T) {
	f := newDeliveryFixture(t, "platform93")
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.owner.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	sms := &failingSMS{}
	r := f.runner
	r.app.SMS = sms
	user := kernel.NewID().String()
	exec(`INSERT INTO users(application_id,id,email,normalized_email) VALUES($1,$2,'test@example.test','test@example.test')`, f.applicationID, user)
	key := strings.Repeat("x", 32)
	for channel, addr := range map[string]string{"email": "second@example.test", "sms": "+12025550123", "webhook": "https://8.8.8.8/alerts"} {
		id := kernel.NewID().String()
		d := platform.ContactDestination{Address: addr}
		if channel == "webhook" {
			d.SigningKey = key
		}
		raw, _ := json.Marshal(d)
		cipher, err := r.app.Vault.Encrypt(raw, "security-contact:"+f.applicationID+":"+id)
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO security_contacts(id,application_id,user_id,channel,destination_ciphertext,destination_digest,session_id,verified_at,active_at)
 VALUES($1,$2,$3,$4,$5,$6,gen_random_uuid(),now(),now())`, id, f.applicationID, user, channel, cipher, r.app.Vault.Digest(addr))
	}
	exec(`INSERT INTO user_sessions(application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,'test',now()+interval '1 hour')`, f.applicationID, user)
	r.app.Now = func() time.Time { return time.Unix(1000, 0) }
	calls := 0
	r.client = &http.Client{Transport: deliveryTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		raw, _ := io.ReadAll(req.Body)
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(append([]byte("1000."), raw...))
		if req.Header.Get("Platform93-Signature") != fmt.Sprintf("t=1000,v1=%x", mac.Sum(nil)) || !strings.Contains(string(raw), "sign_in") || strings.Contains(string(raw), user) || req.URL.RawQuery != "" {
			t.Error("invalid webhook")
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})}
	for range 4 {
		if err := r.sweepSecurity(ctx); err != nil {
			t.Fatal(err)
		}
		exec("UPDATE security_deliveries SET due_at=now()")
	}
	if calls != 1 || sms.calls != 3 {
		t.Fatal(calls, sms.calls)
	}
	var ok bool
	if err := f.owner.QueryRow(ctx, `SELECT count(*) FILTER(WHERE status='dead' AND results=ARRAY['failed','failed','failed'])=2
 AND count(*) FILTER(WHERE status='delivered' AND attempts=1)=1 FROM security_deliveries`).Scan(&ok); err != nil || !ok {
		t.Fatal("attempt history", err)
	}
	exec("UPDATE security_sms_limits SET attempts=100")
	exec(`INSERT INTO security_deliveries(application_id,contact_id,kind,event_key) SELECT application_id,id,'passkey','next' FROM security_contacts WHERE channel='sms'`)
	if processed, err := r.deliverSecurity(ctx, "sms"); err != nil || !processed || sms.calls != 3 {
		t.Fatal("SMS cap", processed, err)
	}
	exec("UPDATE security_sms_limits SET attempts=80")
	for i, kind := range []string{"sign_in", "suspicious_activity"} {
		exec(`INSERT INTO security_deliveries(application_id,contact_id,kind,event_key) SELECT application_id,id,$1,'reserve' FROM security_contacts WHERE channel='sms'`, kind)
		if processed, err := r.deliverSecurity(ctx, "sms"); err != nil || !processed || sms.calls != 3+i {
			t.Fatal("SMS reserve", kind, sms.calls, err)
		}
	}
	if err := f.owner.QueryRow(ctx, `SELECT count(*)=2 FROM security_deliveries WHERE status='queued' AND results=ARRAY['limited'] AND due_at>now()+interval '23 hours'`).Scan(&ok); err != nil || !ok {
		t.Fatal("limited alerts must wait until the next window", err)
	}
}
