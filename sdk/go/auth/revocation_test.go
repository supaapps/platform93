package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCachedRevocationsShareFetchAfterCallerCancellation(t *testing.T) {
	const app = "01900000-0000-7000-8000-000000000093"
	const jti = "2eb8bbce-1f91-4fa2-88c4-fe492afac282"
	started, release := make(chan struct{}), make(chan struct{})
	var fetched atomic.Int32
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fetched.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			_, _ = fmt.Fprintf(w, "[%q]", jti)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer unblock()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &Verifier{Issuer: server.URL + "/oidc", Audience: "platform93:application:" + app, ApplicationID: app,
		Client: server.Client(), keys: map[string]*rsa.PublicKey{"primary": &key.PublicKey}, expires: time.Now().Add(time.Minute)}
	now := time.Now().Unix()
	token := signFixtureToken(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "primary"}, map[string]any{
		"iss": verifier.Issuer, "aud": []string{verifier.Audience}, "sub": app, "application_id": app, "jti": jti,
		"nbf": now - 1, "iat": now, "exp": now + 60, "token_kind": "access", "actor_type": "user", "scope": "",
		"roles": RoleClaims{Application: []string{}, Workspaces: map[string][]string{}},
	}, key)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := verifier.VerifyCached(ctx, token); first <- err }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation fetch did not start")
	}
	cancel()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled verification blocked on network polling")
	}
	unblock()
	if _, err := verifier.VerifyCached(t.Context(), token); !errors.Is(err, ErrAuthorizationStale) {
		t.Fatalf("shared fetch was lost after cancellation: %v", err)
	}
	if fetched.Load() != 1 {
		t.Fatal("the shared fetch was repeated")
	}
}
