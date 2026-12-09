package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrAuthorizationStale       = errors.New("authorization_stale")
	ErrAuthorizationUnavailable = errors.New("authorization_unavailable")
	ErrInvalidAccessToken       = errors.New("invalid_access_token")
	revocationSnapshots         sync.Map
)

type revocationSnapshot struct {
	mu       sync.Mutex
	ids      map[string]bool
	etag     string
	nextPoll time.Time
}

// VerifyCached checks the application-wide revocation feed after local JWT verification.
// Feed failures retain known revocations and otherwise fall back to JWT expiry.
func (v *Verifier) VerifyCached(ctx context.Context, token string) (Claims, error) {
	claims, err := v.Verify(ctx, token)
	if err != nil || claims.Actor != nil {
		return claims, err
	}
	if !workspaceKey.MatchString(claims.JWTID) || len(claims.Audience) != 1 || claims.Audience[0] != v.Audience {
		return Claims{}, ErrInvalidAccessToken
	}
	root, err := v.revocationURL()
	if err != nil {
		return Claims{}, err
	}
	value, _ := revocationSnapshots.LoadOrStore(v.Issuer+"\x00"+v.ApplicationID, &revocationSnapshot{})
	snapshot := value.(*revocationSnapshot)
	snapshot.mu.Lock()
	defer snapshot.mu.Unlock()
	if !time.Now().Before(snapshot.nextPoll) {
		snapshot.nextPoll = time.Now().Add(30 * time.Second)
		snapshot.fetch(ctx, v.revocationClient(), root+"/revocations")
	}
	if err := ctx.Err(); err != nil {
		return Claims{}, err
	}
	if snapshot.ids[claims.JWTID] {
		return Claims{}, ErrAuthorizationStale
	}
	return claims, nil
}

func (s *revocationSnapshot) fetch(ctx context.Context, client *http.Client, uri string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return
	}
	if s.etag != "" {
		req.Header.Set("If-None-Match", s.etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	var list []string
	decoder := json.NewDecoder(resp.Body)
	if decoder.Decode(&list) != nil || list == nil || decoder.Decode(new(any)) != io.EOF {
		return
	}
	ids := make(map[string]bool, len(list))
	for _, id := range list {
		if !workspaceKey.MatchString(id) {
			return
		}
		ids[id] = true
	}
	s.ids, s.etag = ids, resp.Header.Get("ETag")
}

// VerifyLive checks ordinary application tokens against current P93 state.
func (v *Verifier) VerifyLive(ctx context.Context, token string, machineToken func(context.Context) (string, error)) (Claims, error) {
	claims, err := v.Verify(ctx, token)
	if err != nil {
		return claims, err
	}
	if claims.Actor != nil || !workspaceKey.MatchString(claims.JWTID) || len(claims.Audience) != 1 || claims.Audience[0] != v.Audience || machineToken == nil {
		return Claims{}, ErrInvalidAccessToken
	}
	root, err := v.revocationURL()
	if err != nil {
		return Claims{}, err
	}
	bearer, err := machineToken(ctx)
	if err != nil || bearer == "" {
		return Claims{}, ErrAuthorizationUnavailable
	}
	raw, _ := json.Marshal(map[string]string{"access_token": token})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, root+"/verify-token", bytes.NewReader(raw))
	if err != nil {
		return Claims{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.revocationClient().Do(req)
	if err != nil {
		return Claims{}, ErrAuthorizationUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 {
		return claims, nil
	}
	if resp.StatusCode == 401 && resp.Header.Get("X-Platform93-Verification-Target") == "true" {
		var problem struct{ Code string }
		if json.NewDecoder(resp.Body).Decode(&problem) == nil {
			if problem.Code == "authorization_stale" {
				return Claims{}, ErrAuthorizationStale
			}
			return Claims{}, ErrInvalidAccessToken
		}
	}
	return Claims{}, ErrAuthorizationUnavailable
}

func (v *Verifier) revocationClient() *http.Client {
	client := http.Client{Timeout: 5 * time.Second}
	if v.Client != nil {
		client = *v.Client
		if client.Timeout == 0 {
			client.Timeout = 5 * time.Second
		}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func (v *Verifier) revocationURL() (string, error) {
	issuer, err := url.Parse(v.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil ||
		!workspaceKey.MatchString(v.ApplicationID) || v.Audience != "platform93:application:"+v.ApplicationID {
		return "", fmt.Errorf("invalid Platform93 verification context")
	}
	return "https://" + issuer.Host + "/v1/applications/" + strings.ToLower(v.ApplicationID) + "/authorization", nil
}
