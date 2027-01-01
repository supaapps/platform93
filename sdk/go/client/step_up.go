package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type StepRule struct {
	Strength      string `json:"strength"`
	MaxAgeSeconds int    `json:"max_age_seconds"`
}
type StepAction struct {
	OperationID string   `json:"operation_id"`
	Action      string   `json:"action"`
	Target      string   `json:"target"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
	Requirement StepRule `json:"requirement"`
}
type StepOperation struct {
	StepAction
	PayloadSHA256 string `json:"payload_sha256"`
}
type StepChallenge struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       string    `json:"nonce"`
	ExpiresAt   time.Time `json:"expires_at"`
	Methods     []string  `json:"methods"`
	Requirement StepRule  `json:"requirement"`
}
type StepReceipt struct {
	ApplicationID string        `json:"application_id"`
	UserID        string        `json:"user_id"`
	SessionID     string        `json:"session_id"`
	Operation     StepOperation `json:"operation"`
	Factor        string        `json:"factor"`
	AuthTime      int64         `json:"auth_time"`
}

var errStep = errors.New("step-up verification unavailable or denied")

func (c *Client) stepRequest(ctx context.Context, userToken, path string, body, out any, status int) error {
	if c.AccessToken != nil || userToken == "" {
		return errStep
	}
	token, err := c.MachineAccessToken(ctx)
	if err != nil || token == "" {
		return errStep
	}
	data, err := json.Marshal(body)
	if err != nil {
		return errStep
	}
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1/applications/" + url.PathEscape(c.ApplicationID) + "/service/step-up/" + path
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(data))
	if err != nil {
		return errStep
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Step-Up-User", userToken)
	transport := *c.httpClient()
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := transport.Do(req)
	if err != nil {
		return errStep
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		return errStep
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 || json.Unmarshal(data, out) != nil {
		return errStep
	}
	return nil
}

func (c *Client) StartStepUp(ctx context.Context, userToken string, action StepAction, payload []byte) (StepChallenge, error) {
	var challenge StepChallenge
	op := StepOperation{action, fmt.Sprintf("%x", sha256.Sum256(payload))}
	if c.stepRequest(ctx, userToken, "challenges", op, &challenge, 201) != nil || challenge.ChallengeID == "" || challenge.Nonce == "" || !challenge.ExpiresAt.After(time.Now()) || len(challenge.Methods) == 0 {
		return StepChallenge{}, errStep
	}
	return challenge, nil
}

// ConsumeStepUp must succeed before committing the exact payload. Persist the
// operation ID with the application's own side effect; never cache the receipt.
func (c *Client) ConsumeStepUp(ctx context.Context, userToken, assertion string, action StepAction, payload []byte) (StepReceipt, error) {
	var result StepReceipt
	op := StepOperation{action, fmt.Sprintf("%x", sha256.Sum256(payload))}
	input := map[string]any{"operation": op, "assertion": assertion}
	if !strings.HasPrefix(assertion, "p93_step_") || c.stepRequest(ctx, userToken, "consume", input, &result, 200) != nil {
		return StepReceipt{}, errStep
	}
	rule := action.Requirement
	age := time.Now().Unix() - result.AuthTime
	if result.ApplicationID != c.ApplicationID || result.UserID == "" || result.SessionID == "" || result.Operation != op ||
		age < 0 || age >= int64(rule.MaxAgeSeconds) || rule.MaxAgeSeconds > 300 ||
		(rule.Strength != "mfa" && rule.Strength != "passkey") ||
		!(result.Factor == "passkey_uv" || rule.Strength == "mfa" && result.Factor == "totp") {
		return StepReceipt{}, errStep
	}
	return result, nil
}
