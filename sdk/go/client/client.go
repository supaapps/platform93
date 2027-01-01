// Package client provides a server-side Platform93 machine client.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Client struct {
	BaseURL       string
	ApplicationID string
	ClientID      string
	ClientSecret  string
	Scopes        []string
	HTTPClient    *http.Client
	// AccessToken forwards an application-user session without machine credentials.
	AccessToken func(context.Context) (string, error)

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

type Page[T any] struct {
	Items       []T     `json:"items"`
	NextCursor  *string `json:"next_cursor"`
	UserVersion *int64  `json:"user_version,omitempty"`
}

type Notification struct {
	TemplateKey string         `json:"template_key"`
	UserID      string         `json:"user_id,omitempty"`
	Recipient   string         `json:"recipient,omitempty"`
	Locale      string         `json:"locale,omitempty"`
	Variables   map[string]any `json:"variables,omitempty"`
	Attachments []Attachment   `json:"attachments,omitempty"`
}

type Attachment struct {
	Filename      string `json:"filename"`
	ContentType   string `json:"content_type"`
	ContentBase64 string `json:"content_base64"`
}

type QueuedNotification struct {
	ID              string `json:"id"`
	Status          string `json:"status"`
	RequestedLocale string `json:"requested_locale"`
	ResolvedLocale  string `json:"resolved_locale"`
	FallbackUsed    bool   `json:"fallback_used"`
}

type User struct {
	ID               string          `json:"id"`
	ApplicationID    string          `json:"application_id"`
	Email            string          `json:"email"`
	FirstName        string          `json:"first_name"`
	LastName         string          `json:"last_name"`
	Username         *string         `json:"username"`
	Locale           string          `json:"locale"`
	EmailVerified    bool            `json:"email_verified"`
	OrganizationOK   bool            `json:"is_org_verified"`
	Status           string          `json:"status"`
	CustomAttributes json.RawMessage `json:"custom_attributes"`
	Version          int64           `json:"version"`
}

type Workspace struct {
	ID            string          `json:"id"`
	ApplicationID string          `json:"application_id"`
	OwnerUserID   string          `json:"owner_user_id"`
	Key           string          `json:"key"`
	Name          string          `json:"name"`
	Metadata      json.RawMessage `json:"metadata"`
	Status        string          `json:"status"`
	Version       int64           `json:"version"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type WorkspaceAccess struct {
	Type         string     `json:"type"`
	WorkspaceID  string     `json:"workspace_id"`
	UserID       *string    `json:"user_id"`
	Email        *string    `json:"email"`
	RoleKeys     []string   `json:"role_keys"`
	InvitationID *string    `json:"invitation_id"`
	Status       string     `json:"status"`
	ExpiresAt    *time.Time `json:"expires_at"`
}

type EntitlementGrant struct {
	ID                string          `json:"id"`
	SubjectType       string          `json:"subject_type"`
	SubjectID         string          `json:"subject_id"`
	SourceType        string          `json:"source_type"`
	SourceID          *string         `json:"source_id"`
	FeatureValues     json.RawMessage `json:"feature_values"`
	Configuration     json.RawMessage `json:"configuration"`
	StartsAt          time.Time       `json:"starts_at"`
	ExpiresAt         *time.Time      `json:"expires_at"`
	RevokedAt         *time.Time      `json:"revoked_at"`
	ExternalReference *string         `json:"external_reference"`
}

type EffectivePaymentOptions struct {
	DefaultStrategy   string   `json:"default_strategy"`
	Choices           []string `json:"choices"`
	CheckoutAvailable bool     `json:"checkout_available"`
}

type BillingProfile struct {
	PaymentOptions        *EffectivePaymentOptions `json:"payment_options,omitempty"`
	ID                    string                   `json:"id"`
	SubjectType           string                   `json:"subject_type"`
	SubjectID             string                   `json:"subject_id"`
	Name                  *string                  `json:"name"`
	Email                 *string                  `json:"email"`
	TaxID                 *string                  `json:"tax_id"`
	DefaultAddressVersion *int64                   `json:"default_address_version"`
	DefaultAddressID      *string                  `json:"default_address_id"`
	Version               int64                    `json:"version"`
}

type Subscription struct {
	ID                     string     `json:"id"`
	SubjectType            string     `json:"subject_type"`
	SubjectID              string     `json:"subject_id"`
	PriceID                string     `json:"price_id"`
	ProviderID             string     `json:"provider_id"`
	ProviderSubscriptionID string     `json:"provider_subscription_id"`
	Status                 string     `json:"status"`
	CurrentPeriodStart     *time.Time `json:"current_period_start"`
	CurrentPeriodEnd       *time.Time `json:"current_period_end"`
	PastDueSince           *time.Time `json:"past_due_since"`
	CancelAt               *time.Time `json:"cancel_at"`
	CanceledAt             *time.Time `json:"canceled_at"`
	TrialEnd               *time.Time `json:"trial_end"`
	CancelAtPeriodEnd      bool       `json:"cancel_at_period_end"`
	ExternalReference      *string    `json:"external_reference"`
}

type BillingSummary struct {
	SubjectType    string          `json:"subject_type"`
	SubjectID      string          `json:"subject_id"`
	BillingProfile *BillingProfile `json:"billing_profile"`
	Subscriptions  []Subscription  `json:"subscriptions"`
}

type CustomEvent struct {
	Type          string          `json:"type"`
	Subject       string          `json:"subject"`
	Data          json.RawMessage `json:"data"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	CausationID   string          `json:"causation_id,omitempty"`
}

type PublishedEvent struct {
	ID            string          `json:"id"`
	SpecVersion   string          `json:"specversion"`
	Source        string          `json:"source"`
	Type          string          `json:"type"`
	Subject       string          `json:"subject"`
	SchemaVersion string          `json:"schema_version"`
	Data          json.RawMessage `json:"data"`
}

type Invitation struct {
	ApplicationID       string     `json:"application_id"`
	OnboardingMethod    string     `json:"onboarding_method"`
	Version             int64      `json:"version"`
	HostedClientID      *string    `json:"hosted_client_id"`
	HostedRedirectURI   *string    `json:"hosted_redirect_uri"`
	ID                  string     `json:"id"`
	Email               string     `json:"email"`
	WorkspaceID         *string    `json:"workspace_id"`
	ApplicationRoleKeys []string   `json:"application_role_keys"`
	WorkspaceRoleKeys   []string   `json:"workspace_role_keys"`
	Status              string     `json:"status"`
	ExpiresAt           time.Time  `json:"expires_at"`
	LastSentAt          *time.Time `json:"last_sent_at"`
	ResendAvailableAt   time.Time  `json:"resend_available_at"`
	AcceptedAt          *time.Time `json:"accepted_at"`
	RevokedAt           *time.Time `json:"revoked_at"`
}

type CreateInvitation struct {
	OnboardingMethod    string   `json:"onboarding_method,omitempty"`
	SendEmail           *bool    `json:"send_email,omitempty"`
	Reason              string   `json:"reason,omitempty"`
	Email               string   `json:"email"`
	WorkspaceID         string   `json:"workspace_id,omitempty"`
	ApplicationRoleKeys []string `json:"application_role_keys,omitempty"`
	WorkspaceRoleKeys   []string `json:"workspace_role_keys,omitempty"`
	ExpiresIn           int64    `json:"expires_in,omitempty"`
	HostedClientID      string   `json:"hosted_client_id,omitempty"`
	HostedRedirectURI   string   `json:"hosted_redirect_uri,omitempty"`
}

func (c *Client) UpdateSecret(secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ClientSecret = secret
	c.token = ""
	c.expiresAt = time.Time{}
}

func (c *Client) SendNotification(ctx context.Context, input Notification, idempotencyKey string) (QueuedNotification, error) {
	var output QueuedNotification
	err := c.request(ctx, http.MethodPost, "/notifications", input, idempotencyKey, &output)
	return output, err
}

func (c *Client) CreateInvitation(ctx context.Context, input CreateInvitation, idempotencyKey string) (InvitationDelivery, error) {
	return c.Administration().CreateInvitation(ctx, input, idempotencyKey)
}

func (c *Client) ListInvitations(ctx context.Context, options ...AdministrationSearch) (Page[Invitation], error) {
	var output Page[Invitation]
	err := c.request(ctx, http.MethodGet, administrationSearch("/invitations", options), nil, "", &output)
	return output, err
}

func (c *Client) GetInvitation(ctx context.Context, id string) (Invitation, error) {
	var output Invitation
	err := c.request(ctx, http.MethodGet, "/invitations/"+url.PathEscape(id), nil, "", &output)
	return output, err
}

func (c *Client) ResendInvitation(ctx context.Context, id, reason, etag, idempotencyKey string) (InvitationDelivery, error) {
	return c.Administration().RotateInvitation(ctx, id, RotateInvitation{SendEmail: true, Reason: reason}, etag, idempotencyKey)
}

func (c *Client) RevokeInvitation(ctx context.Context, id, reason, etag string) error {
	return c.Administration().RevokeInvitation(ctx, id, reason, etag)
}

func (c *Client) ListUsers(ctx context.Context) (Page[User], error) {
	var output Page[User]
	err := c.request(ctx, http.MethodGet, "/users", nil, "", &output)
	return output, err
}

func (c *Client) GetUser(ctx context.Context, id string) (User, error) {
	var output User
	err := c.request(ctx, http.MethodGet, "/users/"+url.PathEscape(id), nil, "", &output)
	return output, err
}

func (c *Client) ListWorkspaces(ctx context.Context) (Page[Workspace], error) {
	var output Page[Workspace]
	err := c.request(ctx, http.MethodGet, "/workspaces", nil, "", &output)
	return output, err
}

func (c *Client) GetWorkspace(ctx context.Context, id string) (Workspace, error) {
	var output Workspace
	err := c.request(ctx, http.MethodGet, "/service/workspaces/"+url.PathEscape(id), nil, "", &output)
	return output, err
}

func (c *Client) GetWorkspaceAccess(ctx context.Context, id string) (Page[WorkspaceAccess], error) {
	var output Page[WorkspaceAccess]
	err := c.request(ctx, http.MethodGet, "/service/workspaces/"+url.PathEscape(id)+"/access", nil, "", &output)
	return output, err
}

func (c *Client) SubjectEntitlements(ctx context.Context, subjectType, subjectID string) (Page[EntitlementGrant], error) {
	var output Page[EntitlementGrant]
	err := c.request(ctx, http.MethodGet, "/subjects/"+url.PathEscape(subjectType)+"/"+url.PathEscape(subjectID)+"/entitlements", nil, "", &output)
	return output, err
}

func (c *Client) SubjectBilling(ctx context.Context, subjectType, subjectID string) (BillingSummary, error) {
	var output BillingSummary
	err := c.request(ctx, http.MethodGet, "/subjects/"+url.PathEscape(subjectType)+"/"+url.PathEscape(subjectID)+"/billing", nil, "", &output)
	return output, err
}

func (c *Client) CancelWorkspaceBilling(ctx context.Context, workspaceID, idempotencyKey string, atPeriodEnd bool) error {
	input := struct {
		AtPeriodEnd bool `json:"at_period_end"`
	}{atPeriodEnd}
	return c.request(ctx, http.MethodPost, "/subjects/workspace/"+url.PathEscape(workspaceID)+"/billing/cancel", input, idempotencyKey, nil)
}

func (c *Client) PublishEvent(ctx context.Context, input CustomEvent, idempotencyKey string) (PublishedEvent, error) {
	var output PublishedEvent
	err := c.request(ctx, http.MethodPost, "/events", input, idempotencyKey, &output)
	return output, err
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	return c.machineToken(ctx, "")
}

// MachineAccessToken supplies a current machine credential to a live verifier.
func (c *Client) MachineAccessToken(ctx context.Context) (string, error) {
	if c.AccessToken != nil {
		return "", fmt.Errorf("live token verification requires a machine client")
	}
	return c.machineToken(ctx, "")
}

func (c *Client) machineToken(ctx context.Context, rejected string) (string, error) {
	if c.AccessToken != nil {
		return c.AccessToken(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.token != rejected && time.Now().Before(c.expiresAt.Add(-30*time.Second)) {
		return c.token, nil
	}
	if c.BaseURL == "" || c.ApplicationID == "" || c.ClientID == "" || c.ClientSecret == "" {
		return "", fmt.Errorf("Platform93 machine client requires base URL, application ID, client ID, and client secret")
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(c.Scopes) > 0 {
		form.Set("scope", strings.Join(c.Scopes, " "))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.SetBasicAuth(c.ClientID, c.ClientSecret)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.httpClient().Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", responseError(response)
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil || payload.AccessToken == "" {
		return "", fmt.Errorf("Platform93 token response is invalid")
	}
	if payload.ExpiresIn < 1 {
		payload.ExpiresIn = 300
	}
	c.token = payload.AccessToken
	c.expiresAt = time.Now().Add(time.Duration(payload.ExpiresIn) * time.Second)
	return c.token, nil
}

func (c *Client) request(ctx context.Context, method, path string, input any, idempotencyKey string, output any, headers ...http.Header) error {
	var body []byte
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = encoded
	}
	token, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+"/v1/applications/"+url.PathEscape(c.ApplicationID)+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	for _, values := range headers {
		for name, value := range values {
			for _, v := range value {
				request.Header.Add(name, v)
			}
		}
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response, err := c.httpClient().Do(request)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusUnauthorized && c.AccessToken == nil {
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if readErr != nil {
			return readErr
		}
		var problem struct{ Code string }
		if json.Unmarshal(payload, &problem) != nil || problem.Code != "authorization_stale" {
			response.Body = io.NopCloser(bytes.NewReader(payload))
			defer response.Body.Close()
			return responseError(response)
		}
		token, err = c.machineToken(ctx, token)
		if err != nil {
			return err
		}
		retry := request.Clone(ctx)
		retry.Body, err = request.GetBody()
		if err != nil {
			return err
		}
		retry.Header.Set("Authorization", "Bearer "+token)
		response, err = c.httpClient().Do(retry)
		if err != nil {
			return err
		}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return responseError(response)
	}
	if output == nil || response.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, response.Body)
		return nil
	}
	limit := int64(4 << 20)
	if _, ok := output.(*InvoiceDownload); ok {
		limit = 12 << 20 // Up to 8 MiB of original bytes in base64.
	}
	return json.NewDecoder(io.LimitReader(response.Body, limit)).Decode(output)
}

func responseError(response *http.Response) error {
	excerpt, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	return fmt.Errorf("Platform93 request returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(excerpt)))
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}
