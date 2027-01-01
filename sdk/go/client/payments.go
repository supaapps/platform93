package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// PaymentSearch.Before accepts the previous page's NextCursor.
type PaymentSearch struct {
	Query, SubjectType, SubjectID, ExternalReference, Status, Before string
	Limit                                                            int
}

type PaymentAuthorization struct {
	ID                  string     `json:"id"`
	SubjectType         string     `json:"subject_type"`
	SubjectID           string     `json:"subject_id"`
	Currency            string     `json:"currency"`
	Status              string     `json:"status"`
	AuthorizationStatus string     `json:"authorization_status"`
	ExpiryAction        string     `json:"expiry_action"`
	CreatedAt           time.Time  `json:"created_at"`
	CaptureBefore       *time.Time `json:"capture_before"`
	AuthorizedMinor     int64      `json:"authorized_minor"`
	CapturableMinor     int64      `json:"capturable_minor"`
	CapturedMinor       int64      `json:"captured_minor"`
	ReleasedMinor       int64      `json:"released_minor"`
	ExternalReference   *string    `json:"external_reference"`
	PriceID             *string    `json:"price_id"`
	ProductName         *string    `json:"product_name"`
	FulfillmentMode     string     `json:"fulfillment_mode"`
	FulfillmentEligible bool       `json:"fulfillment_eligible"`
	AllowPartialCapture bool       `json:"allow_partial_capture"`
	OperationID         *string    `json:"operation_id"`
	Action              *string    `json:"action"`
	FulfillEntitlement  *bool      `json:"fulfillEntitlement"`
	CompletedAt         *time.Time `json:"completed_at"`
}

// Nil AmountMinor requests full collection. A partial capture is final.
type CapturePaymentRequest struct {
	Reason             string `json:"reason"`
	AmountMinor        *int64 `json:"amount_minor,omitempty"`
	Currency           string `json:"currency,omitempty"`
	FulfillEntitlement bool   `json:"fulfillEntitlement,omitempty"`
}

type ReleasePaymentRequest struct {
	Reason string `json:"reason"`
}

type PaymentDecisionResult struct {
	PaymentID          string `json:"payment_id"`
	OperationID        string `json:"operation_id"`
	Action             string `json:"action"`
	Status             string `json:"status"`
	Currency           string `json:"currency"`
	CapturedMinor      int64  `json:"captured_minor"`
	ReleasedMinor      int64  `json:"released_minor"`
	FulfillEntitlement bool   `json:"fulfillEntitlement"`
}

func (c *Client) ListPayments(ctx context.Context, search PaymentSearch) (Page[PaymentAuthorization], error) {
	var page Page[PaymentAuthorization]
	q := url.Values{}
	for name, value := range map[string]string{"q": search.Query, "subject_type": search.SubjectType, "subject_id": search.SubjectID, "external_reference": search.ExternalReference, "status": search.Status, "before": search.Before} {
		if value != "" {
			q.Set(name, value)
		}
	}
	if search.Limit != 0 {
		q.Set("limit", strconv.Itoa(search.Limit))
	}
	path := "/billing/payments"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	err := c.request(ctx, http.MethodGet, path, nil, "", &page)
	return page, err
}

func (c *Client) GetPayment(ctx context.Context, id string) (PaymentAuthorization, error) {
	var payment PaymentAuthorization
	err := c.request(ctx, http.MethodGet, "/billing/payments/"+url.PathEscape(id), nil, "", &payment)
	return payment, err
}

func (c *Client) CapturePayment(ctx context.Context, id string, input CapturePaymentRequest, key string) (PaymentDecisionResult, error) {
	var result PaymentDecisionResult
	err := c.request(ctx, http.MethodPost, "/billing/payments/"+url.PathEscape(id)+"/capture", input, key, &result)
	return result, err
}

func (c *Client) ReleasePayment(ctx context.Context, id string, input ReleasePaymentRequest, key string) (PaymentDecisionResult, error) {
	var result PaymentDecisionResult
	err := c.request(ctx, http.MethodPost, "/billing/payments/"+url.PathEscape(id)+"/release", input, key, &result)
	return result, err
}
