package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// CreditOperation takes either OrderID alone or Service with a decimal
// Amount (except release). Receipts and history use exact integer atoms.
type CreditOperation struct {
	OrderID           string         `json:"order_id,omitempty"`
	Service           *CreditService `json:"service,omitempty"`
	Amount            string         `json:"amount,omitempty"`
	HoldID            string         `json:"hold_id,omitempty"`
	TTLSeconds        int            `json:"ttl_seconds,omitempty"`
	Reason            string         `json:"reason"`
	ExternalReference string         `json:"external_reference"`
}
type CreditService struct {
	MerchantID  string `json:"merchant_id"`
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	Unit        string `json:"unit"`
	Precision   int    `json:"precision"`
}
type CreditReceipt struct {
	Status    string     `json:"status"`
	Unit      string     `json:"unit"`
	Precision int        `json:"precision"`
	Reserved  string     `json:"reserved"`
	Consumed  string     `json:"consumed"`
	Released  string     `json:"released"`
	HoldID    string     `json:"hold_id,omitempty"`
	ChargeID  string     `json:"charge_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}
type CreditHistory struct {
	Totals     []CreditTotals `json:"totals"`
	Items      []CreditEntry  `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
}
type CreditTotals struct {
	MerchantID string `json:"merchant_id"`
	Unit       string `json:"unit"`
	Precision  int    `json:"precision"`
	Available  string `json:"available"`
	Reserved   string `json:"reserved"`
	Consumed   string `json:"consumed"`
}
type CreditEntry struct {
	ID         string     `json:"id"`
	Unit       string     `json:"unit"`
	Kind       string     `json:"kind"`
	Amount     string     `json:"amount"`
	CreatedAt  time.Time  `json:"created_at"`
	HoldStatus string     `json:"hold_status,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

func (c *Client) ConsumeCredits(ctx context.Context, input CreditOperation, key string) (CreditReceipt, error) {
	var result CreditReceipt
	err := c.request(ctx, http.MethodPost, "/billing/credits/consume", input, key, &result)
	return result, err
}

func (c *Client) ReserveCredits(ctx context.Context, input CreditOperation, key string) (CreditReceipt, error) {
	var result CreditReceipt
	err := c.request(ctx, http.MethodPost, "/billing/credits/reserve", input, key, &result)
	return result, err
}

func (c *Client) CaptureCredits(ctx context.Context, input CreditOperation, key string) (CreditReceipt, error) {
	var result CreditReceipt
	err := c.request(ctx, http.MethodPost, "/billing/credits/capture", input, key, &result)
	return result, err
}

func (c *Client) ReleaseCredits(ctx context.Context, input CreditOperation, key string) (CreditReceipt, error) {
	var result CreditReceipt
	err := c.request(ctx, http.MethodPost, "/billing/credits/release", input, key, &result)
	return result, err
}

func (c *Client) GetCreditHistory(ctx context.Context, subjectType, subjectID, cursor string) (CreditHistory, error) {
	var page CreditHistory
	path := "/subjects/" + url.PathEscape(subjectType) + "/" + url.PathEscape(subjectID) + "/billing/credits"
	if cursor != "" {
		path += "?cursor=" + url.QueryEscape(cursor)
	}
	err := c.request(ctx, http.MethodGet, path, nil, "", &page)
	return page, err
}
