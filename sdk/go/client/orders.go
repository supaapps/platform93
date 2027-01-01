package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// BillingOrderItem uses catalog IDs or an approved custom description,
// unit amount, exponent and tax behavior. Pointers distinguish zero from absent.
type BillingOrderItem struct {
	ProductID            string     `json:"product_id,omitempty"`
	PriceID              string     `json:"price_id,omitempty"`
	Quantity             int64      `json:"quantity"`
	Unit                 string     `json:"unit"`
	Description          string     `json:"description,omitempty"`
	UnitAmountMinor      *int64     `json:"unit_amount_minor,omitempty"`
	CurrencyExponent     *int       `json:"currency_exponent,omitempty"`
	TaxBehavior          string     `json:"tax_behavior,omitempty"`
	Reference            string     `json:"reference,omitempty"`
	InvoiceLineReference string     `json:"invoice_line_reference,omitempty"`
	ServiceStart         *time.Time `json:"service_start,omitempty"`
	ServiceEnd           *time.Time `json:"service_end,omitempty"`
}

type BillingOrderCreate struct {
	Strategy          string             `json:"strategy,omitempty"`
	SubjectType       string             `json:"subject_type"`
	SubjectID         string             `json:"subject_id"`
	MerchantID        string             `json:"merchant_id"`
	Currency          string             `json:"currency"`
	TotalMinor        int64              `json:"total_minor"`
	ExternalReference string             `json:"external_reference,omitempty"`
	Lines             []BillingOrderItem `json:"lines"`
}

type CreditBalance struct {
	Denomination string `json:"denomination"`
	Unit         string `json:"unit"`
	Precision    int    `json:"precision"`
	Amount       string `json:"amount"`
}

type BillingOrderLine struct {
	BillingOrderItem
	FulfillmentMode string         `json:"fulfillment_mode,omitempty"`
	CreditBalance   *CreditBalance `json:"credit_balance,omitempty"`
	ID              string         `json:"id"`
	Currency        string         `json:"currency"`
	ProductName     string         `json:"product_name,omitempty"`
	ProductKey      string         `json:"product_key,omitempty"`
	PriceKey        string         `json:"price_key,omitempty"`
	Mode            string         `json:"mode,omitempty"`
	IntervalUnit    string         `json:"interval_unit,omitempty"`
	IntervalCount   int            `json:"interval_count,omitempty"`
	ValiditySeconds *int64         `json:"validity_seconds,omitempty"`
	GraceSeconds    int64          `json:"grace_seconds"`
	TaxCode         string         `json:"tax_code,omitempty"`
	TaxMinor        *int64         `json:"tax_minor,omitempty"`
}

type BillingOrderAttempt struct {
	DenialCode string   `json:"denial_code,omitempty"`
	Strategy   string   `json:"strategy,omitempty"`
	PreviousID string   `json:"previous_id,omitempty"`
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	PaymentIDs []string `json:"payment_ids"`
}

type BillingOrder struct {
	TaxRecording        string                `json:"tax_recording,omitempty"`
	CapturedMinor       *int64                `json:"captured_minor,omitempty"`
	ID                  string                `json:"id"`
	SnapshotID          string                `json:"snapshot_id"`
	CreatedAt           time.Time             `json:"created_at"`
	SubjectType         string                `json:"subject_type"`
	SubjectID           string                `json:"subject_id"`
	MerchantID          string                `json:"merchant_id,omitempty"`
	Currency            string                `json:"currency"`
	TotalMinor          int64                 `json:"total_minor"`
	ExternalReference   string                `json:"external_reference,omitempty"`
	Lines               []BillingOrderLine    `json:"lines"`
	Strategy            string                `json:"strategy"`
	Purpose             string                `json:"purpose,omitempty"`
	Status              string                `json:"status"`
	SettlementStatus    string                `json:"settlement_status"`
	FulfillmentStatus   string                `json:"fulfillment_status"`
	SettledAttemptID    string                `json:"settled_attempt_id,omitempty"`
	FulfillmentSourceID string                `json:"fulfillment_source_id,omitempty"`
	Attempts            []BillingOrderAttempt `json:"attempts"`
}

type CustomCheckoutLine struct {
	Description     string `json:"description"`
	Quantity        int64  `json:"quantity"`
	UnitAmountMinor int64  `json:"unit_amount_minor"`
	Currency        string `json:"currency"`
	TaxCode         string `json:"tax_code"`
	TaxBehavior     string `json:"tax_behavior"`
	TaxMinor        int64  `json:"tax_minor"`
	Reference       string `json:"reference,omitempty"`
}

type CustomCheckoutCreate struct {
	CaptureMethod        string               `json:"capture_method,omitempty"`
	AllowPartialCapture  bool                 `json:"allow_partial_capture,omitempty"`
	AgreeToExpiryCapture bool                 `json:"agree_to_expiry_capture,omitempty"`
	MerchantID           string               `json:"merchant_id"`
	SubjectType          string               `json:"subject_type"`
	SubjectID            string               `json:"subject_id"`
	AddressID            string               `json:"address_id"`
	AddressVersion       int64                `json:"address_version"`
	Currency             string               `json:"currency"`
	TotalMinor           int64                `json:"total_minor"`
	ExternalReference    string               `json:"external_reference"`
	Reason               string               `json:"reason"`
	SuccessURI           string               `json:"success_uri"`
	CancelURI            string               `json:"cancel_uri"`
	PaymentMethod        string               `json:"payment_method"`
	Lines                []CustomCheckoutLine `json:"lines"`
}

type CustomChargeRequest struct {
	PaymentMethodID string               `json:"payment_method_id"`
	Order           CustomCheckoutCreate `json:"order"`
}

type CustomCharge struct {
	OrderID     string `json:"order_id"`
	AttemptID   string `json:"attempt_id"`
	Status      string `json:"status"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
}

func (c *Client) ChargeCustom(ctx context.Context, input CustomChargeRequest, key string) (CustomCharge, error) {
	var charge CustomCharge
	err := c.request(ctx, http.MethodPost, "/billing/custom-charges", input, key, &charge)
	return charge, err
}

type CustomCheckout struct {
	OrderID           string `json:"order_id"`
	AttemptID         string `json:"attempt_id"`
	ProviderSessionID string `json:"provider_session_id"`
	URL               string `json:"url"`
}

func (c *Client) CreateCustomCheckout(ctx context.Context, input CustomCheckoutCreate, key string) (CustomCheckout, error) {
	var checkout CustomCheckout
	err := c.request(ctx, http.MethodPost, "/billing/custom-checkouts", input, key, &checkout)
	return checkout, err
}

func (c *Client) CreateBillingOrder(ctx context.Context, input BillingOrderCreate, key string) (BillingOrder, error) {
	var order BillingOrder
	err := c.request(ctx, http.MethodPost, "/billing/orders", input, key, &order)
	return order, err
}

type PostpaidOperation struct {
	Action      string `json:"action"`
	AttemptID   string `json:"attempt_id"`
	PreviousID  string `json:"previous_id,omitempty"`
	AmountMinor *int64 `json:"amount_minor,omitempty"`
}

type PostpaidReceipt struct {
	AttemptID   string     `json:"attempt_id"`
	Status      string     `json:"status"`
	AmountMinor int64      `json:"amount_minor"`
	ChargeID    string     `json:"charge_id,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

func (c *Client) PostpaidOrder(ctx context.Context, id string, input PostpaidOperation) (PostpaidReceipt, error) {
	var out PostpaidReceipt
	err := c.request(ctx, http.MethodPost, "/billing/orders/"+url.PathEscape(id)+"/postpaid", input, "", &out)
	return out, err
}

func (c *Client) GetBillingOrder(ctx context.Context, id string) (BillingOrder, error) {
	var order BillingOrder
	err := c.request(ctx, http.MethodGet, "/billing/orders/"+url.PathEscape(id), nil, "", &order)
	return order, err
}

func (c *Client) ListBillingOrders(ctx context.Context, cursor string, limit int) (Page[BillingOrder], error) {
	var page Page[BillingOrder]
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit != 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/billing/orders"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	err := c.request(ctx, http.MethodGet, path, nil, "", &page)
	return page, err
}
