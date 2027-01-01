package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

type CatalogChargeRequest struct {
	SubjectType       string `json:"subject_type"`
	SubjectID         string `json:"subject_id"`
	MerchantID        string `json:"merchant_id"`
	PaymentMethodID   string `json:"payment_method_id"`
	PriceID           string `json:"price_id"`
	ExternalReference string `json:"external_reference"`
	Reason            string `json:"reason"`
}

type CatalogCharge struct {
	SubjectType       string    `json:"subject_type"`
	SubjectID         string    `json:"subject_id"`
	PaymentMethodID   string    `json:"payment_method_id"`
	PriceID           string    `json:"price_id"`
	ExternalReference string    `json:"external_reference"`
	OrderID           string    `json:"order_id"`
	AttemptID         string    `json:"attempt_id"`
	PaymentID         *string   `json:"payment_id"`
	AmountMinor       int64     `json:"amount_minor"`
	Currency          string    `json:"currency"`
	Status            string    `json:"status"`
	CreatedAt         time.Time `json:"created_at"`
}

type CatalogChargePage struct {
	Items []CatalogCharge `json:"items"`
}

func (c *Client) ChargeCatalog(ctx context.Context, input CatalogChargeRequest, key string) (CatalogCharge, error) {
	var charge CatalogCharge
	err := c.request(ctx, http.MethodPost, "/billing/catalog-charges", input, key, &charge)
	return charge, err
}

func (c *Client) ListCatalogCharges(ctx context.Context, cursor string) (CatalogChargePage, error) {
	var page CatalogChargePage
	path := "/billing/catalog-charges"
	if cursor != "" {
		path += "?cursor=" + url.QueryEscape(cursor)
	}
	err := c.request(ctx, http.MethodGet, path, nil, "", &page)
	return page, err
}
