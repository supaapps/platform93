package client

import (
	"context"
	"net/url"
)

// InvoiceSummary keeps minor units exact, including negative credit notes.
type InvoiceSummary struct {
	ID            string  `json:"id"`
	Kind          string  `json:"kind"`
	Source        string  `json:"source"`
	ExternalID    string  `json:"external_id"`
	Number        string  `json:"number"`
	Currency      string  `json:"currency"`
	IssuedOn      string  `json:"issued_on"`
	DueOn         string  `json:"due_on"`
	NetMinor      string  `json:"net_minor"`
	TaxMinor      string  `json:"tax_minor"`
	GrossMinor    string  `json:"gross_minor"`
	OpenMinor     *string `json:"open_minor"`
	PaidMinor     *string `json:"paid_minor"`
	CreditedMinor *string `json:"credited_minor"`
	WaivedMinor   *string `json:"waived_minor"`
	Status        string  `json:"status"`
	Format        string  `json:"format"`
	Downloadable  bool    `json:"downloadable"`
}

// ListInvoices requires AccessToken to forward the current user's bearer.
func (c *Client) ListInvoices(ctx context.Context, workspaceID, cursor string) (Page[InvoiceSummary], error) {
	query := url.Values{}
	if workspaceID != "" {
		query.Set("workspace_id", workspaceID)
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	path := "/billing/invoice-history"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	var out Page[InvoiceSummary]
	err := c.request(ctx, "GET", path, nil, "", &out)
	return out, err
}

type InvoiceDownload struct {
	Format  string `json:"format"`
	Content []byte `json:"content_base64"`
}

func (c *Client) DownloadInvoice(ctx context.Context, id, workspaceID string) (InvoiceDownload, error) {
	input := map[string]string{"invoice_id": id}
	if workspaceID != "" {
		input["workspace_id"] = workspaceID
	}
	var grant struct {
		Grant string `json:"grant"`
	}
	var out InvoiceDownload
	if err := c.request(ctx, "POST", "/billing/invoice-history/access", input, "", &grant); err != nil {
		return out, err
	}
	input["grant"] = grant.Grant
	err := c.request(ctx, "POST", "/billing/invoice-history/download", input, "", &out)
	return out, err
}
