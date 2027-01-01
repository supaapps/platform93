import { expect, test } from "@playwright/test";
import { chooseSelect } from "./select-control";

for (const manual of [false, true]) test(`billing customers separate contact edits, application choice and account policy: ${manual ? "manual" : "immediate"} checkout`, async ({ page }) => {
  const org = "01900000-0000-7000-8000-000000000311";
  const app = "01900000-0000-7000-8000-000000000312";
  const customer = {
    subject_type: "workspace", subject_id: "01900000-0000-7000-8000-000000000313",
    name: "Example workspace", customer_type: "business", legal_name: "Example business",
    billing_email: "billing@example.test", version: 3, masked_tax_id: "****",
    permitted_strategies: ["direct"], default_strategy: "direct",
  };
  const writes: unknown[] = [];
  const savedRequests: unknown[] = [];
  let approval: Record<string, unknown> = { approved: false, version: 0 };
  const base = "/v1/control/applications/" + app;
  const application = { id: app, name: "Example", organization_id: org, slug: "example", version: 1 };
  await page.route("**/v1/setup/status", r => r.fulfill({ json: {
    available: false, control_auth_methods: { email_code: true, magic_link: true, password: true, providers: [] },
  } }));
  await page.route("**/v1/control/daily-statistics*", r => r.fulfill({ json: {
    tracking_started_at: "2026-01-01T00:00:00Z", items: [],
  } }));
  await page.route("**/v1/control/organizations?*", r => r.fulfill({ json: {
    items: [{ id: org, name: "Organization", role: "admin" }],
  } }));
  await page.route(`**/v1/control/organizations/${org}/applications?*`, r => r.fulfill({ json: { items: [application] } }));
  await page.route(`**${base}`, r => r.fulfill({ json: application }));
  await page.route(`**${base}/**`, async r => {
    const path = new URL(r.request().url()).pathname;
    if (path.endsWith("/catalog-charges")) {
      const row = { external_reference: "purchase", status: "action_required", attempt_id: "attempt", amount_minor: 500, currency: "EUR" };
      if (r.request().method() === "GET") {
        expect(new URL(r.request().url()).searchParams.get("subject_id")).toBe(customer.subject_id);
        return r.fulfill({ json: { items: [row] } });
      }
      expect(r.request().headers()["idempotency-key"]).toBe("charge-once");
      expect(r.request().postDataJSON()).toEqual({
        subject_type: "workspace", subject_id: customer.subject_id, merchant_id: "seller",
        price_id: "price", payment_method_id: "method", external_reference: "purchase", reason: "Approved",
      });
      return r.fulfill({ json: row });
    }
    if (r.request().method() !== "GET") {
      if (path.endsWith("/custom-charges")) {
        expect(r.request().headers()["idempotency-key"]).toBe("saved-retry");
        const request = r.request().postDataJSON();
        expect(request).toMatchObject({ payment_method_id: "agreement", order: { total_minor: 250, currency: "EUR", external_reference: "saved-quote" } });
        expect(request.order.capture_method).toBeUndefined();
        savedRequests.push(request);
        return r.fulfill({ json: { attempt_id: "attempt", status: "action_required" } });
      }
      writes.push([path, r.request().postDataJSON()]);
      if (path.endsWith("/custom-checkouts")) {
        expect(r.request().headers()["idempotency-key"]).toBe("checkout-retry");
        return r.fulfill({ status: 201, json: { order_id: "order", url: "https://checkout.example.test/" } });
      }
      if (path.endsWith("/postpaid")) {
        expect(r.request().method()).toBe("PUT");
        approval = { ...r.request().postDataJSON(), version: 1, exposure: {
          reserved_minor: "300", uninvoiced_minor: "500", invoiced_minor: "2000", total_minor: "2800",
          overdue_minor: "800", grace_ends_at: "2026-03-09T00:00:00Z", restricted: true,
        } };
      }
      return r.fulfill({ status: 204 });
    }
    if (path.endsWith("/invoices")) return r.fulfill({ json: { items: [{
      id: "older", number: "INV-20", status: "overdue", source: "accounting", external_id: "record-20",
      issued_on: "2026-02-01", due_on: "2026-03-01", currency: "EUR", gross_minor: "800", open_minor: "800", paid_minor: "0",
      credited_minor: "0", waived_minor: "0",
    }, {
      id: "original", number: "INV-21", status: "partially_paid", source: "accounting", external_id: "record-21",
      issued_on: "2026-03-01", due_on: "2026-04-01", currency: "EUR", gross_minor: "2200", open_minor: "1200", paid_minor: "700",
      credited_minor: "200", waived_minor: "100",
    }], next_cursor: null } });
    if (path.endsWith("/postpaid")) return r.fulfill({ json: approval });
    if (path.endsWith("/credits")) return r.fulfill({ json: { totals: [], items: [] } });
    if (path.endsWith("/payments")) {
      const filter = new URL(r.request().url()).searchParams;
      expect(filter.get("subject_type")).toBe(customer.subject_type);
      expect(filter.get("subject_id")).toBe(customer.subject_id);
      return r.fulfill({ json: { items: [{
        id: "payment", authorization_snapshot_id: "snapshot", customer_name: customer.name,
        authorization_status: "captured", authorized_minor: 10000, captured_minor: 7500,
        released_minor: 2500, capturable_minor: 0, currency: "EUR", expiry_action: "release",
        capture_before: "2030-01-01T10:00:00Z",
      }] } });
    }
    if (path.endsWith("/payment-choices")) {
      if (writes.length < 6) return r.fulfill({ json: { version: 1, allowlist: ["postpaid"] } });
      return r.fulfill({ json: {
        version: 3, allowlist: ["postpaid"], default_expiry_action: "capture", allow_capture_on_expiry: true,
        custom_checkout_limits: [{ currency: "EUR", minimum_minor: 50, maximum_minor: 5000, allow_manual_capture: manual, allow_partial_capture: manual, saved_charges_enabled: true }],
      } });
    }
    if (writes.length >= 6) return r.fulfill({ json: { items: [{ ...customer, merchant_id: "seller", can_charge_catalog: true,
      address: { id: "address", version: 2, line1: "Example", city: "Berlin", postal_code: "10115", country_code: "DE" },
    }] } });
    if (writes.length >= 3) return r.fulfill({ json: { items: [{ ...customer, merchant_id: "01900000-0000-7000-8000-000000000314" }] } });
    return r.fulfill({ json: { items: [customer], next_cursor: null } });
  });
  await page.goto(`/?context=application&organization_id=${org}&application_id=${app}&section=billing&resource=billing%2Fcustomers`);
  await page.getByLabel("Find a customer").fill("Example");
  const search = page.waitForRequest(r => r.url().endsWith("/customers?q=Example"));
  await page.getByRole("button", { name: "Search customers" }).click();
  await search;
  await page.getByText("Application payment choices", { exact: false }).click();
  await expect(page.getByRole("switch", { name: "Postpaid" })).toBeChecked();
  await page.getByRole("switch", { name: "Direct" }).check();
  await page.getByRole("button", { name: "Save application choices" }).click();
  await expect.poll(() => writes[0]).toEqual([base + "/billing/payment-choices", {
    version: 1, allowlist: ["direct", "postpaid"], default_expiry_action: "release", allow_capture_on_expiry: false,
  }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await expect(page.getByText(/Tax ID: /)).toContainText("****");
  const history = page.getByLabel("Invoice history");
  for (const value of ["INV-21", "partially paid", "record-21", "Due 2026-04-01", "EUR 2200 total", "1200 open", "700 paid", "200 credited", "100 waived"]) {
    await expect(history).toContainText(value);
  }
  await expect(page.getByText(/Authorized 10000 .* Captured 7500 .* Released 2500/)).toBeVisible();
  await expect(page.getByText(/Provider deadline:/)).toContainText("2030-01-01T10:00:00Z");
  await page.getByLabel("Contact name").fill("Accounts");
  await page.getByRole("button", { name: "Save contact" }).click();
  const path = base + "/billing/customers/workspace/" + customer.subject_id;
  await expect.poll(() => writes[1]).toEqual([path, {
    version: 3, customer_type: "business", contact_name: "Accounts", legal_name: "Example business", billing_email: "billing@example.test",
  }]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await chooseSelect(page.locator("form[name=payment] .ui-select-trigger"), "prepaid");
  await page.getByRole("switch", { name: /Permit both/ }).check();
  await page.getByRole("button", { name: "Save payment options" }).click();
  await expect.poll(() => writes[2]).toEqual([path, {
    version: 3, default_strategy: "prepaid", permitted_strategies: ["direct", "prepaid"],
  }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await page.getByText("Postpaid billing · Off").click();
  await page.getByLabel("Currency", { exact: true }).fill("EUR");
  await chooseSelect(page.locator("form[name=postpaid] .ui-select-trigger"), "monthly");
  await page.getByLabel("Payment terms (days)").fill("30");
  await expect(page.getByRole("switch", { name: "Approve unlimited credit" })).not.toBeChecked();
  await page.getByRole("switch", { name: "Approve unlimited credit" }).check();
  await expect(page.getByRole("switch", { name: "Suspend overdue accounts" })).not.toBeChecked();
  await page.getByRole("switch", { name: "Suspend overdue accounts" }).check();
  await page.getByLabel("Decision reason").fill("Reviewed business");
  await page.getByRole("button", { name: "Save unlimited approval" }).click();
  await expect(page.getByLabel("Grace period (days)")).toBeFocused();
  await page.getByLabel("Grace period (days)").fill("7");
  await page.getByRole("button", { name: "Save unlimited approval" }).click();
  await expect.poll(() => writes[3]).toEqual([path + "/postpaid", {
    version: 0, approved: true, reason: "Reviewed business",
    terms: { currency: "EUR", invoice_cycle: "monthly", limit_mode: "unlimited", payment_terms_days: 30,
      suspension_enabled: true, grace_period_days: 7 },
  }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await expect(page.getByText("Postpaid billing · Approved")).toBeVisible();
  await expect(page.getByRole("button", { name: "Charge approved price", includeHidden: true })).toHaveCount(0);
  await chooseSelect(page.locator("form[name=payment] .ui-select-trigger"), "postpaid");
  await page.getByRole("button", { name: "Save payment options" }).click();
  await expect.poll(() => writes[4]).toEqual([path, {
    version: 3, default_strategy: "postpaid", permitted_strategies: ["direct", "postpaid"],
  }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await page.getByText("Postpaid billing · Approved").click();
  const exposure = page.getByLabel("Postpaid exposure");
  await expect(exposure).toBeVisible();
  for (const value of ["2800 total", "300 reserved", "500 uninvoiced", "2000 invoiced", "Remaining credit: Unlimited",
    "Overdue (gross): 800", "Grace ends 2026-03-09T00:00:00Z", "Postpaid access restricted"]) {
    await expect(exposure).toContainText(value);
  }
  await expect(history.getByRole("article").filter({ hasText: "INV-20 · overdue" })).toContainText("800 open");
  await expect(history.getByRole("article").filter({ hasText: "INV-21 · partially paid" })).toContainText("1200 open");
  await page.getByRole("switch", { name: "Revoke approval" }).check();
  await page.getByLabel("Decision reason").fill("Review ended");
  await page.getByRole("button", { name: "Confirm revocation" }).click();
  await expect.poll(() => writes[5]).toEqual([path + "/postpaid", {
    version: 1, approved: false, reason: "Review ended",
  }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await page.getByText("Payment-only Checkout", { exact: true }).click();
  const catalog = page.locator("details").filter({ hasText: "Saved catalog charges" });
  await catalog.locator("summary").click();
  for (const [label, value] of Object.entries({
    "Payment method ID": "method", "Price ID": "price", Reason: "Approved",
    "Purchase reference": "purchase", "Idempotency key": "charge-once",
  })) await catalog.getByLabel(label, { exact: true }).fill(value);
  await catalog.getByRole("button", { name: "Charge approved price" }).click();
  await expect(catalog.getByRole("status")).toContainText("original payer");
  await catalog.getByRole("button", { name: "Latest charges" }).click();
  await expect(catalog).toContainText("EUR 500 minor units");
  const form = page.locator("details").filter({ hasText: "Payment-only Checkout" });
  const fillOrder = async (reference: string, key: string) => {
    for (const [label, value] of Object.entries({
      "Order reference": reference, "Retry key": key, Reason: "Approved quote",
      "Success URL": "https://example.test/ok", "Cancel URL": "https://example.test/back",
      Description: "Setup", Quantity: "2", "Unit amount": "125", "Stripe tax code": "txcd_10000000",
      "Line tax": "0", "Approved total including tax (EUR)": "250",
    })) await form.getByLabel(label, { exact: true }).fill(value);
  };
  await fillOrder("saved-quote", "saved-retry");
  await expect(form.getByLabel("Use one-time saved agreement")).not.toBeChecked();
  await form.getByLabel("Use one-time saved agreement").check();
  await expect(form.getByRole("switch", { name: "Authorize card now, capture later" })).toHaveCount(0);
  await form.getByLabel("Approved payment method ID").fill("agreement");
  await form.getByRole("button", { name: "Charge approved order" }).click();
  await expect(form.getByRole("status")).toContainText("original payer");
  await expect(form.getByRole("button", { name: "Approve and create Checkout" })).toHaveCount(0);
  await form.getByRole("button", { name: "Reconcile payment" }).click();
  await expect.poll(() => savedRequests.length).toBe(2);
  expect(savedRequests[1]).toEqual(savedRequests[0]);
  await page.getByRole("button", { name: "Back to customers" }).click();
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await page.getByText("Payment-only Checkout", { exact: true }).click();
  const authorize = form.getByRole("switch", { name: "Authorize card now, capture later" });
  if (manual) {
    await expect(authorize).not.toBeChecked();
    await authorize.check();
    await expect(form.getByLabel("Use one-time saved agreement")).toHaveCount(0);
    await form.getByRole("switch", { name: "Allow one final partial capture" }).check();
    const agreement = form.getByRole("switch", { name: /payer agreed/ });
    await expect(agreement).not.toBeChecked();
    await agreement.check();
    await form.locator(".ui-select-trigger").nth(1).click();
    await expect(page.getByRole("option", { name: "SEPA Direct Debit" })).toHaveCount(0);
    await page.keyboard.press("Escape");
  } else {
    await expect(authorize).toHaveCount(0);
  }
  await fillOrder("quote", "checkout-retry");
  await form.getByRole("button", { name: "Approve and create Checkout" }).click();
  await expect(form.getByRole("link", { name: "Open Checkout" })).toHaveAttribute("href", "https://checkout.example.test/");
  await expect.poll(() => writes[6]).toEqual([base + "/billing/custom-checkouts", {
    merchant_id: "seller", subject_type: "workspace", subject_id: customer.subject_id, address_id: "address", address_version: 2,
    reason: "Approved quote", external_reference: "quote", payment_method: "card", total_minor: 250, currency: "EUR",
    ...(manual && { capture_method: "manual", allow_partial_capture: true, agree_to_expiry_capture: true }),
    success_uri: "https://example.test/ok", cancel_uri: "https://example.test/back",
    lines: [{ description: "Setup", quantity: 2, unit_amount_minor: 125, tax_minor: 0, tax_code: "txcd_10000000",
      currency: "EUR", tax_behavior: "inclusive" }],
  }]);

  await page.getByRole("button", { name: "Back to customers" }).click();
  await page.getByText("Application payment choices", { exact: false }).click();
  await page.getByRole("switch", { name: "Direct" }).check();
  await page.getByRole("button", { name: "Save application choices" }).click();
  await expect.poll(() => writes[7]).toEqual([base + "/billing/payment-choices", {
    version: 3, allowlist: ["direct", "postpaid"], default_expiry_action: "capture", allow_capture_on_expiry: true,
  }]);
});
