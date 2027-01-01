import { expect, test } from "@playwright/test";

test("admin reads customer credits by unit without mixing pages or subjects", async ({ page }) => {
  const org = "01900000-0000-7000-8000-000000000311";
  const app = "01900000-0000-7000-8000-000000000312";
  const application = { id: app, name: "Example", organization_id: org, slug: "example", version: 1 };
  const base = "/v1/control/applications/" + app;
  const customer = (subject_type: string, subject_id: string) => ({
    subject_type, subject_id,
    name: "Example " + subject_type, customer_type: "individual", version: 1,
    default_strategy: "prepaid", permitted_strategies: ["prepaid"],
  });
  const workspace = customer("workspace", "01900000-0000-7000-8000-000000000313");
  const user = customer("user", "01900000-0000-7000-8000-000000000314");
  const cursor = "01900000-0000-7000-8000-000000000315";
  let fail = true;
  await page.route("**/v1/setup/status", r => r.fulfill({ json: { available: false } }));
  await page.route("**/v1/control/daily-statistics*", r => r.fulfill({ json: {
    tracking_started_at: "2026-01-01T00:00:00Z", items: [],
  } }));
  await page.route("**/v1/control/organizations?*", r => r.fulfill({ json: {
    items: [{ id: org, name: "Organization", role: "admin" }],
  } }));
  await page.route(`**/v1/control/organizations/${org}/applications?*`, r => r.fulfill({ json: { items: [application] } }));
  await page.route(`**${base}`, r => r.fulfill({ json: application }));
  await page.route(`**${base}/**`, r => {
    const url = new URL(r.request().url());
    expect(r.request().method()).toBe("GET");
    if (url.pathname.endsWith("/payment-choices")) return r.fulfill({ json: { version: 0, allowlist: [] } });
    if (url.pathname.endsWith("/invoices")) return r.fulfill({ json: { items: [], next_cursor: null } });
    if (url.pathname.endsWith("/payments")) return r.fulfill({ json: { items: [], next_cursor: null } });
    if (!url.pathname.endsWith("/credits")) return r.fulfill({ json: { items: [workspace, user] } });
    if (url.pathname === base + "/billing/customers/user/" + user.subject_id + "/credits") {
      return r.fulfill({ json: { totals: [], items: [] } });
    }
    expect(url.pathname).toBe(base + "/billing/customers/workspace/" + workspace.subject_id + "/credits");
    if (fail) {
      fail = false;
      return r.fulfill({ status: 503, json: { code: "credit_unavailable" } });
    }
    const older = url.searchParams.has("cursor");
    if (older) expect(url.searchParams.get("cursor")).toBe(cursor);
    return r.fulfill({ json: {
      totals: [
        { unit: "MONEY_EUR", precision: 2, available: "9007199254740993", reserved: "5", consumed: "100" },
        { unit: "UNIT_EUR", precision: 0, available: "180", reserved: "0", consumed: "320" },
      ],
      items: [{ id: older ? "older" : cursor, kind: older ? "reservation" : "charge",
        unit: "UNIT_EUR", amount: older ? "500" : "320", created_at: "2026-10-13T10:00:00Z" }],
      next_cursor: older ? undefined : cursor,
    } });
  });
  await page.goto(`/?context=application&organization_id=${org}&application_id=${app}&section=billing&resource=billing%2Fcustomers`);
  const manage = page.getByRole("button", { name: "Manage", exact: true });
  await manage.first().click();
  await page.getByText("Prepaid credit history").click();
  await expect(page.getByText(/Could not load credit history/)).toBeVisible();
  await page.getByRole("button", { name: "Refresh credits" }).click();
  const balances = page.getByRole("region", { name: "Credit balances" });
  await expect(balances.locator("dt")).toHaveText(["available", "reserved", "consumed", "available", "reserved", "consumed"]);
  await expect(balances.locator("dd")).toHaveText(["90071992547409.93", "0.05", "1.00", "180", "0", "320"]);
  await expect(balances.getByText("EUR (currency)", { exact: true })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await balances.getByRole("button", { name: "Older movements" }).click();
  await expect(balances.getByText("500 EUR (service)")).toBeVisible();
  await expect(balances.getByText("320 EUR (service)")).toBeVisible();
  await expect(balances.locator("dd")).toHaveCount(6);
  expect(await balances.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.getByRole("button", { name: "Back to customers" }).click();
  await manage.last().click();
  await page.getByText("Prepaid credit history").click();
  await expect(balances.getByText("No prepaid accounts for this customer.")).toBeVisible();
  await expect(balances.locator("dd")).toHaveCount(0);
});
