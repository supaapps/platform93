import { expect, test } from "@playwright/test";
import { chooseSelect } from "./select-control";

test("billing customers separate contact edits, application choice and account policy", async ({ page }) => {
  const org = "01900000-0000-7000-8000-000000000311";
  const app = "01900000-0000-7000-8000-000000000312";
  const customer = {
    subject_type: "workspace", subject_id: "01900000-0000-7000-8000-000000000313",
    name: "Example workspace", customer_type: "business", legal_name: "Example business",
    billing_email: "billing@example.test", version: 3, masked_tax_id: "****",
    permitted_strategies: ["direct"], default_strategy: "direct",
  };
  const writes: unknown[] = [];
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
    if (r.request().method() !== "GET") {
      writes.push([path, r.request().postDataJSON()]);
      return r.fulfill({ status: 204 });
    }
    if (path.endsWith("/payment-choices")) return r.fulfill({ json: { version: 0, allowlist: [] } });
    return r.fulfill({ json: { items: [customer], next_cursor: null } });
  });
  await page.goto(`/?context=application&organization_id=${org}&application_id=${app}&section=billing&resource=billing%2Fcustomers`);
  await page.getByLabel("Find a customer").fill("Example");
  const search = page.waitForRequest(r => r.url().endsWith("/customers?q=Example"));
  await page.getByRole("button", { name: "Search customers" }).click();
  await search;
  await page.getByText("Application payment choices", { exact: false }).click();
  await page.getByRole("switch", { name: "Direct" }).check();
  await page.getByRole("button", { name: "Save application choices" }).click();
  await expect.poll(() => writes[0]).toEqual([base + "/billing/payment-choices", { version: 0, allowlist: ["direct"] }]);
  await page.getByRole("button", { name: "Manage", exact: true }).click();
  await expect(page.getByText(/Tax ID: /)).toContainText("****");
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
});
