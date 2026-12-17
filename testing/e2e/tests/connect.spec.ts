import { expect, type Page, test } from "@playwright/test";

// Names are unique per run, so a retry against the same servers starts from nothing.
async function signIn(page: Page, prefix: string) {
  const name = `${prefix}-${Date.now()}`;
  await page.goto("/");
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText(`Signed in as ${name}`)).toBeVisible();
}

const row = (page: Page, connection: string) => page.locator(`tr[data-connection="${connection}"]`);

test("connects, refreshes and disconnects through the fake provider's consent screen", async ({ page }) => {
  await signIn(page, "alice");
  await expect(row(page, "linear").locator(".state")).toHaveText("Not connected");

  await page.getByRole("button", { name: "Connect linear" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Allow access?" })).toBeVisible();
  await page.getByRole("button", { name: "Allow" }).click();

  await expect(page.getByRole("status")).toHaveText("Connected linear.");
  await expect(row(page, "linear").locator(".state")).toHaveText("Connected");
  const firstExpiry = await row(page, "linear").locator(".expires").textContent();

  // The fake's tokens live two seconds; past half of that, the next token call refreshes.
  await page.waitForTimeout(1200);
  await page.getByRole("button", { name: "Use linear.search" }).click();
  await expect(page.getByRole("status")).toContainText("Got a token for linear.search");
  const refreshed = await page.getByRole("status").textContent();
  expect(refreshed).not.toContain(firstExpiry!);

  await page.goto("/");
  await page.getByRole("button", { name: "Disconnect linear" }).click();
  await expect(page.getByRole("status")).toHaveText("Disconnected linear (revoked at provider).");
  await expect(row(page, "linear").locator(".state")).toHaveText("Not connected");

  await page.getByRole("button", { name: "Use linear.search" }).click();
  await expect(page.getByRole("status")).toContainText("Refused (not_connected)");
});

test("sends the person back with an error when they click Deny", async ({ page }) => {
  await signIn(page, "bob");
  await page.getByRole("button", { name: "Connect linear" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByRole("status")).toHaveText("Couldn't connect linear: access_denied.");
  await expect(row(page, "linear").locator(".state")).toHaveText("Not connected");
});

test("connects an API-key provider through the form", async ({ page }) => {
  await signIn(page, "carol");
  await page.getByRole("button", { name: "Connect posthog" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("API Key").fill("phx_e2e");
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByRole("status")).toHaveText("Connected posthog.");
  await page.getByRole("button", { name: "Use posthog.query" }).click();
  await expect(page.getByRole("status")).toContainText("Got a token for posthog.query");
});
