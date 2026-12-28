import { expect, test as base, type Page } from "@playwright/test";

/* Every test here also fails on a page error, a console error, a blocked resource or a request that leaves this machine. */
const test = base.extend<{ guards: void }>({
  guards: [
    async ({ page }, use) => {
      const bad: string[] = [];
      page.on("pageerror", (e) => bad.push(`page error: ${e.message}`));
      page.on("console", (m) => {
        if (m.type() === "error") bad.push(`console error: ${m.text()}`);
      });
      page.on("request", (r) => {
        const u = new URL(r.url());
        if (/^https?:$/.test(u.protocol) && !["127.0.0.1", "localhost"].includes(u.hostname)) bad.push(`off-machine request: ${r.url()}`);
      });
      await use();
      expect(bad).toEqual([]);
    },
    { auto: true },
  ],
});

const open = async (page: Page, hash: string, role = ""): Promise<void> => {
  await page.goto(`/?demo=1${role && `&role=${role}`}${hash}`, { waitUntil: "networkidle" });
  await expect(page.locator("#p-stacks")).toBeVisible();
};
const row = (page: Page, name: string) => page.locator("#p-stacks tbody tr").filter({ hasText: name });
const COMPOSE = `name: guestbook
services:
  web:
    image: ghcr.io/example/guestbook:1.4.0
    ports: ["8080:80"]
    environment:
      LOG_LEVEL: \${LOG_LEVEL}
      SMTP_PASSWORD: change-me
    deploy:
      replicas: 2
    x-kiri:
      domains: ["guestbook.example.com:80"]
  tools:
    image: alpine:3.21
    profiles: [debug]
`;

test("stacks list opens a drawer, scales a service and rolls back", async ({ page }) => {
  await open(page, "#stacks");
  await expect(page.locator("#stack-facts")).toContainText("Edge is on generation");
  for (const name of ["shop-api", "ml-inference", "nightly-backup"]) await expect(row(page, name)).toContainText("Steady");
  await expect(row(page, "shop-api")).toContainText("6 of 6");

  await page.getByRole("searchbox", { name: "Filter stacks" }).fill("llm.example");
  await expect(row(page, "shop-api")).toHaveCount(0);
  await expect(row(page, "ml-inference")).toHaveCount(1);
  await page.getByRole("button", { name: "Clear search" }).click();

  await row(page, "shop-api").click();
  await expect(page).toHaveURL(/#stacks\?stack=shop-api$/);
  const drawer = page.locator("#drawer");
  await expect(drawer).toContainText("ghcr.io/example/shop-api:2.8.1");
  await expect(drawer).toContainText("3 of 3 running");

  await drawer.getByRole("textbox", { name: "Replicas of api" }).fill("99");
  await expect(drawer.getByRole("button", { name: "Scale", exact: true }).first()).toBeDisabled();
  await drawer.getByRole("textbox", { name: "Replicas of api" }).fill("4");
  await drawer.getByRole("button", { name: "One replica more for api" }).click();
  await drawer.getByRole("button", { name: "Scale", exact: true }).first().click();
  await expect(page.locator(".toast")).toContainText("api is scaling to 5 replicas");
  await expect(drawer).toContainText("5 of 5 running", { timeout: 15_000 });

  await drawer.getByRole("tab", { name: /Tasks/ }).click();
  await expect(page).toHaveURL(/tab=tasks/);
  await expect(drawer.locator("tbody tr")).toHaveCount(8);
  await drawer.getByRole("tab", { name: "Events" }).click();
  await expect(drawer).toContainText("scaled api to 5 replica(s)");
  await expect(drawer).toContainText("Exit code 137");
  await drawer.getByRole("tab", { name: "Spec" }).click();
  await expect(drawer.locator("pre")).toContainText('"shop-api"');

  await drawer.getByRole("button", { name: "Roll back" }).click();
  const modal = page.locator(".modal.on");
  await expect(modal).toContainText("shop-api:2.8.0");
  await modal.getByRole("button", { name: "Roll back", exact: true }).click();
  await expect(page.locator(".toast")).toContainText("rolling back to revision 2");
  await expect(drawer).toContainText("Revision 3, moving to 4");
  await drawer.getByRole("tab", { name: "Overview" }).click();
  await expect(drawer).toContainText("Revision 4", { timeout: 15_000 });
  await expect(drawer).toContainText("ghcr.io/example/shop-api:2.8.0");
  await expect(drawer).toContainText("3 of 3 running");
});

test("compose file is analyzed, planned, deployed and removed", async ({ page }) => {
  await open(page, "#stacks/deploy");
  const answer = page.locator("#stack-result"), yaml = page.getByRole("textbox", { name: "Compose file" });
  await page.getByRole("button", { name: "Analyze migration" }).click();
  await expect(page.locator("#p-stacks")).toContainText("Paste a Compose file first");

  // A file that cannot run says what to fix and cannot be deployed.
  await yaml.fill("name: broken\nservices:\n  web:\n    build: .\n    volumes: [\"./src:/app\"]\n");
  await page.getByRole("button", { name: "Analyze migration" }).click();
  await expect(answer).toContainText("2 problems to fix");
  await expect(answer).toContainText("services.web.build");
  await expect(answer).toContainText("Fix: Build and push the image");
  await expect(page.getByRole("button", { name: "Deploy stack" })).toBeDisabled();

  await yaml.fill(COMPOSE);
  await expect(answer).not.toContainText("services.web.build");
  await page.getByRole("textbox", { name: ".env values" }).fill("# comment\nLOG_LEVEL=debug");
  await page.getByRole("button", { name: "Analyze migration" }).click();
  await expect(answer).toContainText("Ready to deploy");
  await expect(page.locator("#stack-diagnostics")).toContainText("services.web.environment.SMTP_PASSWORD");
  await expect(page.locator("#stack-diagnostics")).toContainText("profiles is active: debug");
  await expect(page.locator("#stack-candidates")).toContainText("kirictl stack secret set smtp_password --from-stdin");
  await expect(answer.locator("pre")).toContainText('LOG_LEVEL: "debug"');

  await page.getByRole("button", { name: "Dry-run plan" }).click();
  await expect(page.locator("#stack-plan")).toContainText("web");
  await expect(page.locator("#stack-plan")).toContainText("Create");
  await expect(page.locator("#stack-plan")).not.toContainText("tools");

  await page.getByRole("button", { name: "Deploy stack" }).click();
  await expect(page).toHaveURL(/#stacks\?stack=guestbook$/);
  await expect(page.locator(".toast")).toContainText("guestbook is rolling out revision 1");
  const drawer = page.locator("#drawer");
  await expect(drawer).toContainText("2 of 2 running", { timeout: 15_000 });
  await expect(drawer).toContainText("Steady", { timeout: 15_000 });
  await drawer.getByRole("tab", { name: "Spec" }).click();
  await expect(drawer).toContainText("1 setting hidden");
  await expect(drawer).not.toContainText("change-me");

  await drawer.getByRole("button", { name: "Close" }).click();
  await expect(row(page, "guestbook")).toContainText("guestbook.example.com");

  // Planning the same stack again shows only what differs.
  await page.evaluate(() => { window.location.hash = "#stacks/deploy"; });
  await yaml.fill(COMPOSE.replace("replicas: 2", "replicas: 3"));
  await page.getByRole("textbox", { name: ".env values" }).fill("LOG_LEVEL=debug");
  await page.getByRole("button", { name: "Dry-run plan" }).click();
  await expect(page.locator("#stack-plan")).toContainText("Scale", { timeout: 15_000 });

  await page.evaluate(() => { window.location.hash = "#stacks"; });
  await row(page, "guestbook").getByRole("button", { name: "Actions for guestbook" }).click();
  await page.getByRole("menuitem", { name: "Remove" }).click();
  await page.locator(".modal.on").getByRole("button", { name: "Remove stack" }).click();
  await expect(row(page, "guestbook")).toHaveCount(0);
});

test("secret values never reach the page and a secret in use cannot be deleted", async ({ page }) => {
  const plain = "correct-horse-battery-9431";
  const nowhere = async (): Promise<void> => {
    await expect(page.getByLabel("Value", { exact: true }).first()).toHaveValue("");
    const seen = await page.evaluate((v) => document.documentElement.outerHTML.includes(v) || location.href.includes(v) || JSON.stringify({ ...localStorage, ...sessionStorage }).includes(v) || [...document.querySelectorAll("input,textarea")].some((e) => (e as HTMLInputElement).value.includes(v)), plain);
    expect(seen, "secret value left in the page").toBe(false);
  };
  await open(page, "#stacks/secrets");
  const list = page.locator("#secret-list");
  await expect(list).toContainText("sha256:");

  await page.getByLabel("Name", { exact: true }).fill("smtp_password");
  const value = page.getByLabel("Value", { exact: true });
  await expect(value).toHaveAttribute("type", "password");
  await value.fill(plain);
  await page.getByRole("button", { name: "Save secret" }).click();
  await expect(page.locator(".toast")).toContainText("smtp_password saved as version 1");
  await expect(row(page, "smtp_password")).toContainText("v1");
  await expect(row(page, "smtp_password")).toContainText(`${plain.length} B`);
  await nowhere();

  await row(page, "smtp_password").getByRole("button").click();
  await page.getByRole("menuitem", { name: "Rotate" }).click();
  const modal = page.locator(".modal.on");
  await modal.getByLabel("Value", { exact: true }).fill(plain);
  await modal.getByRole("button", { name: "Save secret" }).click();
  await expect(modal).toHaveCount(0);
  await expect(row(page, "smtp_password")).toContainText("v2");
  await nowhere();

  const remove = async (name: string): Promise<void> => {
    await row(page, name).getByRole("button").click();
    await page.getByRole("menuitem", { name: "Delete" }).click();
    await page.locator(".modal.on").getByRole("button", { name: "Delete secret" }).click();
  };
  await remove("db_password");
  await expect(page.locator(".toast")).toContainText('secret "db_password" is still referenced by stack');
  await expect(row(page, "db_password")).toHaveCount(1);
  await remove("smtp_password");
  await expect(row(page, "smtp_password")).toHaveCount(0);
});

test("routes and nodes show the route generation and toggle a cordon", async ({ page }) => {
  await open(page, "#stacks/routes");
  await expect(page.locator("#stack-routes")).toContainText("Edge is on generation 41");
  await expect(row(page, "api.shop.example.com")).toContainText(/10\.88\.\d+\.\d+:8080/);
  const node = page.locator("#stack-nodes tbody tr").filter({ hasText: "fra-metal-01" });
  await expect(node).toContainText("Healthy");
  await node.getByRole("button", { name: "Cordon fra-metal-01" }).click();
  await expect(node).toContainText("Cordoned");
  await node.getByRole("button", { name: "Uncordon fra-metal-01" }).click();
  await expect(node).toContainText("Healthy");
});

test("viewer can look at stacks but not change them or see digests", async ({ page }) => {
  await open(page, "#stacks", "viewer");
  await expect(page.getByRole("button", { name: "Deploy stack" })).toBeDisabled();
  await row(page, "shop-api").getByRole("button", { name: "Actions for shop-api" }).click();
  for (const name of ["Scale", "Roll back", "Remove"]) await expect(page.getByRole("menuitem", { name })).toBeDisabled();
  await page.getByRole("menuitem", { name: "Open" }).click();
  const drawer = page.locator("#drawer");
  await expect(drawer).toContainText("3 of 3 running");
  await expect(drawer.getByRole("button", { name: /scale|replica|roll back|remove/i })).toHaveCount(0);
  await expect(drawer.getByRole("textbox")).toHaveCount(0);
  await drawer.getByRole("tab", { name: "Spec" }).click();
  await expect(drawer).toContainText("db_password v2");
  await expect(drawer).not.toContainText("sha256:");

  await open(page, "#stacks/deploy", "viewer");
  await expect(page.locator("#p-stacks")).toContainText("signed in as a viewer");
  await expect(page.getByRole("textbox", { name: "Compose file" })).toBeDisabled();
  for (const name of ["Analyze migration", "Dry-run plan", "Deploy stack"]) await expect(page.getByRole("button", { name })).toBeDisabled();

  await open(page, "#stacks/secrets", "viewer");
  await expect(row(page, "db_password")).toContainText("v2");
  await expect(page.locator("#p-stacks")).not.toContainText("sha256:");
  await expect(page.getByRole("button", { name: /save secret|actions for/i })).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  await open(page, "#stacks/routes", "viewer");
  await expect(page.locator("#stack-nodes tbody tr")).toHaveCount(5);
  await expect(page.getByRole("button", { name: /cordon/i })).toHaveCount(0);
});

test("stacks pages fit a 390px phone without overflow", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, "#stacks");
  const fits = async (where: string): Promise<void> => {
    const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(over, `horizontal overflow on ${where}`).toBeLessThanOrEqual(0);
  };
  for (const hash of ["#stacks", "#stacks/deploy", "#stacks/secrets", "#stacks/routes", ...["overview", "tasks", "events", "compose"].map((t) => `#stacks?stack=shop-api&tab=${t}`)]) {
    await page.evaluate((h) => { window.location.hash = h; }, hash);
    await expect(page.locator(hash.includes("?") ? "#drawer .tabs" : "#p-stacks .tabs-h")).toBeVisible();
    await page.waitForTimeout(100);
    await fits(hash);
  }
  await page.evaluate(() => { window.location.hash = "#stacks/deploy"; });
  await page.getByRole("textbox", { name: "Compose file" }).fill(COMPOSE);
  for (const name of ["Analyze migration", "Dry-run plan"]) {
    await page.getByRole("button", { name }).click();
    await expect(page.locator("#stack-diagnostics")).toBeVisible();
    await fits(name);
  }
});
