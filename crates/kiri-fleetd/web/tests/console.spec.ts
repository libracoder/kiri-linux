import { expect, test, type Page } from "@playwright/test";

const ALL_ROUTES = [
  "#overview",
  "#overview/capacity",
  "#overview/usage",
  "#overview/activity",
  "#nodes",
  "#nodes/cards",
  "#containers",
  "#containers/new",
  "#stacks",
  "#stacks/deploy",
  "#stacks/secrets",
  "#stacks/routes",
  "#vms",
  "#vms/templates",
  "#vms/new",
  "#storage",
  "#storage/disks",
  "#storage/content",
  "#backups",
  "#backups/etcd",
  "#network",
  "#network/firewall",
  "#network/interfaces",
  "#kubernetes",
  "#kubernetes/upgrades",
  "#kubernetes/backups",
  "#pairing",
  "#pairing/new",
  "#pairing/tokens",
  "#pairing/boot",
  "#observe",
  "#observe/flows",
  "#observe/alerts",
  "#observe/rules",
  "#observe/gpus",
  "#access",
  "#access/api",
  "#access/certs",
  "#access/audit",
  "#settings",
  "#settings/appearance",
  "#settings/controller",
];

const MOBILE_ROUTES = [
  "#overview",
  "#nodes",
  "#containers/new",
  "#vms/new",
  "#kubernetes",
  "#observe/alerts",
  "#settings",
];

function attachGuards(page: Page) {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const cspViolations: string[] = [];
  const externalRequests: string[] = [];

  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("request", (req) => {
    const url = req.url();
    if (
      url.startsWith("http://") ||
      url.startsWith("https://")
    ) {
      const u = new URL(url);
      if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") {
        externalRequests.push(url);
      }
    }
  });

  async function installCspListener() {
    await page.addInitScript(() => {
      const list: string[] = [];
      (window as unknown as { __csp?: string[] }).__csp = list;
      document.addEventListener("securitypolicyviolation", (e) => {
        list.push(`${e.violatedDirective}: ${e.blockedURI}`);
      });
    });
  }

  async function assertClean(context: string) {
    const csp = await page.evaluate(
      () => (window as unknown as { __csp?: string[] }).__csp ?? [],
    );
    cspViolations.push(...csp);
    expect(pageErrors, `pageerror on ${context}`).toEqual([]);
    expect(consoleErrors, `console.error on ${context}`).toEqual([]);
    expect(cspViolations, `CSP violations on ${context}`).toEqual([]);
    expect(externalRequests, `off-localhost requests on ${context}`).toEqual([]);
  }

  return { installCspListener, assertClean };
}

async function assertNoHorizontalOverflow(page: Page, context: string) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(
    scrollWidth,
    `horizontal overflow on ${context}: scrollWidth=${scrollWidth} > clientWidth=${clientWidth}`,
  ).toBeLessThanOrEqual(clientWidth + 2);
}

for (const theme of ["dark", "light"] as const) {
  test(`desktop route sweep renders cleanly in ${theme} mode`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const guards = attachGuards(page);
    await guards.installCspListener();

    await page.addInitScript((t) => {
      localStorage.setItem("kiri_fleet_theme", t);
    }, theme);

    await page.goto("/?demo=1#overview", { waitUntil: "networkidle" });
    await expect(page.locator("#p-home")).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);

    for (const hash of ALL_ROUTES) {
      await page.evaluate((h) => {
        window.location.hash = h;
      }, hash);
      await page.waitForTimeout(60);
      await expect(page.locator("section.page.on")).toBeVisible();
      await assertNoHorizontalOverflow(page, `${theme} 1440px ${hash}`);
    }

    await guards.assertClean(`${theme} desktop sweep`);
  });
}

test("mobile 390px viewport has zero overflow and zero errors", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#overview", { waitUntil: "networkidle" });
  for (const hash of MOBILE_ROUTES) {
    await page.evaluate((h) => {
      window.location.hash = h;
    }, hash);
    await page.waitForTimeout(80);
    await expect(page.locator("section.page.on")).toBeVisible();
    await assertNoHorizontalOverflow(page, `mobile 390px ${hash}`);
  }

  await guards.assertClean("mobile sweep");
});

test("overview shows top 2 full-width alerts with out-link to alerts and persists Silver/Black rack finish", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#overview", { waitUntil: "networkidle" });

  // Top 2 alerts render as full-width rows with a header link navigating to all issues.
  const alertButtons = page.locator(".needs .bn-grid .bn");
  await expect(alertButtons).toHaveCount(2);
  const viewAll = page.getByRole("button", { name: /view all 4 issues/i });
  await expect(viewAll).toBeVisible();

  // Switch rack to Silver and confirm brushed grain + persistence across reload.
  const silverBtn = page.getByRole("button", { name: /silver rack/i });
  const blackBtn = page.getByRole("button", { name: /black rack/i });
  await expect(blackBtn).toHaveAttribute("aria-pressed", "true");
  await silverBtn.click();
  await expect(silverBtn).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("svg defs pattern#hw-grain")).toHaveCount(1);

  await page.reload({ waitUntil: "networkidle" });
  await expect(page.getByRole("button", { name: /silver rack/i })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.locator("svg defs pattern#hw-grain")).toHaveCount(1);

  // Switch back to Black.
  await page.getByRole("button", { name: /black rack/i }).click();
  await expect(page.getByRole("button", { name: /black rack/i })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await expect(page.locator("svg defs pattern#hw-grain")).toHaveCount(0);

  // Clicking "View all 4 issues" navigates to #observe/alerts where Fleet issues also cap at 2 rows.
  await page.getByRole("button", { name: /view all 4 issues/i }).click();
  await expect(page.locator("#p-observe")).toBeVisible();
  const fleetIssues = page.locator("#p-observe .bn-grid .bn");
  await expect(fleetIssues).toHaveCount(2);
  await page.getByRole("button", { name: /show all 3/i }).click();
  await expect(fleetIssues).toHaveCount(3);
  await page.getByRole("button", { name: /show top 2/i }).click();
  await expect(fleetIssues).toHaveCount(2);

  await guards.assertClean("overview alerts and rack finish");
});

test("run container form enforces explicit consent for non-loopback plain HTTP registries", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#containers/new", { waitUntil: "networkidle" });
  await expect(page.locator("section.page.on")).toBeVisible();

  // Open the registry source dropdown inside the image input and pick Custom.
  const sourceBtn = page.getByRole("button", { name: /registry|docker hub/i }).first();
  await sourceBtn.click();
  await page.getByRole("option", { name: /custom/i }).click();

  // Fill a non-loopback plain HTTP custom registry address.
  const hostInput = page.getByPlaceholder(/registry\.internal/i);
  await expect(hostInput).toBeVisible();
  await hostInput.fill("http://10.0.0.50:5000");

  // Explicit HTTP consent checkbox must appear and default to unchecked.
  const httpConsent = page.getByRole("checkbox", { name: /unencrypted http|plain http/i });
  await expect(httpConsent).toBeVisible();
  await expect(httpConsent).not.toBeChecked();

  await guards.assertClean("containers registry HTTP consent");
});

test("create VM view lists Linux guests only without Windows presets", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#vms/new", { waitUntil: "networkidle" });
  await expect(page.getByRole("button", { name: /Ubuntu Server/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Debian/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Rocky Linux/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Alpine Linux/i })).toBeVisible();
  await expect(page.getByText(/Windows Server|Windows 11/i)).toHaveCount(0);

  await guards.assertClean("create VM presets");
});

test("viewer role hides or disables admin mutation controls", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1&role=viewer#overview", { waitUntil: "networkidle" });
  await expect(page.locator("#p-home")).toBeVisible();

  // Top bar Create VM / Pair node buttons should be hidden or disabled for viewers.
  const createVmBtn = page.getByRole("button", { name: /create vm/i });
  if ((await createVmBtn.count()) > 0) {
    await expect(createVmBtn.first()).toBeDisabled();
  }
  const pairBtn = page.getByRole("button", { name: /pair node/i });
  if ((await pairBtn.count()) > 0) {
    await expect(pairBtn.first()).toBeDisabled();
  }

  await guards.assertClean("viewer RBAC");
});

test("stylesheets serialize cleanly through CSSOM without empty shorthand longhands", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#overview", { waitUntil: "networkidle" });
  const brokenRules = await page.evaluate(() => {
    const out: string[] = [];
    for (const sheet of Array.from(document.styleSheets)) {
      let rules: CSSRuleList;
      try {
        rules = sheet.cssRules;
      } catch {
        continue;
      }
      for (const rule of Array.from(rules)) {
        if (rule.cssText.includes(": ;")) out.push(rule.cssText);
      }
    }
    return out;
  });

  expect(
    brokenRules,
    "CSS rules using var() shorthands with sub-property overrides lose properties in CSSOM serialization",
  ).toEqual([]);
  await guards.assertClean("cssom serialization");
});

test("nodes table renders horizontal progress meters for CPU and memory", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const guards = attachGuards(page);
  await guards.installCspListener();

  await page.goto("/?demo=1#nodes", { waitUntil: "networkidle" });
  await expect(page.locator("#p-machines tbody tr").first()).toBeVisible();
  await expect(page.locator("#p-machines tbody .mini")).toHaveCount(0);
  const meters = page.locator("#p-machines tbody .mt .bar");
  expect(await meters.count()).toBeGreaterThanOrEqual(2);

  await guards.assertClean("nodes table meters");
});
