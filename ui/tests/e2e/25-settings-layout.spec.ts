// REQ: API-005, API-002, OPS-005 (ADR-294, M61) — the Settings page: the one-row settings are rows inside the status card they
// control, the Git notice is drawn once for them, and the tab strip wraps on a phone. The test server is the real one (the
// admin is made by the first spec; run alone, `beforeAll` makes it from the setup token, as 14-backup-tab.spec.ts does).
import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };

test.beforeAll(async ({ browser }) => {
  const context = await browser.newContext({ baseURL: test.info().project.use.baseURL });
  const page = await context.newPage();
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to TelltaleDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in', exact: true }))).toBeVisible();
  if (await welcome.isVisible()) {
    const token = readFileSync(join(UI, '.e2e/data/setup-token'), 'utf8').trim();
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
  }
  await context.close();
});

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

/** Where the configuration comes from, as `/cluster` and `/system/info` say it (the same answers 21-config-parity.spec.ts gives). */
async function source(page: Page, s: { authority: string | null; nodeSource?: string }) {
  const node = {
    behindSeconds: null, cacheEntries: 1200, cacheHitPercent: 61.5, certExpiresAt: null, configLag: 0, configSeq: 42, configSource: s.nodeSource ?? 'file', connected: true,
    eligible: true, ephemeral: false, host: null, kubeNode: null, lastSeenSecondsAgo: 1, link: 'direct', maintenance: null, pod: null, protocol: 3, qps: 4.2,
    querySharePercent: 33, ready: true, restarts: 0, rttMs: 1.4, servfailPercent: 0.2, sourceCommit: null, startedAt: '2026-11-24T22:00:00Z', thisNode: true, up: true,
    upstreamP90Ms: 21, uptimeSeconds: 86_400, version: '0.13.0', witness: false, nodeId: 'n-aaaa1111', site: 'homelab', role: 'primary',
  };
  await page.route('**/api/v1/cluster', (r) =>
    r.fulfill({
      json: {
        authority: s.authority, checks: [], clusterId: 'c-home', conflicts: [], enabled: true, events: [], healthy: true, host: null, name: 'home', newestConfigSeq: 42,
        rollout: null, source: null, thisNode: 'n-aaaa1111', nodes: [node],
      },
    }),
  );
  await page.route('**/api/v1/system/info', async (r) => {
    const res = await r.fetch();
    return r.fulfill({ response: res, json: { ...(await res.json()), configSource: s.nodeSource ?? 'file' } });
  });
}

const ROWS = [
  ['system-card', 'listen_interfaces', 'Network interfaces', null],
  ['updates', 'updates', 'Update checks', 'updates'],
  ['updates', 'outbound_proxy', 'Outbound proxy', 'config-sources'],
  ['probes', 'probe', 'Listener probe settings', 'probes'],
] as const;

test('api_005 the one-row editors are rows inside their status cards and keep their test ids', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [card, kind, title] of ROWS) {
    const host = page.getByTestId(card);
    const row = host.getByTestId(`editor-${kind}`);
    await expect(row, `${kind} sits inside ${card}`).toBeVisible();
    // A row, not a card of its own, and no table in it (the card around it may have one: 5-each-keys.spec.ts counts its cells).
    await expect(row.locator('section.card, table')).toHaveCount(0);
    expect(await row.evaluate((e) => e.matches('section'))).toBe(false);
    // One heading, named by the group; the entry shows its source badge.
    await expect(row.getByRole('heading', { name: title })).toHaveCount(1);
    await expect(row).toHaveAttribute('aria-labelledby', `erow-${kind}`);
    await expect(row.getByTestId('entry-row').first().locator('.badge').first()).toHaveText('config file');
    // Edit opens the form drawer, and Escape closes it.
    const edit = row.getByRole('button', { name: 'Edit', exact: true });
    await expect(edit).toHaveAttribute('aria-describedby', `erow-${kind}`);
    await edit.click();
    await expect(page.locator('form.form')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('form.form')).toHaveCount(0);
  }
});

test('api_005 a row\'s help button opens its topic', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [, kind, , topic] of ROWS) {
    if (!topic) continue;
    const button = page.getByTestId(`editor-${kind}`).locator(`[data-help="${topic}"]`);
    await expect(button).toBeVisible();
    await button.click();
    await expect(page.getByTestId('help-panel')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('help-panel')).toHaveCount(0);
  }
});

test('api_005 the rows do not wait for the system information', async ({ page }) => {
  await page.route('**/api/v1/system/info', (r) => r.fulfill({ status: 500, json: { error: { code: 'internal', message: 'down' } } }));
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [card, kind] of ROWS) await expect(page.getByTestId(card).getByTestId(`editor-${kind}`).getByTestId('entry-row')).toHaveCount(1);
});

test('ops_005 Git-managed: one notice on the System tab for the rows, no Edit in them', async ({ page }) => {
  await source(page, { authority: 'gitops' });
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('editor-probe')).toBeVisible();
  for (const [, kind] of ROWS) {
    await expect(page.getByTestId(`editor-${kind}`).getByTestId('entry-row')).toHaveCount(1);
    await expect(page.getByTestId(`editor-${kind}`).getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
    await expect(page.getByTestId(`editor-${kind}`).getByTestId('gitops-notice')).toHaveCount(0);
  }
  // The top notice, Allowed networks and the log shipping card (still cards, with their own).
  await expect(page.getByTestId('gitops-notice')).toHaveCount(3);
  await expect(page.getByTestId('system-card').getByTestId('gitops-notice')).toHaveCount(0);
});

test('ops_005 a node whose configuration comes from Git: the rows keep Edit', async ({ page }) => {
  await source(page, { authority: null, nodeSource: 'gitops' });
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [, kind] of ROWS) await expect(page.getByTestId(`editor-${kind}`).getByRole('button', { name: 'Edit', exact: true })).toBeVisible();
  await expect(page.getByTestId('gitops-notice').first()).toHaveAttribute('data-gitops', 'node');
  await expect(page.getByTestId('system-card').getByTestId('gitops-notice')).toHaveCount(0);
});

const geometry = (page: Page) =>
  page.evaluate(() => {
    const list = document.querySelector('[role="tablist"]')!;
    const box = list.getBoundingClientRect();
    const tabs = [...list.querySelectorAll('[role="tab"]')].map((t) => t.getBoundingClientRect());
    return {
      pageOver: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      listOver: list.scrollWidth - list.clientWidth,
      height: box.height,
      inside: tabs.every((t) => t.left >= box.left - 1 && t.right <= box.right + 1),
      rows: new Set(tabs.map((t) => Math.round(t.top))).size,
      tabStops: [...list.querySelectorAll('[role="tab"]')].filter((t) => t.getAttribute('tabindex') === '0').length,
    };
  });

test('api_005 the tab strip wraps on a phone without sideways scroll and stays keyboard-operable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto('/#/settings');
  const list = page.getByRole('tablist', { name: 'Settings' });
  await expect(list.getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.pageOver, 'the page does not scroll sideways').toBeLessThanOrEqual(0);
  expect(g.listOver, 'the strip does not scroll sideways').toBeLessThanOrEqual(0);
  expect(g.inside, 'every tab is inside the strip').toBe(true);
  expect(g.rows, 'the tabs wrap onto rows').toBeGreaterThanOrEqual(2);
  expect(g.tabStops, 'one tab stop').toBe(1);
  // The keys: End selects the last tab, ArrowRight wraps to the first, Tab leaves the strip for the panel.
  await list.getByRole('tab', { selected: true }).focus();
  await page.keyboard.press('End');
  await expect(page).toHaveURL(/#\/settings\?tab=backup/);
  await expect(list.getByRole('tab', { selected: true })).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(list.getByRole('tab', { name: 'Account' })).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Tab');
  expect(await page.evaluate(() => document.activeElement?.closest('[role="tablist"]') === null)).toBe(true);
});

test('api_005 the tab strip does not scroll sideways at 360 px either', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.getByRole('tablist', { name: 'Settings' }).getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.pageOver).toBeLessThanOrEqual(0);
  expect(g.listOver).toBeLessThanOrEqual(0);
  expect(g.inside).toBe(true);
});

test('api_005 the tab strip stays on one row at 1280 px', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.getByRole('tablist', { name: 'Settings' }).getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.rows).toBe(1);
  expect(g.height).toBeLessThanOrEqual(48);
});
