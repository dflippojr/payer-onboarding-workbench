import { test, expect } from './fixtures';
import type { Page, Route } from '@playwright/test';

type Shift = { value: number; sources: string[] };

// #441: on a slow first load the payer list arrived late and pushed the rest of the setup form and the results
// down (CLS 0.28 on Pixel 7). Whatever the held requests answer, the page's footprint must not depend on it: three
// payers, fewer or none, the custom-endpoint option, a failed payer or sample list, and a failed feature check.
// Every engine checks that the controls below the picker stay put; Chromium, the only engine that reports
// layout-shift entries, also sums them. Pixel 7 (412x839) is where the issue measured it.
const viewports = [{ width: 320, height: 640 }, { width: 375, height: 667 }, { width: 412, height: 839 }, { width: 1440, height: 900 }];
const FAILURES = [/\b503\b|Failed to load resource/];
const unavailable = (route: Route) => route.fulfill({ status: 503, json: { detail: 'Synthetic: unavailable' } });

type State = {
  name: string;
  payers?: (route: Route) => Promise<void>;
  samples?: (route: Route) => Promise<void>;
  features?: (route: Route) => Promise<void>;
  /** Serve the page as a server with workbench.custom-endpoints.enabled=true does (IndexPageController). */
  customPage?: boolean;
  loaded: boolean;
  errors?: RegExp[];
};
const states: State[] = [
  { name: 'three payers', loaded: true },
  { name: 'custom endpoints on', features: route => route.fulfill({ json: { customEndpoints: true } }), customPage: true, loaded: true },
  { name: 'one payer', payers: async route => {
    const response = await route.fetch();
    await route.fulfill({ response, json: (await response.json()).slice(0, 1) });
  }, loaded: true },
  { name: 'no payers', payers: route => route.fulfill({ json: [] }), loaded: true },
  { name: 'payer list fails', payers: unavailable, loaded: false, errors: FAILURES },
  { name: 'sample list fails', samples: unavailable, loaded: false, errors: FAILURES },
  { name: 'feature check fails', features: unavailable, loaded: true, errors: FAILURES },
  { name: 'feature check refused', features: route => route.abort(), loaded: true, errors: FAILURES },
];

async function recordShifts(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __shifts: Shift[] | null };
    w.__shifts = null;
    if (!PerformanceObserver.supportedEntryTypes?.includes('layout-shift')) return;
    w.__shifts = [];
    new PerformanceObserver(list => {
      for (const entry of list.getEntries() as unknown as { value: number; hadRecentInput: boolean; sources?: { node?: Node }[] }[]) {
        if (entry.hadRecentInput) continue;
        w.__shifts!.push({
          value: entry.value,
          sources: (entry.sources || []).map(s => {
            const el = s.node as Element | undefined;
            return el && el.nodeType === 1 ? el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') : '#text';
          }),
        });
      }
    }).observe({ type: 'layout-shift', buffered: true });
  });
}

const tops = (page: Page) => page.evaluate(() => Object.fromEntries(['.actions', '#results-area', '#overrides-drawer']
  .map(selector => [selector, document.querySelector(selector)!.getBoundingClientRect().top + window.scrollY])));

for (const state of states) {
  test.describe(`first load, ${state.name}`, () => {
    if (state.errors) test.use({ expectedErrors: state.errors });
    for (const viewport of viewports) {
      test(`at ${viewport.width}x${viewport.height} keeps the layout still while the payer list is held`, async ({ page, browserName }) => {
        await page.setViewportSize(viewport);
        await recordShifts(page);
        let arrived!: () => void;
        const held = new Promise<void>(resolve => { arrived = resolve; });
        let release!: () => void;
        const gate = new Promise<void>(resolve => { release = resolve; });
        await page.route('**/api/payers', async route => {
          arrived();
          await Promise.all([gate, new Promise(resolve => setTimeout(resolve, 500))]);
          await (state.payers ? state.payers(route) : route.continue());
        });
        if (state.samples) await page.route('**/api/samples', async route => { await gate; await state.samples!(route); });
        if (state.features) await page.route('**/api/features', state.features);
        if (state.customPage) await page.route(url => url.pathname === '/', async route => {
          const response = await route.fetch();
          const body = (await response.text()).replace('data-custom-endpoints="false"', 'data-custom-endpoints="true"');
          expect(body).toContain('data-custom-endpoints="true"');
          await route.fulfill({ response, body });
        });

        await page.goto('/');
        await held;
        await expect(page.locator('#payers')).toContainText('Loading payers');
        const before = await tops(page);
        release();
        await expect(page.locator('#payers')).not.toHaveAttribute('aria-busy');
        if (state.loaded) await expect(page.locator('#recent-runs')).not.toContainText('Loading');
        else await expect(page.locator('#payers')).toContainText('Could not load payers');
        await page.evaluate(() => document.fonts.ready);
        await page.waitForTimeout(800);
        const after = await tops(page);

        // The loaded cards and note may still differ from their reserves by one wrapped 13 px line (about 20 px).
        // On main (f1ff8eb) Run onboarding's row moved 262 to 461 px with three payers, depending on the width.
        for (const selector of Object.keys(before)) {
          expect(Math.abs(after[selector] - before[selector]), `${selector} moved from ${before[selector]} to ${after[selector]}`)
            .toBeLessThan(24);
        }

        const shifts = await page.evaluate(() => (window as unknown as { __shifts: Shift[] | null }).__shifts);
        expect(shifts !== null, 'layout-shift entries are reported').toBe(browserName === 'chromium');
        const total = (shifts || []).reduce((sum, s) => sum + s.value, 0);
        expect(total, 'cumulative layout shift from navigation to settling: ' + JSON.stringify(shifts)).toBeLessThan(0.1);
      });
    }
  });
}
