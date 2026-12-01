import { test, expect, ready } from './fixtures';

type Shift = { value: number; sources: string[] };

// #441: on a slow first load the payer list arrived late and pushed the rest of the setup form and the results
// down (CLS 0.28 on Pixel 7). Pixel 7 (412x839) is where the issue measured it; 320, 768 and 1440 are the narrowest,
// the wide single-column and the two-column layouts.
// Every engine checks that the controls below the picker stay put; Chromium, the only engine that reports
// layout-shift entries, also sums them.
for (const viewport of [{ width: 320, height: 640 }, { width: 412, height: 839 }, { width: 768, height: 1024 }, { width: 1440, height: 900 }]) {
  test(`first load at ${viewport.width}x${viewport.height} keeps the layout still while the payer list is held`, async ({ page, browserName }) => {
    await page.setViewportSize(viewport);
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

    let arrived!: () => void;
    const held = new Promise<void>(resolve => { arrived = resolve; });
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/api/payers', async route => {
      arrived();
      await Promise.all([gate, new Promise(resolve => setTimeout(resolve, 500))]);
      await route.continue();
    });

    const tops = () => page.evaluate(() => Object.fromEntries(['.actions', '#results-area', '#overrides-drawer']
      .map(selector => [selector, document.querySelector(selector)!.getBoundingClientRect().top + window.scrollY])));
    const loaded = ready(page);
    await held;
    await expect(page.locator('#payers')).toContainText('Loading payers');
    const before = await tops();
    release();
    await loaded;
    await page.waitForTimeout(800);
    const after = await tops();

    // The loaded cards and note may still differ from their reserves by one wrapped 13 px line (about 20 px).
    // On main (f1ff8eb) Run onboarding's row moved 262 to 461 px, depending on the width.
    for (const selector of Object.keys(before)) {
      expect(Math.abs(after[selector] - before[selector]), `${selector} moved from ${before[selector]} to ${after[selector]}`)
        .toBeLessThan(24);
    }

    const shifts = await page.evaluate(() => (window as unknown as { __shifts: Shift[] | null }).__shifts);
    expect(shifts !== null, 'layout-shift entries are reported').toBe(browserName === 'chromium');
    const total = (shifts || []).reduce((sum, s) => sum + s.value, 0);
    expect(total, 'cumulative layout shift from navigation to readiness: ' + JSON.stringify(shifts)).toBeLessThan(0.1);
  });
}
