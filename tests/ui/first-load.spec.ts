import { test, expect, ready } from './fixtures';

// #441: on a slow first load the payer list arrived late and pushed the rest of the setup form and the results
// down (CLS 0.28 on Pixel 7). The layout-shift entry type is Chromium-only, so this runs in the Chromium projects.
// Pixel 7 (412x839) is where the issue measured it; 1440x900 is the desktop project's size.
for (const viewport of [{ width: 412, height: 839 }, { width: 1440, height: 900 }]) {
  test(`first load at ${viewport.width}x${viewport.height} keeps layout shift below 0.1 while the payer list is held`, async ({ page, browserName }) => {
    test.skip(browserName !== 'chromium', 'layout-shift entries are reported by Chromium only');
    await page.setViewportSize(viewport);
    await page.addInitScript(() => {
      const w = window as unknown as { __shifts: { value: number; sources: string[] }[] };
      w.__shifts = [];
      new PerformanceObserver(list => {
        for (const entry of list.getEntries() as unknown as { value: number; hadRecentInput: boolean; sources?: { node?: Node }[] }[]) {
          if (entry.hadRecentInput) continue;
          w.__shifts.push({
            value: entry.value,
            sources: (entry.sources || []).map(s => {
              const el = s.node as Element | undefined;
              return el && el.nodeType === 1 ? el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.className ? '.' + String(el.className).split(' ')[0] : '') : '#text';
            }),
          });
        }
      }).observe({ type: 'layout-shift', buffered: true });
    });
    let released = false;
    await page.route('**/api/payers', async route => {
      await new Promise(resolve => setTimeout(resolve, 500));
      released = true;
      await route.continue();
    });
    await ready(page);
    expect(released).toBe(true);
    await page.waitForTimeout(800);
    const shifts = await page.evaluate(() => (window as unknown as { __shifts: { value: number; sources: string[] }[] }).__shifts);
    const total = shifts.reduce((sum, s) => sum + s.value, 0);
    expect(total, 'cumulative layout shift from navigation to readiness: ' + JSON.stringify(shifts)).toBeLessThan(0.1);
  });
}
