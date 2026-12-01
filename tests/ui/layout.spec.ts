import { test, expect, ready, runOnboarding, openDrawer } from './fixtures';
import type { Locator, Page } from '@playwright/test';

/** The breakpoints every state of / is checked at (#437). */
const widths = [320, 375, 768, 1440];
async function noOverflowAt(page: Page, width: number, height = 900) {
  await page.setViewportSize({ width, height });
  await page.evaluate(() => document.fonts.ready);
  await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(width);
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    { message: `horizontal overflow at ${width}x${height}` }).toBe(true);
}

/** Space in px between the bottom of one box and the top of the next one below it. */
async function verticalGap(upper: Locator, lower: Locator) {
  const [a, b] = [await upper.boundingBox(), await lower.boundingBox()];
  return b!.y - (a!.y + a!.height);
}

/** The words of an element's text that the browser broke across lines (a word's Range has more than one rect). */
async function splitWords(element: Locator) {
  return element.evaluate(root => {
    const split: string[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (const match of node.textContent!.matchAll(/\S+/g)) {
        const range = document.createRange();
        range.setStart(node, match.index!);
        range.setEnd(node, match.index! + match[0].length);
        if (range.getClientRects().length > 1) split.push(match[0]);
      }
    }
    return split;
  });
}

for (const state of ['initial', 'results']) {
  test('primary page ' + state + ' has no horizontal overflow at required breakpoints', async ({ page }) => {
    await ready(page);
    if (state === 'results') {
      await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
      await runOnboarding(page);
      await page.getByText('Step details', { exact: true }).first().click();
    }
    for (const width of widths) await noOverflowAt(page, width);
  });
}

test('editable fields and complete touch targets stay usable through phone reflow', async ({ page }, testInfo) => {
  await ready(page);
  await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
  await runOnboarding(page);
  await page.getByText('Step details', { exact: true }).first().click();
  await openDrawer(page, 'Payer faults');
  await openDrawer(page, 'Connection overrides');
  await page.locator('#clientId').fill('synthetic-resize');
  await page.locator('#clientId').focus();

  for (const viewport of [
    { width: 320, height: 900 }, { width: 375, height: 667 },
    { width: 667, height: 375 }, { width: 768, height: 1024 },
    { width: 1440, height: 900 },
  ]) {
    await page.setViewportSize(viewport);
    await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(viewport.width);
    await expect(page.locator('#clientId')).toHaveValue('synthetic-resize');
    await expect(page.locator('#clientId')).toBeFocused();
    const measurements = await page.evaluate(() => {
      const fields = [...document.querySelectorAll<HTMLElement>('input:not([type="radio"]):not([type="checkbox"]), select, textarea')]
        .filter(element => element.getClientRects().length > 0);
      const targets = [...document.querySelectorAll<HTMLElement>('.pick, .check, button, a.button, summary')]
        .filter(element => element.getClientRects().length > 0);
      const faults = [...document.querySelectorAll('.check')].map(element => element.getBoundingClientRect());
      const gaps: number[] = [];
      for (let i = 0; i < faults.length; i++) for (let j = i + 1; j < faults.length; j++) {
        const a = faults[i], b = faults[j];
        if (a.left < b.right && b.left < a.right && b.top >= a.bottom) gaps.push(b.top - a.bottom);
      }
      return {
        fonts: fields.map(element => ({ id: element.id, size: parseFloat(getComputedStyle(element).fontSize) })),
        sizes: [...fields, ...targets].map(element => {
          const rect = element.getBoundingClientRect();
          return { id: element.id || element.className || element.tagName, width: rect.width, height: rect.height };
        }),
        gaps,
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        focusOutline: getComputedStyle(document.activeElement!).outlineStyle,
      };
    });
    expect(measurements.overflow).toBe(false);
    for (const font of measurements.fonts) expect(font.size, font.id).toBeGreaterThanOrEqual(16);
    for (const size of measurements.sizes) {
      expect(size.width, size.id).toBeGreaterThanOrEqual(44);
      expect(size.height, size.id).toBeGreaterThanOrEqual(44);
    }
    expect(measurements.gaps.length).toBeGreaterThan(0);
    for (const gap of measurements.gaps) expect(gap).toBeGreaterThanOrEqual(8);
    expect(measurements.focusOutline).not.toBe('none');
    // #440: a low tap on Run must not land on Reset.
    expect(await verticalGap(page.locator('#run-button'), page.locator('#reset-button')), `Run to Reset at ${viewport.width}`)
      .toBeGreaterThanOrEqual(8);
    // #443: the request disclosure and Step details are separate targets.
    const discovery = page.locator('#steps > li').filter({ has: page.locator('details.exchange') })
      .filter({ has: page.getByText('Step details', { exact: true }) }).first();
    expect(await verticalGap(discovery.locator('details.exchange > summary').last(),
      discovery.locator('details.quiet > summary', { hasText: 'Step details' })), `request to Step details at ${viewport.width}`)
      .toBeGreaterThanOrEqual(8);
    await page.getByRole('button', { name: 'Reset faults and settings' }).scrollIntoViewIfNeeded();
    await expect(page.getByRole('button', { name: 'Reset faults and settings' })).toBeInViewport();
    if (viewport.width === 375) {
      await testInfo.attach('phone-reflow', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
    }
  }
  await page.getByRole('button', { name: 'Reset faults and settings' }).click();
  await expect(page.locator('#clientId')).toHaveValue('');
});

test('workspace puts setup beside the results on desktop, with Run in the first screen', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await ready(page);
  const setup = page.getByRole('form', { name: 'Run setup' });
  const results = page.locator('#results-heading');
  const [left, right] = [await setup.boundingBox(), await results.boundingBox()];
  expect(Math.round(left!.width)).toBe(380);
  expect(right!.x).toBeGreaterThan(left!.x + left!.width);
  await expect(page.locator('details.drawer[open]')).toHaveCount(0);
  await expect(page.locator('#faults-state')).toHaveText('None on');
  await expect(page.locator('#overrides-state')).toHaveText('Stored settings');
  await expect(page.getByRole('button', { name: 'Run onboarding' })).toBeInViewport({ ratio: 1 });
  await expect(page.locator('#pending-steps li')).toHaveCount(6);

  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(390);
  const [stackedSetup, stackedResults] = [await setup.boundingBox(), await results.boundingBox()];
  expect(stackedResults!.y).toBeGreaterThan(stackedSetup!.y + stackedSetup!.height);
  expect(stackedSetup!.x).toBe(16);
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('a drawer keeps its name on one line when the fault that is on has a long name', async ({ page }) => {
  await ready(page);
  await openDrawer(page, 'Payer faults');
  await page.getByRole('checkbox', { name: 'Payer expects another audience' }).check();
  await expect(page.locator('#faults-state')).toHaveText('1 on: Payer expects another audience');
  for (const width of [320, 390, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(width);
    const name = page.locator('#faults-drawer > summary > span').first();
    const [height, fontSize] = await name.evaluate(element => [element.getBoundingClientRect().height, parseFloat(getComputedStyle(element).fontSize)]);
    expect(height, `Payer faults on one line at ${width}`).toBeLessThan(fontSize * 2);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
});

// Second UI pass (#437): the failing, comparison and running states of / had no breakpoint test.
// These assert page-level reflow; the Checks that changed table's own reflow is checked below (#439).
async function failingRun(page: Page) {
  await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
  await openDrawer(page, 'Payer faults');
  await page.getByRole('checkbox', { name: 'Discovery is down' }).check();
  const failed = await runOnboarding(page);
  await expect(page.locator('#verdict-word')).toHaveText('Fail · broke at Discovery');
  return failed;
}

test('primary page failing state has no horizontal overflow at required breakpoints', async ({ page }) => {
  await ready(page);
  await failingRun(page);
  await page.locator('#verdict-check summary').first().click();
  await page.getByText('Step details', { exact: true }).first().click();
  for (const width of widths) await noOverflowAt(page, width);
});

test('primary page comparison state has no horizontal overflow at required breakpoints', async ({ page }) => {
  await ready(page);
  await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
  const healthy = await runOnboarding(page);
  await failingRun(page);
  await page.getByLabel('Compare with').selectOption(healthy.runId);
  await expect(page.locator('#comparison')).toBeVisible();
  await expect(page.locator('#comparison')).toContainText('Newly failing');
  const oneSided = page.locator('#comparison details summary').first();
  if (await oneSided.count()) await oneSided.click();
  for (const width of widths) await noOverflowAt(page, width);
});

test('primary page running state has no horizontal overflow at required breakpoints', async ({ page }) => {
  await ready(page);
  await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
  await runOnboarding(page);
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/api/runs', async route => {
    if (route.request().method() !== 'POST') return route.continue();
    await held;
    await route.continue();
  });
  const response = page.waitForResponse(r => r.url().endsWith('/api/runs') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Run onboarding' }).click();
  await expect(page.locator('#running-steps')).toBeVisible();
  try {
    for (const width of widths) await noOverflowAt(page, width);
  } finally { release(); }
  await response;
  await page.unroute('**/api/runs');
  await expect(page.locator('#run-status')).toHaveText('Done: no failures.');
});

// styles.css sizes text in px, so scaling the root font size changes nothing. 200% browser zoom on a
// 1280x900 window gives a 640x450 CSS viewport, which is what this test sets.
test('200% browser zoom on a 1280x900 window reflows the failing result and keeps Run and the evidence usable', async ({ page }) => {
  await ready(page);
  await failingRun(page);
  await noOverflowAt(page, 640, 450);
  const evidence = page.locator('#verdict-check summary').first();
  await evidence.scrollIntoViewIfNeeded();
  await evidence.click();
  await expect(page.locator('#verdict-check details[open]').first()).toBeVisible();
  await noOverflowAt(page, 640, 450);
  const run = page.getByRole('button', { name: 'Run onboarding' });
  await run.scrollIntoViewIfNeeded();
  await expect(run).toBeInViewport();
});

test('short screens keep the page reflowed, Run reachable and the results heading focused after a run', async ({ page }) => {
  await ready(page);
  for (const [width, height] of [[1280, 600], [1024, 500], [667, 375]]) {
    await noOverflowAt(page, width, height);
    const run = page.getByRole('button', { name: 'Run onboarding' });
    await run.scrollIntoViewIfNeeded();
    await expect(run).toBeInViewport();
    await runOnboarding(page);
    await expect(page.locator('#results-heading')).toBeFocused();
    await expect(page.locator('#results-heading')).toBeInViewport();
  }
});

// #438: below 360 px the drawer state shrank beside the drawer name and broke inside words.
test('drawer states wrap only between words at 320 and 340 px, closed and with an override set', async ({ page }) => {
  await ready(page);
  const states = [page.locator('#overrides-state'), page.locator('#faults-state')];
  for (const setup of ['stored', 'one override and one fault']) {
    if (setup !== 'stored') {
      await openDrawer(page, 'Connection overrides');
      await page.locator('#clientId').fill('synthetic-wrap');
      await page.locator('#overrides-drawer > summary').click();
      await openDrawer(page, 'Payer faults');
      await page.getByRole('checkbox', { name: 'Discovery is down' }).check();
      await page.locator('#faults-drawer > summary').click();
      await expect(page.locator('#overrides-state')).toHaveText('1 changed: Client id');
      await expect(page.locator('#faults-state')).toHaveText('1 on: Discovery is down');
    }
    await expect(page.locator('details.drawer[open]')).toHaveCount(0);
    for (const width of [320, 340]) {
      await page.setViewportSize({ width, height: 900 });
      await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(width);
      for (const state of states) {
        expect(await splitWords(state), `${await state.getAttribute('id')} words split at ${width} (${setup})`).toEqual([]);
        const inside = await state.evaluate(element => {
          const [box, summary] = [element.getBoundingClientRect(), element.closest('summary')!.getBoundingClientRect()];
          return box.width > 0 && box.left >= summary.left && box.right <= summary.right;
        });
        expect(inside, `${await state.getAttribute('id')} inside its summary at ${width}`).toBe(true);
      }
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    }
  }
});

// #439: the Checks that changed table split check names mid-word at 375 px and hid Change at 320 px.
test('checks that changed stay readable at 320 and 375 px, with Change visible without scrolling', async ({ page }) => {
  await ready(page);
  await page.getByLabel('Sample request').selectOption('order-sign-hospital-bed');
  const healthy = await runOnboarding(page);
  await failingRun(page);
  await page.getByLabel('Compare with').selectOption(healthy.runId);
  const table = page.locator('#comparison .blk').filter({ has: page.getByRole('heading', { name: 'Checks that changed' }) });
  await expect(table.locator('tbody tr').first()).toContainText('discovery.reachable');
  for (const width of [320, 375]) {
    await page.setViewportSize({ width, height: 900 });
    await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(width);
    for (const cell of await table.locator('tbody tr > td:first-child').all()) {
      expect(await splitWords(cell), `check words split at ${width}`).toEqual([]);
    }
    const fit = await table.locator('tbody tr').first().evaluate(row => {
      const container = row.closest('.scroll')!;
      const change = row.lastElementChild!.getBoundingClientRect();
      const box = container.getBoundingClientRect();
      return { right: change.right, containerRight: box.right, scrolls: container.scrollWidth > container.clientWidth, width: change.width };
    });
    expect(fit.scrolls, `Checks that changed scrolls at ${width}`).toBe(false);
    expect(fit.width).toBeGreaterThan(0);
    expect(fit.right, `Change cell inside the table at ${width}`).toBeLessThanOrEqual(fit.containerRight);
    await expect(table.locator('tbody tr').first().locator('td').last()).toContainText(/newly failing/i);
    await expect(table.locator('tbody tr').first().locator('td').last()).toBeVisible();
  }
});
