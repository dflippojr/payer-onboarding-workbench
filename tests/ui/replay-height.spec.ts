import { test, expect, type Page, type Route } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

// The replay lays out its whole run from its first frame (#449): with motion allowed and autoplay on,
// the widget's root keeps the same height from the moment mountReplay resolves to the end of the run,
// so a host page's content below it is never pushed down while a reader scrolls past.
//
// Routes serve the widget from the files the export would copy into the bundle (replay/ and the app's
// static/shared/present.js), with no workbench instance. The runs are synthetic reports shaped like the
// exported ones; set REPLAY_BUNDLE_DIR to an exported bundle (site-dist/ or the published replay-bundle)
// to measure its real runs instead.

const HOST = 'https://replay.test';
const BUNDLE = process.env.REPLAY_BUNDLE_DIR;

const exchange = (method: string, url: string, status: number, latencyMs: number, body: object) => ({
  method, url, status, latencyMs,
  requestHeaders: { Accept: ['application/json'] },
  responseHeaders: { 'Content-Type': ['application/json'] },
  responseBody: JSON.stringify(body),
});
const pass = (checkId: string, title: string) => ({ severity: 'PASS', checkId, title, explanation: `${title}.` });
const BASE = 'https://crd.northwind-health.example';

const HEALTHY = {
  verdict: { status: 'PASS_WITH_WARNINGS' },
  payer: { displayName: 'Northwind Health (synthetic)' },
  environment: 'synthetic', igVersion: '2.1.0', startedAt: '2026-11-30T12:00:00Z', workbenchVersion: '0.9.0',
  steps: [
    { stepId: 'resolve-connection', title: 'Resolve connection', status: 'passed', elapsedMs: 0,
      summary: 'Using the saved Northwind Health connection with OAuth2 client credentials.',
      details: { connection: { baseUrl: BASE }, status: 'passed' } },
    { stepId: 'discovery', title: 'Discovery', status: 'passed', elapsedMs: 68,
      summary: 'Found 2 CDS services; using order-sign-crd.',
      details: { exchanges: [exchange('GET', `${BASE}/cds-services`, 200, 66, { services: [{ id: 'order-sign-crd' }] })], status: 'passed' } },
    { stepId: 'authenticate', title: 'Authenticate', status: 'passed', elapsedMs: 42,
      summary: 'Got an access token from the token endpoint (client credentials, expires in 300 s).',
      details: { exchanges: [exchange('POST', `${BASE}/oauth/token`, 200, 40, { token_type: 'Bearer', expires_in: 300 })], status: 'passed' } },
    { stepId: 'hook-request', title: 'Send sample hook request', status: 'passed', elapsedMs: 42,
      summary: 'order-sign answered with 2 cards.',
      details: { exchanges: [exchange('POST', `${BASE}/cds-services/order-sign-crd`, 200, 40, { cards: [] })], status: 'passed' } },
    { stepId: 'parse-response', title: 'Parse response', status: 'passed', elapsedMs: 0,
      summary: 'Parsed 2 cards and 1 coverage-information extension from the response.',
      details: { cards: 2, status: 'passed' } },
    { stepId: 'diagnostics', title: 'Run diagnostics', status: 'passed', elapsedMs: 4,
      summary: 'Ran 11 checks: 9 pass, 1 warn, 1 info.', details: { counts: { PASS: 9, WARN: 1, INFO: 1 }, status: 'passed' } },
  ],
  findings: [
    { severity: 'WARN', checkId: 'auth.token-lifetime', title: 'Access tokens expire after 5 minutes',
      explanation: 'A short token lifetime means the EHR requests a new token for nearly every order.',
      suggestedFix: 'Cache the token for its lifetime and refresh it a little before it expires.' },
    { severity: 'INFO', checkId: 'discovery.prefetch-keys', title: 'Prefetch keys are mapped to the standard ones',
      explanation: 'The payer names its prefetch templates differently; the workbench maps them.' },
    pass('discovery.reachable', 'Discovery endpoint reachable'),
    pass('discovery.services', 'Discovery lists a CRD service'),
    pass('auth.token', 'Token request succeeds'),
    pass('ig.version', 'CRD IG version supported'),
    pass('response.schema', 'Response matches the CDS Hooks schema'),
    pass('response.coverage-location', 'Coverage information is where the IG puts it'),
    pass('response.coverage-information', 'Coverage information is well formed'),
    pass('perf.latency', 'Responses arrive within budget'),
    pass('tls.handshake', 'TLS handshake succeeds'),
  ],
};

const FAILING = {
  ...HEALTHY,
  verdict: { status: 'FAIL', brokeAt: 'Send sample hook request' },
  steps: HEALTHY.steps.map(s => {
    if (s.stepId === 'hook-request') {
      return { ...s, status: 'failed', summary: 'The payer rejected the hook call with HTTP 401: invalid audience.' };
    }
    if (s.stepId === 'parse-response') return { ...s, status: 'skipped', summary: 'Skipped: no response to parse.' };
    return s;
  }),
  findings: [
    { severity: 'FAIL', checkId: 'auth.jwt-audience', title: 'The payer expects a different JWT audience',
      explanation: 'The client JWT names the service URL as its aud, but the payer checks it against another URL and rejects the call.',
      suggestedFix: 'Set the JWT aud to the audience the payer documents, not the service URL.',
      evidence: 'POST https://crd.northwind-health.example/cds-services/order-sign-crd -> HTTP 401 in 40 ms' },
    ...HEALTHY.findings.slice(1),
  ],
};

const MANIFEST = {
  runs: [
    { id: 'northwind-healthy', title: 'Northwind healthy', payerName: 'Northwind Health', verdict: 'PASS_WITH_WARNINGS', teaser: 'Healthy connection', file: 'runs/northwind-healthy.json' },
    { id: 'northwind-wrong-audience', title: 'Northwind wrong audience', payerName: 'Northwind Health', verdict: 'FAIL', teaser: 'Token audience is not the payer audience', file: 'runs/northwind-wrong-audience.json' },
  ],
};
const RUNS: Record<string, object> = { 'northwind-healthy': HEALTHY, 'northwind-wrong-audience': FAILING };

// Like replay/index.html: the widget in a centred column, autoplaying. The page records the root's
// height when mountReplay resolves (the first frame the run is laid out in) and on every animation
// frame until the result is announced, then once more after the last frame settles.
const hostPage = (run: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/replay.css">
<style>
  body { margin: 0; font: 15px/1.5 system-ui, sans-serif; }
  main { max-width: 60rem; margin: 0 auto; padding: 32px 24px 48px; }
  @media (max-width: 600px) { main { padding: 20px 16px 32px; } }
</style></head>
<body><main><div id="replay"></div><p id="below">Content below the replay.</p></main>
<script type="module">
  import { mountReplay } from '/replay.js';
  const el = document.getElementById('replay');
  const height = () => el.getBoundingClientRect().height;
  const done = () => / onboarding would /.test(el.querySelector('.pw-status')?.textContent || '');
  const seen = node => Boolean(node && node.checkVisibility({ visibilityProperty: true }));
  // Per frame: which steps can be seen, and whether the result card and Other findings can.
  const reveal = () => ({
    steps: [...el.querySelectorAll('.pw-step')].map(seen),
    result: seen(el.querySelector('.pw-result')),
    findings: [...el.querySelectorAll('h3')].some(x => x.textContent === 'Other findings' && seen(x)),
  });
  const record = window.__heights = { mount: 0, samples: [], reveals: [], end: 0, finished: false };
  mountReplay(el, { baseUrl: '/', run: ${JSON.stringify(run)}, autoplay: true }).then(() => {
    record.mount = height();
    const frame = () => {
      record.samples.push(height());
      record.reveals.push(reveal());
      if (!done()) return requestAnimationFrame(frame);
      requestAnimationFrame(() => requestAnimationFrame(() => {
        record.end = height();
        record.finished = true;
      }));
    };
    requestAnimationFrame(frame);
  });
</script></body></html>`;

async function serve(route: Route, run: string) {
  const path = new URL(route.request().url()).pathname;
  const send = (body: string, contentType: string) => route.fulfill({ status: 200, body, contentType });
  if (path === '/') return send(hostPage(run), 'text/html');
  if (path === '/replay.css') return send(await readFile('replay/replay.css', 'utf8'), 'text/css');
  if (path === '/replay.js') return send(await readFile('replay/replay.js', 'utf8'), 'text/javascript');
  if (path === '/shared/present.js') {
    return send(await readFile('workbench-app/src/main/resources/static/shared/present.js', 'utf8'), 'text/javascript');
  }
  if (BUNDLE && (path === '/manifest.json' || path.startsWith('/runs/'))) {
    return send(await readFile(join(BUNDLE, ...path.slice(1).split('/')), 'utf8'), 'application/json');
  }
  if (path === '/manifest.json') return send(JSON.stringify(MANIFEST), 'application/json');
  const id = /^\/runs\/(.+)\.json$/.exec(path)?.[1];
  if (id && RUNS[id]) return send(JSON.stringify(RUNS[id]), 'application/json');
  return route.fulfill({ status: 404, body: 'not found' });
}

async function defaultRun(): Promise<string> {
  if (!BUNDLE) return MANIFEST.runs[0].id;
  return JSON.parse(await readFile(join(BUNDLE, 'manifest.json'), 'utf8')).runs[0].id;
}

async function failingRun(): Promise<string> {
  if (!BUNDLE) return MANIFEST.runs[1].id;
  const manifest = JSON.parse(await readFile(join(BUNDLE, 'manifest.json'), 'utf8'));
  return manifest.runs.find((r: { verdict: string }) => r.verdict === 'FAIL').id;
}

type Reveal = { steps: boolean[]; result: boolean; findings: boolean };
type Heights = { mount: number; samples: number[]; reveals: Reveal[]; end: number; finished: boolean };

async function playThrough(page: Page, run: string, viewport: { width: number; height: number }) {
  await page.setViewportSize(viewport);
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.route(`${HOST}/**`, route => serve(route, run));
  await page.goto(`${HOST}/`);
  await expect.poll(() => page.evaluate(() => (window as unknown as { __heights: Heights }).__heights.finished),
    { timeout: 20_000 }).toBe(true);
  return page.evaluate(() => (window as unknown as { __heights: Heights }).__heights);
}

const WIDTHS = [
  { name: 'desktop 1440×900', viewport: { width: 1440, height: 900 } },
  { name: 'phone 412 px', viewport: { width: 412, height: 915 } },
];

for (const { name, viewport } of WIDTHS) {
  test(`the default run keeps the replay's height from mount to the end of playback, ${name}`, async ({ page }) => {
    const heights = await playThrough(page, await defaultRun(), viewport);
    expect(heights.samples.length, 'frames sampled during playback').toBeGreaterThan(10);
    expect(Math.abs(heights.end - heights.mount), `height on mount ${heights.mount}, at the end ${heights.end}`)
      .toBeLessThanOrEqual(1);
    const growth = Math.max(...heights.samples) - Math.min(...heights.samples);
    expect(growth, `height ranged ${Math.min(...heights.samples)}–${Math.max(...heights.samples)} px during playback`)
      .toBeLessThanOrEqual(1);
  });

  test(`a failing run keeps the replay's height from mount to the end of playback, ${name}`, async ({ page }) => {
    const heights = await playThrough(page, await failingRun(), viewport);
    expect(Math.abs(heights.end - heights.mount), `height on mount ${heights.mount}, at the end ${heights.end}`)
      .toBeLessThanOrEqual(1);
    const growth = Math.max(...heights.samples) - Math.min(...heights.samples);
    expect(growth, `height ranged ${Math.min(...heights.samples)}–${Math.max(...heights.samples)} px during playback`)
      .toBeLessThanOrEqual(1);
  });
}

test('steps are revealed one at a time; the ones still to come, the result and the findings stay hidden', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  const run = await defaultRun();
  await page.route(`${HOST}/**`, route => serve(route, run));
  await page.goto(`${HOST}/`);
  // While the run plays, the accessibility tree holds the steps that have had their turn and none
  // after them, and neither the result card nor Other findings until every step has shown. Each
  // snapshot is taken in one call, so it is one consistent state.
  const steps = page.locator('.pw-step');
  await expect(steps.first()).toBeVisible();
  const titles = await steps.locator('.pw-step-head > :first-child').allTextContents();
  expect(titles.length).toBeGreaterThan(2);
  const finished = () => page.evaluate(() => (window as unknown as { __heights: Heights }).__heights.finished);
  const counts: number[] = [];
  while (!(await finished()) && counts.length < 100) {
    const tree = await page.locator('.pw-run').ariaSnapshot();
    const present = titles.map(title => tree.includes(`heading "${title}"`));
    const count = present.filter(Boolean).length;
    expect(present.slice(0, count).every(Boolean), `only the first ${count} steps announced:\n${tree}`).toBe(true);
    if (count < titles.length) {
      expect(tree, 'Other findings announced early').not.toContain('Other findings');
      expect(tree, 'result announced early').not.toContain('Onboarding would');
    }
    counts.push(count);
  }
  expect(counts[0], 'the first snapshot is taken mid-run').toBeLessThan(titles.length);

  await expect.poll(() => page.evaluate(() => (window as unknown as { __heights: Heights }).__heights.finished),
    { timeout: 20_000 }).toBe(true);
  const { reveals } = await page.evaluate(() => (window as unknown as { __heights: Heights }).__heights);
  // Every frame shows a prefix of the steps, one more at a time, and the result and the findings only
  // once every step shows.
  let shown = 1;
  for (const [n, frame] of reveals.entries()) {
    const count = frame.steps.filter(Boolean).length;
    expect(frame.steps.slice(0, count).every(Boolean), `frame ${n}: only the first ${count} steps show`).toBe(true);
    expect(count, `frame ${n}: steps revealed one at a time`).toBeGreaterThanOrEqual(shown);
    expect(count, `frame ${n}: steps revealed one at a time`).toBeLessThanOrEqual(shown + 1);
    shown = count;
    const all = count === frame.steps.length;
    if (!all) expect(frame.result || frame.findings, `frame ${n}: result before the last step`).toBe(false);
  }
  expect(shown).toBe(titles.length);
  expect(reveals.at(-1)).toMatchObject({ result: true, findings: true });
});

test('the finished replay shows every step, the result and the findings in order', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const run = await defaultRun();
  await page.route(`${HOST}/**`, route => serve(route, run));
  await page.goto(`${HOST}/`);
  // Under reduced motion autoplay shows the final state at once.
  await expect(page.locator('.pw-result')).toBeVisible();
  const report = BUNDLE
    ? JSON.parse(await readFile(join(BUNDLE, 'runs', `${run}.json`), 'utf8'))
    : RUNS[run] as typeof HEALTHY;
  const text = await page.locator('.pw-run').innerText();
  let at = -1;
  for (const step of report.steps) {
    const next = text.indexOf(step.title, at + 1);
    expect(next, `step "${step.title}" in order`).toBeGreaterThan(at);
    at = next;
  }
  for (const f of report.findings.filter((x: { severity: string }) => x.severity !== 'PASS')) {
    expect(text).toContain(f.title);
  }
  await expect(page.locator('.pw-step')).toHaveCount(report.steps.length);
  for (const step of await page.locator('.pw-step').all()) await expect(step).toBeVisible();
  await expect(page.locator('.pw-status-tag').first()).toHaveText(report.steps[0].status);
  // A finished tag keeps its own width: the room for "running" is reserved beside it, not inside it.
  const [tagWidth, slotWidth] = await page.locator('.pw-status-tag').first()
    .evaluate(tag => [tag.getBoundingClientRect().width, tag.parentElement!.getBoundingClientRect().width]);
  if (report.steps[0].status === 'passed') expect(tagWidth, 'PASSED tag is not stretched to RUNNING').toBeLessThan(slotWidth);
  await expect(page.getByRole('button', { name: /^Replay/ })).toBeVisible();
});
