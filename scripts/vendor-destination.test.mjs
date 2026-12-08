// Filesystem-only destination safety regressions; no network or server required.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { vendor } from './vendor-into-site.mjs';

const PUBLISHED = 'aaaaaaaaaaaa';
const manifest = commit => JSON.stringify({ gitCommit: commit, runs: [] });
const work = mkdtempSync(join(tmpdir(), 'pw-vendor-destination-'));
after(() => rmSync(work, { recursive: true, force: true }));

// Snapshot links themselves rather than following them; all fixtures are disposable.
function snapshot(path) {
  const entry = lstatSync(path);
  if (entry.isSymbolicLink()) return { link: readlinkSync(path) };
  if (entry.isDirectory()) return Object.fromEntries(readdirSync(path).sort().map(name => [name, snapshot(join(path, name))]));
  return readFileSync(path, 'utf8');
}

test('vendor preflights resolved destination paths before any cleanup or copying', async t => {
  const directoryLink = process.platform === 'win32' ? 'junction' : 'dir';
  const cases = [
    ['runs directory outside the destination', ({ target, outside }) => {
      rmSync(join(target, 'runs'), { recursive: true });
      symlinkSync(outside, join(target, 'runs'), directoryLink);
    }],
    ['destination itself aliases the source', fixture => {
      fixture.target = join(fixture.home, 'source-alias');
      symlinkSync(fixture.dist, fixture.target, directoryLink);
    }],
    ['missing destination below an alias of the source', fixture => {
      const alias = join(fixture.home, 'source-alias');
      symlinkSync(fixture.dist, alias, directoryLink);
      fixture.target = join(alias, 'new', 'destination');
    }],
    ['runs directory inside the source', ({ target, dist }) => {
      rmSync(join(target, 'runs'), { recursive: true });
      symlinkSync(join(dist, 'runs'), join(target, 'runs'), directoryLink);
    }],
    ['output ancestor outside the destination', ({ target, outside }) => {
      symlinkSync(outside, join(target, 'assets'), directoryLink);
    }],
    ['output ancestor inside the source', ({ target, dist }) => {
      symlinkSync(join(dist, 'assets'), join(target, 'assets'), directoryLink);
    }],
    ['output ancestor leaves the destination before a later link returns', ({ target, outside }) => {
      mkdirSync(join(target, 'safe'));
      symlinkSync(join(target, 'safe'), join(outside, 'nested'), directoryLink);
      symlinkSync(outside, join(target, 'assets'), directoryLink);
    }],
    ['existing output file outside the destination', ({ target, outside }) => {
      symlinkSync(join(outside, 'marker.json'), join(target, 'manifest.json'), 'file');
    }],
    ['existing output file inside the source', ({ target, dist }) => {
      symlinkSync(join(dist, 'manifest.json'), join(target, 'manifest.json'), 'file');
    }],
    ['stale run file outside the destination', ({ target, outside }) => {
      symlinkSync(join(outside, 'marker.json'), join(target, 'runs', 'linked.json'), 'file');
    }],
    ['stale run file inside the source', ({ target, dist }) => {
      symlinkSync(join(dist, 'manifest.json'), join(target, 'runs', 'linked.json'), 'file');
    }],
    ['dangling output link outside the destination', ({ target, outside }) => {
      symlinkSync(join(outside, 'missing.json'), join(target, 'manifest.json'), 'file');
    }],
    ['dangling output ancestor outside the destination', ({ target, outside }) => {
      symlinkSync(join(outside, 'missing'), join(target, 'assets'), directoryLink);
    }],
    ['source reached through an ancestor alias', fixture => {
      const alias = join(fixture.home, 'source-alias');
      symlinkSync(fixture.dist, alias, directoryLink);
      fixture.dist = join(alias, 'assets');
      writeFileSync(join(fixture.dist, 'manifest.json'), manifest(PUBLISHED));
      symlinkSync(join(fixture.home, 'bundle', 'assets', 'manifest.json'), join(fixture.target, 'manifest.json'), 'file');
    }],
  ];
  for (const [label, arrange] of cases) {
    await t.test(label, () => {
      const home = mkdtempSync(join(work, 'destination-check-'));
      const fixture = { home, dist: join(home, 'bundle'), target: join(home, 'target'), outside: join(home, 'outside') };
      mkdirSync(join(fixture.dist, 'runs'), { recursive: true });
      mkdirSync(join(fixture.dist, 'assets', 'nested'), { recursive: true });
      writeFileSync(join(fixture.dist, 'manifest.json'), manifest(PUBLISHED));
      writeFileSync(join(fixture.dist, 'runs', 'new.json'), 'new replay');
      writeFileSync(join(fixture.dist, 'assets', 'nested', 'replay.js'), 'new script');
      mkdirSync(join(fixture.target, 'runs'), { recursive: true });
      writeFileSync(join(fixture.target, 'runs', 'stale.json'), 'keep stale replay until preflight passes');
      mkdirSync(fixture.outside);
      writeFileSync(join(fixture.outside, 'marker.json'), 'outside dummy marker');
      arrange(fixture);
      const before = snapshot(home);
      let error;
      try { vendor(fixture.dist, fixture.target); } catch (caught) { error = caught; }
      assert.deepEqual(snapshot(home), before, 'source, destination, outside files and links must remain unchanged');
      assert.match(error?.message ?? '', /Refusing.*destination|Refusing to vendor into/, 'must clearly refuse the unsafe destination');
    });
  }
});

test('vendor creates missing destination ancestors and cleans only stale replay JSON on repeat runs', () => {
  const home = mkdtempSync(join(work, 'ordinary-'));
  const dist = join(home, 'bundle');
  const target = join(home, 'new', 'site', 'workbench');
  mkdirSync(join(dist, 'runs'), { recursive: true });
  writeFileSync(join(dist, 'manifest.json'), manifest(PUBLISHED));
  writeFileSync(join(dist, 'runs', 'new.json'), 'new replay');
  assert.equal(vendor(dist, target), 2);
  writeFileSync(join(target, 'runs', 'stale.json'), 'stale replay');
  writeFileSync(join(target, 'runs', 'keep.txt'), 'site run notes');
  writeFileSync(join(target, 'keep.txt'), 'site file');
  assert.equal(vendor(dist, target), 2);
  assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest(PUBLISHED));
  assert.equal(readFileSync(join(target, 'runs', 'new.json'), 'utf8'), 'new replay');
  assert.equal(readFileSync(join(target, 'runs', 'keep.txt'), 'utf8'), 'site run notes');
  assert.equal(readFileSync(join(target, 'keep.txt'), 'utf8'), 'site file');
  assert.ok(!existsSync(join(target, 'runs', 'stale.json')));
});

test('vendor accepts directory links whose resolved paths stay inside the destination', () => {
  const home = mkdtempSync(join(work, 'internal-link-'));
  const dist = join(home, 'bundle');
  const target = join(home, 'site');
  mkdirSync(join(dist, 'runs'), { recursive: true });
  mkdirSync(join(target, 'stored-runs'), { recursive: true });
  writeFileSync(join(dist, 'manifest.json'), manifest(PUBLISHED));
  writeFileSync(join(dist, 'runs', 'new.json'), 'new replay');
  symlinkSync(join(target, 'stored-runs'), join(target, 'runs'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(vendor(dist, target), 2);
  assert.equal(readFileSync(join(target, 'stored-runs', 'new.json'), 'utf8'), 'new replay');
});
