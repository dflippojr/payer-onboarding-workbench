// The release modes of vendor-into-site.mjs (--check and --from-release) against a local
// server that stands in for the GitHub release download and compare API. Needs tar; no
// bundle and no network: node --test scripts/vendor-into-site.test.mjs
// Plain vendoring from site-dist/ is checked in replay/test/bundle.test.mjs.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve, win32 } from 'node:path';
import { gzipSync } from 'node:zlib';
import { insidePath, vendor } from './vendor-into-site.mjs';

const script = join(import.meta.dirname, 'vendor-into-site.mjs');
const PUBLISHED = 'aaaaaaaaaaaa';
const work = mkdtempSync(join(tmpdir(), 'pw-vendor-test-'));

// What the server answers, per path; tests swap entries. A compare entry is keyed by its range.
const routes = new Map();
const requests = [];
let server, base;

function bundle(files) {
  const dir = mkdtempSync(join(work, 'src-'));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(dir, name, '..'), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  const archive = join(work, `bundle-${requests.length}-${Math.random().toString(16).slice(2)}.tar.gz`);
  execFileSync('tar', ['-czf', archive, '-C', dir, '.']);
  return readFileSync(archive);
}

const manifest = commit => JSON.stringify({ name: 'payer-onboarding-workbench replay bundle', gitCommit: commit, runs: [] });

function site(commit) {
  const dir = mkdtempSync(join(work, 'site-'));
  if (commit !== undefined) writeFileSync(join(dir, 'manifest.json'), manifest(commit));
  return dir;
}

function run(args, env = {}) {
  return new Promise(resolve => {
    execFile(process.execPath, [script, ...args], {
      env: { ...process.env, WORKBENCH_RELEASE_URL: `${base}/download`, WORKBENCH_API_URL: `${base}/api`, GITHUB_TOKEN: '', ...env },
    }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }));
  });
}

before(async () => {
  server = createServer((req, res) => {
    requests.push({ url: req.url, authorization: req.headers.authorization });
    const body = routes.get(req.url);
    if (body === undefined) {
      res.writeHead(404).end('Not Found');
      return;
    }
    res.writeHead(200).end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  routes.set('/download/manifest.json', manifest(PUBLISHED));
});

after(() => {
  server.close();
  rmSync(work, { recursive: true, force: true });
});

test('--check exits 1 and says how many commits the site copy is behind', async () => {
  routes.set(`/api/compare/9c386b11a911...${PUBLISHED}`, JSON.stringify({ status: 'ahead', ahead_by: 187, behind_by: 0 }));
  const { code, stdout } = await run(['--check', site('9c386b11a911')]);
  assert.equal(code, 1, stdout);
  assert.match(stdout, /^stale by 187 commits: .* has 9c386b11a911, the published bundle is aaaaaaaaaaaa$/m);
});

test('--check exits 0 when the site copy is the published commit', async () => {
  const { code, stdout } = await run(['--check', site(PUBLISHED)]);
  assert.equal(code, 0, stdout);
  assert.match(stdout, /^current: .* has aaaaaaaaaaaa, the published bundle$/m);
});

test('--check matches a full SHA against the published short one, without asking the API', async () => {
  const before = requests.length;
  const { code } = await run(['--check', site(`${PUBLISHED}${'b'.repeat(28)}`)]);
  assert.equal(code, 0);
  assert.ok(requests.slice(before).every(r => !r.url.startsWith('/api/')), JSON.stringify(requests.slice(before)));
});

test('--check counts a dirty export by its commit', async () => {
  routes.set(`/api/compare/cccccccccccc...${PUBLISHED}`, JSON.stringify({ status: 'ahead', ahead_by: 3, behind_by: 0 }));
  const { code, stdout } = await run(['--check', site('cccccccccccc-dirty')]);
  assert.equal(code, 1);
  assert.match(stdout, /stale by 3 commits/);
});

test('--check exits 0 when the site copy is newer than the published bundle', async () => {
  routes.set(`/api/compare/dddddddddddd...${PUBLISHED}`, JSON.stringify({ status: 'behind', ahead_by: 0, behind_by: 2 }));
  const { code, stdout } = await run(['--check', site('dddddddddddd')]);
  assert.equal(code, 0);
  assert.match(stdout, /2 commits newer than the published bundle/);
});

test('--check calls a copy on another branch stale by the main commits it lacks', async () => {
  routes.set(`/api/compare/eeeeeeeeeeee...${PUBLISHED}`, JSON.stringify({ status: 'diverged', ahead_by: 4, behind_by: 1 }));
  const { code, stdout } = await run(['--check', site('eeeeeeeeeeee')]);
  assert.equal(code, 1);
  assert.match(stdout, /stale by 4 commits/);
});

test('--check calls a copy with no commit stale', async () => {
  const { code, stdout } = await run(['--check', site('unknown')]);
  assert.equal(code, 1);
  assert.match(stdout, /^stale: .* names no clean commit/m);
});

test('--check sends GITHUB_TOKEN to the API only', async () => {
  routes.set(`/api/compare/ffffffffffff...${PUBLISHED}`, JSON.stringify({ status: 'ahead', ahead_by: 1, behind_by: 0 }));
  const before = requests.length;
  await run(['--check', site('ffffffffffff')], { GITHUB_TOKEN: 'test-token' });
  const seen = requests.slice(before);
  assert.equal(seen.find(r => r.url.startsWith('/api/')).authorization, 'Bearer test-token');
  assert.equal(seen.find(r => r.url.startsWith('/download/')).authorization, undefined);
});

test('--check exits 2 when it cannot tell', async t => {
  await t.test('no manifest in the target', async () => {
    const { code, stderr } = await run(['--check', site()]);
    assert.equal(code, 2);
    assert.match(stderr, /No manifest.json in/);
  });
  await t.test('nothing published', async () => {
    const { code, stderr } = await run(['--check', site(PUBLISHED)], { WORKBENCH_RELEASE_URL: `${base}/missing` });
    assert.equal(code, 2);
    assert.match(stderr, /HTTP 404/);
  });
  await t.test('the comparison fails', async () => {
    const { code, stderr } = await run(['--check', site('012345678901')]);
    assert.equal(code, 2);
    assert.match(stderr, /compare\/012345678901\.\.\.aaaaaaaaaaaa: HTTP 404/);
  });
});

test('--from-release vendors the published bundle and drops stale runs', async () => {
  routes.set('/download/replay-bundle.tar.gz', bundle({
    'manifest.json': manifest(PUBLISHED), 'replay.js': 'export {}', 'runs/new-run.json': '{"new":true}',
  }));
  const target = site('9c386b11a911');
  mkdirSync(join(target, 'runs'));
  writeFileSync(join(target, 'runs', 'stale-run.json'), '{}');
  writeFileSync(join(target, 'keep.txt'), 'site file');
  const { code, stdout, stderr } = await run(['--from-release', target]);
  assert.equal(code, 0, stderr);
  assert.match(stdout, /^Vendored 3 files from the published bundle \(aaaaaaaaaaaa\) into /m);
  assert.equal(JSON.parse(readFileSync(join(target, 'manifest.json'), 'utf8')).gitCommit, PUBLISHED);
  assert.equal(readFileSync(join(target, 'runs', 'new-run.json'), 'utf8'), '{"new":true}');
  assert.equal(readFileSync(join(target, 'keep.txt'), 'utf8'), 'site file');
  assert.ok(!existsSync(join(target, 'runs', 'stale-run.json')));
  assert.equal((await run(['--check', target])).code, 0, 'a fresh copy must check as current');
});

test('--from-release refuses an archive without a manifest', async () => {
  routes.set('/download/replay-bundle.tar.gz', bundle({ 'replay.js': 'export {}' }));
  const target = site('9c386b11a911');
  const { code, stderr } = await run(['--from-release', target]);
  assert.equal(code, 1);
  assert.match(stderr, /has no manifest.json/);
  assert.equal(JSON.parse(readFileSync(join(target, 'manifest.json'), 'utf8')).gitCommit, '9c386b11a911');
});

test('--from-release refuses an archive entry outside the bundle', async () => {
  const outside = join(work, 'escaped.txt');
  writeFileSync(outside, 'x');
  const archive = join(work, 'absolute.tar.gz');
  execFileSync('tar', ['-czPf', archive, outside]);
  routes.set('/download/replay-bundle.tar.gz', readFileSync(archive));
  const { code, stderr } = await run(['--from-release', site('9c386b11a911')]);
  assert.equal(code, 1);
  assert.match(stderr, /would land outside the bundle/);
});

test('an unknown mode or a missing target prints the usage', async () => {
  for (const args of [['--bogus', 'x'], ['--check'], []]) {
    const { code, stderr } = await run(args);
    assert.equal(code, 2, args.join(' '));
    assert.match(stderr, /^Usage: /);
  }
});

// Build link/special entries without requiring symlink privileges from the test runner.
function typedArchive(entries) {
  const blocks = [];
  for (const { name, type = '0', link = '', text = '' } of entries) {
    const data = Buffer.from(text);
    const header = Buffer.alloc(512);
    header.write(name, 0, 100);
    header.write('0000755\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    header.write('00000000000\0', 136);
    header.fill(32, 148, 156);
    header.write(type, 156);
    header.write(link, 157, 100);
    header.write('ustar\0', 257);
    header.write('00', 263);
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

test('--from-release rejects archive links and special entries before changing the target', async t => {
  const outside = mkdtempSync(join(work, 'outside-'));
  writeFileSync(join(outside, 'private.json'), 'outside dummy marker');
  for (const [label, entry] of [
    ['directory symlink', { name: 'runs', type: '2', link: outside.replaceAll('\\', '/') }],
    ['file symlink', { name: 'private.json', type: '2', link: join(outside, 'private.json').replaceAll('\\', '/') }],
    ['hardlink', { name: 'linked.json', type: '1', link: 'manifest.json' }],
    ['fifo', { name: 'pipe', type: '6' }],
  ]) {
    await t.test(label, async () => {
      routes.set('/download/replay-bundle.tar.gz', typedArchive([
        { name: 'manifest.json', text: manifest(PUBLISHED) }, entry,
      ]));
      const target = site('9c386b11a911');
      mkdirSync(join(target, 'runs'));
      writeFileSync(join(target, 'runs', 'stale.json'), 'keep this run');
      const { code, stderr } = await run(['--from-release', target]);
      assert.equal(code, 1, stderr);
      assert.match(stderr, /only regular files and directories/);
      assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
      assert.equal(readFileSync(join(target, 'runs', 'stale.json'), 'utf8'), 'keep this run');
      assert.ok(!existsSync(join(target, 'runs', 'private.json')));
      assert.ok(!existsSync(join(target, 'private.json')));
      assert.equal(readFileSync(join(outside, 'private.json'), 'utf8'), 'outside dummy marker');
    });
  }
});

test('vendor rejects links in the extracted tree before removing stale target runs', () => {
  const dist = site(PUBLISHED);
  const outside = mkdtempSync(join(work, 'outside-tree-'));
  writeFileSync(join(outside, 'private.json'), 'outside dummy marker');
  symlinkSync(outside, join(dist, 'runs'), process.platform === 'win32' ? 'junction' : 'dir');
  const target = site('9c386b11a911');
  mkdirSync(join(target, 'runs'));
  writeFileSync(join(target, 'runs', 'stale.json'), 'keep this run');
  assert.throws(() => vendor(dist, target), /only regular files and directories/);
  assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  assert.equal(readFileSync(join(target, 'runs', 'stale.json'), 'utf8'), 'keep this run');
  assert.ok(!existsSync(join(target, 'runs', 'private.json')));
});

// A name that starts with two dots is still a name inside the bundle: "..foo" is a child folder.
test('vendor refuses a folder inside the bundle whose name starts with ..', () => {
  const dist = site(PUBLISHED);
  for (const name of ['sub', '..foo', '...']) {
    assert.throws(() => vendor(dist, join(dist, name)), /Refusing to vendor into/, name);
    assert.ok(!existsSync(join(dist, name)), `${name} must not be written`);
  }
  const sibling = join(dist, '..', 'sibling-of-bundle');
  assert.equal(vendor(dist, sibling), 1);
  assert.equal(readFileSync(join(sibling, 'manifest.json'), 'utf8'), manifest(PUBLISHED));
});

// Every string of up to `max` characters drawn from `alphabet`, shortest first.
function everyName(alphabet, max) {
  const names = [];
  let level = [''];
  for (let length = 1; length <= max; length++) {
    level = level.flatMap(prefix => [...alphabet].map(c => prefix + c));
    names.push(...level);
  }
  return names;
}

// Property over every name of up to four characters from ".", "a" and "-" (so "...", "..a" and
// "a.." are all covered): a folder directly inside the bundle is refused and nothing is written
// there, and a folder directly beside the bundle is accepted.
test('vendor refuses every child folder of the bundle and accepts every sibling, whatever the name', () => {
  const dist = site(PUBLISHED);
  const names = everyName(['.', 'a', '-'], 4).filter(name => name !== '.' && name !== '..');
  for (const name of names) {
    assert.throws(() => vendor(dist, join(dist, name)), /Refusing to vendor into/, `child ${name}`);
  }
  assert.deepEqual(readdirSync(dist), ['manifest.json']);
  for (const name of names) {
    assert.equal(vendor(dist, resolve(dist, '..', name)), 1, `sibling ${name}`);
  }
});

// The destination is judged by where its paths really lead, not by how they are spelled.
// Links are directory symlinks here, or junctions on Windows, which resolve the same way.
const dirLink = (to, at) => symlinkSync(to, at, process.platform === 'win32' ? 'junction' : 'dir');

// A target with one stale run, and a folder outside it with a marker file.
function linkedFixture() {
  const target = site('9c386b11a911');
  const outside = mkdtempSync(join(work, 'outside-dest-'));
  writeFileSync(join(outside, 'stale.json'), 'outside dummy marker');
  return { target, outside };
}

const listing = dir => readdirSync(dir).sort();

test('vendor refuses a destination whose runs folder links outside it, before changing anything', () => {
  const dist = site(PUBLISHED);
  mkdirSync(join(dist, 'runs'));
  writeFileSync(join(dist, 'runs', 'new-run.json'), '{"new":true}');
  const { target, outside } = linkedFixture();
  dirLink(outside, join(target, 'runs'));
  assert.throws(() => vendor(dist, target), /Refusing to vendor into .*resolves outside the destination/s);
  assert.equal(readFileSync(join(outside, 'stale.json'), 'utf8'), 'outside dummy marker');
  assert.deepEqual(listing(outside), ['stale.json']);
  assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
});

test('vendor refuses a destination that is, or contains, a link into the bundle, before changing anything', async t => {
  const fresh = () => {
    const dist = site(PUBLISHED);
    mkdirSync(join(dist, 'runs'));
    writeFileSync(join(dist, 'runs', 'kept.json'), '{"kept":true}');
    return dist;
  };
  const unchanged = dist => {
    assert.deepEqual(listing(dist), ['manifest.json', 'runs']);
    assert.deepEqual(listing(join(dist, 'runs')), ['kept.json']);
    assert.equal(readFileSync(join(dist, 'runs', 'kept.json'), 'utf8'), '{"kept":true}');
    assert.equal(readFileSync(join(dist, 'manifest.json'), 'utf8'), manifest(PUBLISHED));
  };
  await t.test('the destination itself links to the bundle', () => {
    const dist = fresh();
    const target = join(work, `link-to-bundle-${Math.random().toString(16).slice(2)}`);
    dirLink(dist, target);
    assert.throws(() => vendor(dist, target), /Refusing to vendor into/);
    unchanged(dist);
  });
  await t.test('the destination links to a folder inside the bundle', () => {
    const dist = fresh();
    const target = join(work, `link-into-bundle-${Math.random().toString(16).slice(2)}`);
    dirLink(join(dist, 'runs'), target);
    assert.throws(() => vendor(dist, target), /Refusing to vendor into/);
    unchanged(dist);
  });
  await t.test('the destination runs folder links to the bundle runs folder', () => {
    const dist = fresh();
    const target = site('9c386b11a911');
    dirLink(join(dist, 'runs'), join(target, 'runs'));
    assert.throws(() => vendor(dist, target), /Refusing to vendor into .*resolves (outside the destination|into the bundle)/s);
    unchanged(dist);
    assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  });
});

test('vendor refuses a deeper folder or an existing output file that links outside the destination', async t => {
  await t.test('a folder the copy writes through', () => {
    const dist = site(PUBLISHED);
    mkdirSync(join(dist, 'assets', 'img'), { recursive: true });
    writeFileSync(join(dist, 'assets', 'img', 'logo.svg'), '<svg/>');
    const { target, outside } = linkedFixture();
    mkdirSync(join(target, 'runs'));
    writeFileSync(join(target, 'runs', 'stale.json'), 'keep this run');
    mkdirSync(join(target, 'assets'));
    dirLink(outside, join(target, 'assets', 'img'));
    assert.throws(() => vendor(dist, target), /Refusing to vendor into .*resolves outside the destination/s);
    assert.deepEqual(listing(outside), ['stale.json']);
    assert.equal(readFileSync(join(target, 'runs', 'stale.json'), 'utf8'), 'keep this run');
    assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  });
  await t.test('an output file', () => {
    const dist = site(PUBLISHED);
    writeFileSync(join(dist, 'replay.js'), 'export {}');
    const { target, outside } = linkedFixture();
    mkdirSync(join(target, 'runs'));
    writeFileSync(join(target, 'runs', 'stale.json'), 'keep this run');
    symlinkSync(join(outside, 'stale.json'), join(target, 'replay.js'), 'file');
    assert.throws(() => vendor(dist, target), /Refusing to vendor into .*resolves outside the destination/s);
    assert.equal(readFileSync(join(outside, 'stale.json'), 'utf8'), 'outside dummy marker');
    assert.equal(readFileSync(join(target, 'runs', 'stale.json'), 'utf8'), 'keep this run');
    assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  });
  await t.test('an output file whose link leads nowhere', () => {
    const dist = site(PUBLISHED);
    writeFileSync(join(dist, 'replay.js'), 'export {}');
    const { target, outside } = linkedFixture();
    symlinkSync(join(outside, 'not-yet.js'), join(target, 'replay.js'), 'file');
    assert.throws(() => vendor(dist, target), /Refusing to vendor into/);
    assert.ok(!existsSync(join(outside, 'not-yet.js')));
    assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  });
  await t.test('a stale run that links outside', () => {
    const dist = site(PUBLISHED);
    const { target, outside } = linkedFixture();
    mkdirSync(join(target, 'runs'));
    symlinkSync(join(outside, 'stale.json'), join(target, 'runs', 'old.json'), 'file');
    assert.throws(() => vendor(dist, target), /Refusing to vendor into .*resolves outside the destination/s);
    assert.equal(readFileSync(join(outside, 'stale.json'), 'utf8'), 'outside dummy marker');
    assert.equal(readFileSync(join(target, 'manifest.json'), 'utf8'), manifest('9c386b11a911'));
  });
});

test('vendor still follows links that stay inside the destination, and a destination reached through a linked parent', () => {
  const dist = site(PUBLISHED);
  mkdirSync(join(dist, 'runs'));
  writeFileSync(join(dist, 'runs', 'new-run.json'), '{"new":true}');
  const real = mkdtempSync(join(work, 'real-parent-'));
  const parentLink = join(work, `parent-link-${Math.random().toString(16).slice(2)}`);
  dirLink(real, parentLink);
  const target = join(parentLink, 'workbench');
  mkdirSync(join(target, 'recorded'), { recursive: true });
  writeFileSync(join(target, 'recorded', 'stale.json'), '{}');
  dirLink(join(target, 'recorded'), join(target, 'runs'));
  assert.equal(vendor(dist, target), 2);
  assert.deepEqual(listing(join(real, 'workbench', 'recorded')), ['new-run.json']);
});

// Junctions can only be made on Windows; the containment check is also tested with Windows paths.
test('insidePath judges resolved Windows paths, including another drive', () => {
  assert.equal(insidePath('C:\\site\\workbench\\runs', 'C:\\site\\workbench', win32), true);
  assert.equal(insidePath('C:\\site\\workbench', 'C:\\site\\workbench', win32), true);
  assert.equal(insidePath('C:\\site\\other', 'C:\\site\\workbench', win32), false);
  assert.equal(insidePath('C:\\site\\workbench-2', 'C:\\site\\workbench', win32), false);
  assert.equal(insidePath('D:\\site\\workbench\\runs', 'C:\\site\\workbench', win32), false);
  assert.equal(insidePath('c:\\SITE\\Workbench\\..foo', 'C:\\site\\workbench', win32), true);
});

// Each copied file replaces whatever is at its name, instead of writing into what is there.
test('vendor replaces an existing output that is a hard link, leaving the other name unchanged', () => {
  const dist = site(PUBLISHED);
  writeFileSync(join(dist, 'replay.js'), 'export {}');
  const { target, outside } = linkedFixture();
  linkSync(join(outside, 'stale.json'), join(target, 'replay.js'));
  assert.equal(vendor(dist, target), 2);
  assert.equal(readFileSync(join(target, 'replay.js'), 'utf8'), 'export {}');
  assert.equal(readFileSync(join(outside, 'stale.json'), 'utf8'), 'outside dummy marker');
  assert.deepEqual(listing(outside), ['stale.json']);
  assert.deepEqual(listing(target), ['manifest.json', 'replay.js']);
});

test('vendor replaces an existing output that is a symlink with a regular file, without following it', () => {
  const dist = site(PUBLISHED);
  writeFileSync(join(dist, 'replay.js'), 'export {}');
  const target = site('9c386b11a911');
  mkdirSync(join(target, 'keep'));
  writeFileSync(join(target, 'keep', 'original.js'), 'site file');
  symlinkSync(join(target, 'keep', 'original.js'), join(target, 'replay.js'), 'file');
  assert.equal(vendor(dist, target), 2);
  assert.ok(lstatSync(join(target, 'replay.js')).isFile(), 'replay.js must be a regular file');
  assert.equal(readFileSync(join(target, 'replay.js'), 'utf8'), 'export {}');
  assert.equal(readFileSync(join(target, 'keep', 'original.js'), 'utf8'), 'site file');
  assert.deepEqual(listing(target), ['keep', 'manifest.json', 'replay.js']);
});

test('vendor leaves no temporary file behind when a copy cannot replace its name', () => {
  const dist = site(PUBLISHED);
  writeFileSync(join(dist, 'replay.js'), 'export {}');
  const target = site('9c386b11a911');
  mkdirSync(join(target, 'replay.js'));
  writeFileSync(join(target, 'replay.js', 'inside.txt'), 'site file');
  assert.throws(() => vendor(dist, target));
  assert.deepEqual(listing(target).filter(name => name.includes('.vendor-')), []);
  assert.equal(readFileSync(join(target, 'replay.js', 'inside.txt'), 'utf8'), 'site file');
});

// The shared check the exporter and the workbench log use before removing or opening a path.
test('refuseLinkedPath refuses a linked folder or file under its trusted base, and accepts plain paths', async () => {
  const { refuseLinkedPath } = await import('./vendor-into-site.mjs');
  assert.equal(typeof refuseLinkedPath, 'function');
  const base = mkdtempSync(join(work, 'linked-path-'));
  const outside = mkdtempSync(join(work, 'linked-outside-'));
  writeFileSync(join(outside, 'file.txt'), 'outside dummy marker');
  mkdirSync(join(base, 'plain', 'deeper'), { recursive: true });
  writeFileSync(join(base, 'plain', 'log.txt'), '');
  assert.doesNotThrow(() => refuseLinkedPath(join(base, 'plain', 'deeper', 'not-yet', 'x'), base));
  assert.doesNotThrow(() => refuseLinkedPath(join(base, 'plain', 'log.txt'), base));
  dirLink(outside, join(base, 'target'));
  assert.throws(() => refuseLinkedPath(join(base, 'target', 'export-replays'), base), /Refusing .*target/);
  assert.throws(() => refuseLinkedPath(join(base, 'target'), base), /Refusing .*target/);
  symlinkSync(join(outside, 'file.txt'), join(base, 'plain', 'leaf.txt'), 'file');
  assert.throws(() => refuseLinkedPath(join(base, 'plain', 'leaf.txt'), base), /Refusing .*leaf\.txt/);
  linkSync(join(outside, 'file.txt'), join(base, 'plain', 'hard.txt'));
  assert.throws(() => refuseLinkedPath(join(base, 'plain', 'hard.txt'), base), /Refusing .*hard\.txt/);
  assert.throws(() => refuseLinkedPath(outside, base), /Refusing .*outside/);
  assert.equal(readFileSync(join(outside, 'file.txt'), 'utf8'), 'outside dummy marker');
});

// The folder a file is written in is resolved again just before the rename and before any
// cleanup. hooks run at those two moments so the tests can replace the folder deterministically.
function swapFixture() {
  const within = realpathSync(mkdtempSync(join(work, 'swap-dest-')));
  const outside = mkdtempSync(join(work, 'swap-outside-'));
  mkdirSync(join(within, 'sub'));
  writeFileSync(join(outside, 'replay.js'), 'outside dummy marker');
  // Replace within/sub by a link to outside; plant a file named like the temporary file there.
  const swap = temp => {
    renameSync(join(within, 'sub'), join(within, 'sub-moved'));
    dirLink(outside, join(within, 'sub'));
    writeFileSync(join(outside, basename(temp)), 'outside dummy marker');
  };
  return { within, outside, swap };
}

test('replaceFile refuses to rename when its folder is replaced by a link after the temporary file is made', async () => {
  const { replaceFile } = await import('./vendor-into-site.mjs');
  const { within, outside, swap } = swapFixture();
  let planted;
  assert.throws(() => replaceFile(join(within, 'sub'), 'replay.js', 'export {}', {
    within, hooks: { beforeRename: temp => { planted = basename(temp); swap(temp); } },
  }), /Refusing/);
  assert.ok(planted, 'the beforeRename hook must run');
  assert.equal(readFileSync(join(outside, 'replay.js'), 'utf8'), 'outside dummy marker');
  assert.equal(readFileSync(join(outside, planted), 'utf8'), 'outside dummy marker');
  assert.deepEqual(readdirSync(outside).sort(), [planted, 'replay.js'].sort());
});

test('replaceFile skips the cleanup when its folder is replaced by a link after a failed rename, and reports the failure', async () => {
  const { replaceFile } = await import('./vendor-into-site.mjs');
  const { within, outside, swap } = swapFixture();
  mkdirSync(join(within, 'sub', 'replay.js'));
  writeFileSync(join(within, 'sub', 'replay.js', 'inside.txt'), 'site file');
  let planted;
  assert.throws(() => replaceFile(join(within, 'sub'), 'replay.js', 'export {}', {
    within, hooks: { beforeCleanup: temp => { planted = basename(temp); swap(temp); } },
  }), error => ['EISDIR', 'ENOTEMPTY', 'EEXIST', 'EPERM'].includes(error.code));
  assert.ok(planted, 'the beforeCleanup hook must run');
  assert.equal(readFileSync(join(outside, planted), 'utf8'), 'outside dummy marker');
  assert.equal(readFileSync(join(outside, 'replay.js'), 'utf8'), 'outside dummy marker');
  assert.equal(readFileSync(join(within, 'sub-moved', 'replay.js', 'inside.txt'), 'utf8'), 'site file');
});
