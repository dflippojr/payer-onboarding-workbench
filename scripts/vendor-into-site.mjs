// Copy the replay bundle into a website, or check whether a website's copy is stale.
//   node scripts/vendor-into-site.mjs <site>/public/workbench                 from site-dist/ (node scripts/export-replays.mjs)
//   node scripts/vendor-into-site.mjs --from-release <site>/public/workbench  from the bundle published from main
//   node scripts/vendor-into-site.mjs --check <site>/public/workbench         exit 0 current, 1 stale, 2 could not tell
// Vendoring overwrites the bundle's files in the target and drops recorded runs the new bundle
// no longer has (runs/*.json); nothing else in the target is touched.
// It refuses, before changing anything, a target whose paths resolve (through symlinks or
// junctions) outside the target or into the bundle. Each copied file is written to a new
// temporary file and renamed over its name, so a link at that name is replaced, not followed.
// Folders are resolved again, and must lie inside the target and outside the bundle, at these
// points: the runs folder just before each stale run is removed (by its real path); each folder
// just before it is created; and the folder of each copied file before its temporary file is
// made, just before the rename, and before the temporary file is removed after a failure. At the
// last two points the folder must also still resolve to where the temporary file was made; a
// cleanup that fails that check is skipped and the original failure is reported. The folder
// that holds the target is trusted: vendoring assumes no other process changes the target or
// that folder while it runs, and the checks narrow, but do not close, the window for a change.
// The published bundle is the rolling replay-bundle pre-release that publish-replay-bundle.yml
// replaces after every green CI run on main. WORKBENCH_RELEASE_URL and WORKBENCH_API_URL point
// the release modes elsewhere (the tests use a local server); GITHUB_TOKEN, when set, is sent to
// the GitHub API only. This script needs nothing but Node 22+ and tar, so a website repository
// can run a copy of it without building this project.
import { spawnSync } from 'node:child_process';
import { closeSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import nodePath, { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(import.meta.dirname, '..');
const USAGE = 'Usage: node scripts/vendor-into-site.mjs [--check | --from-release] <site>/public/workbench';
export const RELEASE_URL = 'https://github.com/dflippojr/payer-onboarding-workbench/releases/download/replay-bundle';
export const API_URL = 'https://api.github.com/repos/dflippojr/payer-onboarding-workbench';
export const BUNDLE_ASSET = 'replay-bundle.tar.gz';

/** Whether child is parent or lies under it, by path text; path is node:path or one of its platform variants. */
export function insidePath(child, parent, path = nodePath) {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}
const inside = (child, parent) => insidePath(child, parent);

/** The path's real location: links (and Windows junctions) are followed in the part that exists; the rest is appended. */
export function realLocation(path) {
  const missing = [];
  for (let p = resolve(path); ; p = dirname(p)) {
    if (existsSync(p)) return join(realpathSync.native(p), ...missing);
    try {
      lstatSync(p);
    } catch {
      if (dirname(p) === p) return resolve(path);
      missing.unshift(basename(p));
      continue;
    }
    throw new Error(`Refusing ${path}: ${p} is a link to nothing, so where it leads cannot be told.`);
  }
}

/**
 * Refuses path when it, or any folder between the trusted base and it, is a symlink or a
 * junction, or when it is a file with other hard links. Parts that do not exist yet are fine.
 * Call it just before removing or opening path.
 */
export function refuseLinkedPath(path, base) {
  const full = resolve(path);
  const top = resolve(base);
  if (!insidePath(full, top)) throw new Error(`Refusing ${path}: it is not under ${base}.`);
  const parts = relative(top, full).split(sep).filter(Boolean);
  for (let i = 1; i <= parts.length; i++) {
    const p = join(top, ...parts.slice(0, i));
    let entry;
    try {
      entry = lstatSync(p);
    } catch (error) {
      if (error.code === 'ENOENT') return;
      throw error;
    }
    if (entry.isSymbolicLink()) throw new Error(`Refusing ${path}: ${p} is a link (a symlink or junction); replace it with a plain folder.`);
    if (i === parts.length && entry.isFile() && entry.nlink > 1) throw new Error(`Refusing ${path}: it is a file with other hard links.`);
  }
}

/** Refuses, through refuse, a path whose real location is outside within or inside avoid. */
function checkResolved(path, real, { within, avoid, refuse }) {
  if (!insidePath(real, within)) refuse(`${path} resolves outside the destination, to ${real}`);
  if (avoid && insidePath(real, avoid)) refuse(`${path} resolves into the bundle, to ${real}`);
}

/**
 * Checks, before anything is changed, every destination path vendoring will remove or write
 * through: the destination itself, its runs folder and stale runs, and each folder and file on
 * the way to every copied file. Each must resolve inside the destination and outside the bundle.
 */
function checkDestination(dist, target, files, staleRuns) {
  const realDist = realpathSync.native(dist);
  const realTarget = realLocation(target);
  const refuse = why => {
    throw new Error(`Refusing to vendor into ${target}: ${why}. Pick a plain folder outside the bundle that does not contain this repository.`);
  };
  if (insidePath(realTarget, realDist) || insidePath(realpathSync.native(root), realTarget)) {
    refuse(`it resolves to ${realTarget}, inside the bundle or around this repository`);
  }
  const paths = new Set([join(target, 'runs'), ...staleRuns.map(name => join(target, 'runs', name))]);
  for (const file of files) {
    const parts = file.split(sep);
    for (let i = 1; i <= parts.length; i++) paths.add(join(target, ...parts.slice(0, i)));
  }
  for (const path of paths) {
    let entry;
    try {
      entry = lstatSync(path);
    } catch {
      continue; // not there yet: vendoring creates it inside a folder already checked
    }
    let real;
    try {
      real = realpathSync.native(path);
    } catch {
      refuse(`${path} is a link to nothing`);
    }
    if (!insidePath(real, realTarget)) refuse(`${path} resolves outside the destination, to ${real}`);
    if (insidePath(real, realDist)) refuse(`${path} resolves into the bundle, to ${real}`);
    if (!entry.isSymbolicLink() && !entry.isDirectory() && !entry.isFile()) refuse(`${path} is neither a file nor a folder`);
  }
  return { within: realTarget, avoid: realDist, refuse };
}

/**
 * Writes data to dir/name through a new file created only if absent ("wx") in the folder's real
 * location, then renamed over the name, so whatever is at the name (a file, a hard link or a
 * symlink) is replaced rather than written into. The folder is resolved, and must be inside within
 * (and outside avoid, when given), before the temporary file is made, again just before the
 * rename, and again before the temporary file is removed after a failure; dir and the temporary
 * file's folder must both still resolve to where the temporary file was made. A cleanup that
 * fails that check is skipped, nothing is removed, and the original failure is thrown.
 * hooks.beforeRename and hooks.beforeCleanup, given the temporary file's path, are for tests.
 */
export function replaceFile(dir, name, data, { within, avoid, refuse = why => { throw new Error(`Refusing: ${why}.`); }, hooks = {} }) {
  const realDir = realpathSync.native(dir);
  checkResolved(dir, realDir, { within, avoid, refuse });
  const temp = join(realDir, `.${name}.vendor-${randomBytes(6).toString('hex')}.tmp`);
  // Refuses unless dir and the temporary file's folder still resolve to realDir, inside within.
  const recheck = () => {
    for (const path of [dir, dirname(temp)]) {
      const now = realpathSync.native(path);
      checkResolved(path, now, { within, avoid, refuse });
      if (now !== realDir) refuse(`${path} now resolves to ${now}, not ${realDir} where the temporary file was made`);
    }
  };
  const fd = openSync(temp, 'wx');
  try {
    try {
      writeFileSync(fd, data);
    } finally {
      closeSync(fd);
    }
    hooks.beforeRename?.(temp);
    recheck();
    renameSync(temp, join(realDir, name));
  } catch (error) {
    hooks.beforeCleanup?.(temp);
    let safe = true;
    try {
      recheck();
    } catch {
      safe = false; // never remove through a folder that no longer resolves where it did
    }
    if (safe) rmSync(temp, { force: true });
    throw error;
  }
}

/**
 * Copies every file under dist into target, after removing the target's runs/*.json; each copied
 * file replaces what is at its name instead of writing into it. Returns the file count. Refuses,
 * before changing anything, a target whose paths resolve outside it or into dist, and checks each
 * folder again just before it is changed.
 */
export function vendor(dist, target) {
  if (!existsSync(join(dist, 'manifest.json'))) throw new Error(`No bundle in ${dist}: it has no manifest.json.`);
  if (inside(target, dist) || inside(root, target)) {
    throw new Error(`Refusing to vendor into ${target}: pick a folder outside the bundle that does not contain this repository.`);
  }
  const files = [];
  (function walk(dir) {
    if (!lstatSync(dir).isDirectory()) {
      throw new Error(`Refusing ${dir}: bundle may contain only regular files and directories.`);
    }
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      const entry = lstatSync(p);
      if (entry.isDirectory()) walk(p);
      else if (entry.isFile()) files.push(relative(dist, p));
      else throw new Error(`Refusing ${p}: bundle may contain only regular files and directories.`);
    }
  })(dist);
  const runsDir = join(target, 'runs');
  const staleRuns = existsSync(runsDir) && statSync(runsDir).isDirectory()
    ? readdirSync(runsDir).filter(n => n.endsWith('.json'))
    : [];
  const resolved = checkDestination(dist, target, files, staleRuns);
  for (const name of staleRuns) {
    const realRuns = realpathSync.native(runsDir);
    checkResolved(runsDir, realRuns, resolved);
    rmSync(join(realRuns, name));
  }
  for (const file of files) {
    const dir = resolve(target, file, '..');
    checkResolved(dir, realLocation(dir), resolved);
    mkdirSync(dir, { recursive: true });
    replaceFile(dir, basename(file), readFileSync(join(dist, file)), resolved);
  }
  return files.length;
}

async function get(url, headers = {}) {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(60_000) });
  if (!response.ok) throw new Error(`GET ${url}: HTTP ${response.status}`);
  return response;
}

/** The commit a manifest was exported from, without the -dirty suffix, or null when it has none. */
export function manifestCommit(manifest) {
  const commit = typeof manifest?.gitCommit === 'string' ? manifest.gitCommit.replace(/-dirty$/, '') : '';
  return /^[0-9a-f]{7,40}$/.test(commit) ? commit : null;
}

/**
 * Compares the target's manifest.json with the published one. Resolves to { current, published,
 * behind, ahead }: behind is how many main commits the published bundle has that the target's
 * lacks. Throws when either manifest or the comparison can't be read.
 */
export async function checkStaleness(target, { releaseUrl = RELEASE_URL, apiUrl = API_URL, token } = {}) {
  const path = join(target, 'manifest.json');
  if (!existsSync(path)) throw new Error(`No manifest.json in ${target}; nothing has been vendored there.`);
  const current = manifestCommit(JSON.parse(readFileSync(path, 'utf8')));
  const published = manifestCommit(await (await get(`${releaseUrl}/manifest.json`)).json());
  if (!published) throw new Error(`The published manifest at ${releaseUrl}/manifest.json has no gitCommit.`);
  if (!current) return { current, published, behind: null, ahead: 0 };
  if (published.startsWith(current) || current.startsWith(published)) return { current, published, behind: 0, ahead: 0 };
  const headers = { Accept: 'application/vnd.github+json', ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const compare = await (await get(`${apiUrl}/compare/${current}...${published}`, headers)).json();
  if (!Number.isInteger(compare.ahead_by) || !Number.isInteger(compare.behind_by)) {
    throw new Error(`The comparison of ${current} with ${published} has no commit counts.`);
  }
  return { current, published, behind: compare.ahead_by, ahead: compare.behind_by };
}

/** Downloads the published bundle into a new temporary folder and returns that folder. */
export async function downloadRelease({ releaseUrl = RELEASE_URL } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'pw-replay-bundle-'));
  try {
    const archive = join(dir, BUNDLE_ASSET);
    writeFileSync(archive, Buffer.from(await (await get(`${releaseUrl}/${BUNDLE_ASSET}`)).arrayBuffer()));
    const tar = args => {
      const result = spawnSync('tar', args, { cwd: dir, encoding: 'utf8' });
      if (result.status !== 0) throw new Error(`tar ${args.join(' ')} failed: ${result.error?.message ?? result.stderr.trim()}`);
      return result.stdout;
    };
    for (const entry of tar(['-tzf', BUNDLE_ASSET]).split('\n').filter(Boolean)) {
      if (isAbsolute(entry) || /^[A-Za-z]:/.test(entry) || entry.split(/[\\/]/).includes('..')) {
        throw new Error(`Refusing ${BUNDLE_ASSET}: entry ${entry} would land outside the bundle.`);
      }
    }
    // Both GNU tar and bsdtar prefix verbose entries with the member's type. Check
    // metadata before extraction: safe names alone do not stop links escaping the root.
    for (const entry of tar(['-tvzf', BUNDLE_ASSET]).split('\n').filter(Boolean)) {
      if (!/^[-d]/.test(entry)) {
        throw new Error(`Refusing ${BUNDLE_ASSET}: bundle may contain only regular files and directories.`);
      }
    }
    const bundle = join(dir, 'bundle');
    mkdirSync(bundle);
    tar(['-xzf', BUNDLE_ASSET, '-C', 'bundle']);
    return bundle;
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}

async function main(args) {
  const mode = args[0]?.startsWith('--') ? args.shift() : null;
  if (args.length !== 1 || (mode && mode !== '--check' && mode !== '--from-release')) {
    console.error(USAGE);
    return 2;
  }
  const target = resolve(args[0]);
  const releaseUrl = process.env.WORKBENCH_RELEASE_URL || RELEASE_URL;
  if (mode === '--check') {
    const { current, published, behind, ahead } = await checkStaleness(target, {
      releaseUrl, apiUrl: process.env.WORKBENCH_API_URL || API_URL, token: process.env.GITHUB_TOKEN,
    });
    if (!current) {
      console.log(`stale: ${target}/manifest.json names no clean commit; the published bundle is ${published}`);
      return 1;
    }
    if (behind > 0) {
      console.log(`stale by ${behind} commits: ${target} has ${current}, the published bundle is ${published}`);
      return 1;
    }
    console.log(ahead > 0
      ? `current: ${target} has ${current}, ${ahead} commits newer than the published bundle ${published}`
      : `current: ${target} has ${current}, the published bundle`);
    return 0;
  }
  if (mode === '--from-release') {
    const bundle = await downloadRelease({ releaseUrl });
    try {
      const count = vendor(bundle, target);
      const commit = manifestCommit(JSON.parse(readFileSync(join(bundle, 'manifest.json'), 'utf8')));
      console.log(`Vendored ${count} files from the published bundle (${commit}) into ${target}`);
    } finally {
      rmSync(resolve(bundle, '..'), { recursive: true, force: true });
    }
    return 0;
  }
  if (!existsSync(join(root, 'site-dist', 'manifest.json'))) {
    console.error('No bundle in site-dist/; run node scripts/export-replays.mjs first, or use --from-release.');
    return 1;
  }
  console.log(`Vendored ${vendor(join(root, 'site-dist'), target)} files from site-dist/ into ${target}`);
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = process.argv.includes('--check') ? 2 : 1;
  }
}
