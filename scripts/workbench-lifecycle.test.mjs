// node --experimental-vm-modules --test --test-timeout=10000 scripts/workbench-lifecycle.test.mjs
// The timeout turns a regression to an unbounded cleanup wait into a failed test instead of a hung job.
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import * as url from 'node:url';
import { createContext, SourceTextModule, SyntheticModule } from 'node:vm';

const repoRoot = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), '..');
const source = readFileSync(new URL('./workbench-lifecycle.mjs', import.meta.url), 'utf8');
// realRoot runs the lifecycle module with its real fs against a repository root of the caller's choosing.
async function fixture({ platform = 'linux', env = {}, jars = ['workbench-app-1.jar',
  'workbench-app-0.jar.original'], log = 'started on port 43210',
  buildResult = { status: 0 }, spawnError, synchronousError, afterDelay, realRoot, refuseLog = false } = {}) {
  const child = new EventEmitter();
  Object.assign(child, { pid: 12345, exitCode: null, signalCode: null, kills: 0, signals: [], unrefs: 0 });
  child.kill = signal => { child.kills++; child.signals.push(signal); return true; };
  child.unref = () => { child.unrefs++; };
  const parent = new EventEmitter();
  Object.assign(parent, { platform, env, exits: [], exit(code) { this.exits.push(code); } });
  const calls = { builds: [], spawns: [], opens: [], closes: [], delays: [], logs: [], errors: [], checks: [] };
  let now = 0, nextTimer = 0;
  const timers = new Map();
  function advance(ms) {
    const end = now + ms;
    while (true) {
      const due = [...timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      const [id, timer] = due;
      timers.delete(id);
      now = timer.at;
      timer.callback();
    }
    now = end;
  }
  const context = createContext({ process: parent, console: {
    log: text => calls.logs.push(text), error: text => calls.errors.push(text),
  }, setTimeout(callback, ms) { const id = ++nextTimer; timers.set(id, { callback, at: now + ms }); return id; },
  clearTimeout(id) { timers.delete(id); } });
  const modules = {
    'node:child_process': {
      spawnSync(...args) { calls.builds.push(args); return buildResult; },
      spawn(...args) {
        calls.spawns.push(args);
        if (synchronousError) throw synchronousError;
        if (spawnError) { child.pid = undefined; queueMicrotask(() => child.emit('error', spawnError)); }
        return child;
      },
    },
    'node:fs': {
      existsSync: realRoot ? existsSync : () => true,
      readdirSync: realRoot ? readdirSync : () => [...jars], readFileSync: () => log,
      openSync(...args) { calls.opens.push(args); return 42; },
      closeSync(fd) { calls.closes.push(fd); },
    },
    'node:path': path, 'node:url': url,
    './vendor-into-site.mjs': { refuseLinkedPath(...args) {
      calls.checks.push(args);
      if (refuseLog) throw new Error(`Refusing ${args[0]}: test refusal`);
    } },
    'node:timers/promises': { async setTimeout(ms) {
      calls.delays.push(ms);
      afterDelay?.(child, calls.delays.length);
    } },
  };
  const module = new SourceTextModule(source, { context,
    initializeImportMeta(meta) {
      meta.url = realRoot
        ? url.pathToFileURL(path.join(realRoot, 'scripts', 'workbench-lifecycle.mjs')).href
        : new URL('./workbench-lifecycle.mjs', import.meta.url).href;
    } });
  await module.link(specifier => {
    const values = modules[specifier];
    return new SyntheticModule(Object.keys(values), function () {
      for (const [key, value] of Object.entries(values)) this.setExport(key, value);
    }, { context });
  });
  await module.evaluate();
  return { child, parent, calls, timers, advance, create: module.namespace.createWorkbench, root: module.namespace.root,
    javaBin: module.namespace.javaBin };
}

test('import is inert; creation installs signals but does not build or spawn', async () => {
  const f = await fixture();
  assert.deepEqual(f.parent.eventNames(), []);
  const app = f.create('DEMO_SKIP_BUILD');
  assert.deepEqual(f.parent.eventNames(), ['SIGINT', 'SIGTERM']);
  assert.deepEqual(f.calls.builds, []);
  assert.deepEqual(f.calls.spawns, []);
  await app.stop();
  assert.equal(f.child.kills, 0);
});

for (const platform of ['linux', 'win32']) {
  test(`build and Java resolution on ${platform}; one app jar and descriptor ownership`, async () => {
    const f = await fixture({ platform, env: { JAVA_HOME: path.resolve('jdk') } });
    const app = f.create('DEMO_SKIP_BUILD');
    const jar = app.build();
    assert.equal(jar, path.join(f.root, 'workbench-app', 'target', 'workbench-app-1.jar'));
    const [command, args, options] = f.calls.builds[0];
    assert.equal(command, platform === 'win32' ? 'cmd.exe' : './mvnw');
    assert.deepEqual(Array.from(args), [...(platform === 'win32' ? ['/d', '/c', '.\\mvnw.cmd'] : []),
      '-B', '-q', '-pl', 'workbench-app', '-am', 'package', '-DskipTests']);
    assert.equal(options.cwd, f.root);
    assert.equal(options.stdio, 'inherit');
    assert.equal(await app.start(jar, 'app.log'), 'http://127.0.0.1:43210');
    const [java, javaArgs, javaOptions] = f.calls.spawns[0];
    assert.equal(java, path.join(path.resolve('jdk'), 'bin', platform === 'win32' ? 'java.exe' : 'java'));
    assert.deepEqual(Array.from(javaArgs), ['-jar', jar, '--server.port=0']);
    assert.deepEqual(Array.from(javaOptions.stdio), ['ignore', 42, 42]);
    assert.equal(javaOptions.cwd, f.root);
    assert.equal(javaOptions.windowsHide, true);
    assert.deepEqual(f.calls.opens.map(args => Array.from(args)), [['app.log', 'w']]);
    assert.deepEqual(f.calls.closes, [42]);
  });
}

test('start passes extra application arguments after the port', async () => {
  const f = await fixture();
  await f.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log', ['--workbench.custom-endpoints.enabled=true']);
  assert.deepEqual(Array.from(f.calls.spawns[0][1]),
    ['-jar', 'app.jar', '--server.port=0', '--workbench.custom-endpoints.enabled=true']);
});

for (const skip of ['DEMO_SKIP_BUILD', 'EXPORT_SKIP_BUILD']) {
  test(`${skip} skips only for 1 and retains the missing-jar message`, async () => {
    const f = await fixture({ env: { [skip]: '1' }, jars: [] });
    assert.throws(() => f.create(skip).build(), { message: `No workbench-app jar; run without ${skip}` });
    assert.equal(f.calls.builds.length, 0);
    const other = await fixture({ env: { [skip]: 'true' } });
    other.create(skip).build();
    assert.equal(other.calls.builds.length, 1);
  });
}

for (const skip of ['DEMO_SKIP_BUILD', 'EXPORT_SKIP_BUILD']) {
  test(`${skip} refuses two app jars (a stale build beside the new one) and names both`, async () => {
    const jars = ['workbench-app-0.1.0-SNAPSHOT.jar', 'workbench-app-0.2.0-SNAPSHOT.jar'];
    const skipped = await fixture({ env: { [skip]: '1' }, jars });
    assert.throws(() => skipped.create(skip).build(),
      error => jars.every(jar => error.message.includes(jar)) && error.message.includes('./mvnw clean package'));
    assert.equal(skipped.calls.builds.length, 0);
    const built = await fixture({ jars });
    assert.throws(() => built.create(skip).build(),
      error => jars.every(jar => error.message.includes(jar)) && error.message.includes('./mvnw clean package'));
    assert.equal(built.calls.builds.length, 1);
  });
}

// The lifecycle module reads <root>/workbench-app/target with the real fs: the repository root is a temp directory.
for (const skip of ['DEMO_SKIP_BUILD', 'EXPORT_SKIP_BUILD']) {
  test(`${skip} fails two jars in a real temp target and names both, with and without a build`, async () => {
    const realRoot = mkdtempSync(path.join(tmpdir(), 'lifecycle-root-'));
    try {
      const target = path.join(realRoot, 'workbench-app', 'target');
      mkdirSync(target, { recursive: true });
      const jars = ['workbench-app-0.1.0-SNAPSHOT.jar', 'workbench-app-0.2.0-SNAPSHOT.jar'];
      for (const jar of jars) writeFileSync(path.join(target, jar), '');
      const named = error => jars.every(jar => error.message.includes(jar)) && error.message.includes('./mvnw clean package');
      const skipped = await fixture({ env: { [skip]: '1' }, realRoot });
      assert.throws(() => skipped.create(skip).build(), named);
      assert.equal(skipped.calls.builds.length, 0);
      const built = await fixture({ realRoot });
      assert.throws(() => built.create(skip).build(), named);
      assert.equal(built.calls.builds.length, 1);
    } finally {
      rmSync(realRoot, { recursive: true, force: true });
    }
  });
}

test('Maven spawn and nonzero status failures retain their errors', async () => {
  const error = new Error('wrapper missing');
  const f = await fixture({ buildResult: { error } });
  assert.throws(() => f.create('DEMO_SKIP_BUILD').build(), value => value === error);
  const failed = await fixture({ buildResult: { status: 7 } });
  assert.throws(() => failed.create('DEMO_SKIP_BUILD').build(), { message: 'Build failed with exit code 7' });
});

test('spawn failure closes the descriptor and cleanup never signals a missing child', async () => {
  const error = new Error('java missing');
  const f = await fixture({ spawnError: error, log: '' });
  const app = f.create('DEMO_SKIP_BUILD');
  await assert.rejects(app.start('app.jar', 'app.log'), value => value === error);
  assert.deepEqual(f.calls.closes, [42]);
  await app.stop();
  assert.equal(f.child.kills, 0);
  assert.equal(f.calls.spawns[0][0], 'java');
  const sync = await fixture({ synchronousError: error });
  await assert.rejects(sync.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log'), value => value === error);
  assert.deepEqual(sync.calls.closes, [42]);
});

for (const exit of [{ exitCode: 9 }, { signalCode: 'SIGTERM' }]) {
  test(`early exit (${JSON.stringify(exit)}) retains log hint and cleanup does not kill`, async () => {
    const f = await fixture({ log: '', afterDelay(child) { Object.assign(child, exit); child.emit('exit'); } });
    const app = f.create('EXPORT_SKIP_BUILD');
    await assert.rejects(app.start('app.jar', 'export/app.log'),
      { message: 'The workbench exited during startup; see export/app.log' });
    await app.stop();
    assert.equal(f.child.kills, 0);
  });
}

test('startup timeout polls 120 times at 1 s and cleanup waits for the exact child', async () => {
  const f = await fixture({ log: '' });
  const app = f.create('EXPORT_SKIP_BUILD');
  await assert.rejects(app.start('app.jar', 'export/app.log'),
    { message: 'The workbench did not start within 120 s; see export/app.log' });
  assert.deepEqual(f.calls.delays, Array(120).fill(1000));
  const stopped = app.stop();
  f.child.exitCode = 0;
  f.child.emit('exit', 0);
  await stopped;
  assert.equal(f.child.kills, 1);
});

test('concurrent and repeated stops share one pending exit and signal only the owned child', async () => {
  const f = await fixture();
  const unrelated = new EventEmitter();
  let unrelatedKills = 0;
  unrelated.kill = () => { unrelatedKills++; };
  const app = f.create('DEMO_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  let settled = false;
  const first = app.stop();
  first.then(() => { settled = true; });
  const second = app.stop();
  assert.equal(first, second);
  await Promise.resolve();
  assert.equal(settled, false);
  assert.equal(f.child.kills, 1);
  assert.equal(f.child.listenerCount('exit'), 1);
  unrelated.emit('exit', 0);
  await Promise.resolve();
  assert.equal(settled, false);
  f.child.signalCode = 'SIGTERM';
  f.child.emit('exit', null, 'SIGTERM');
  await Promise.all([first, second, app.stop()]);
  assert.equal(f.child.kills, 1);
  assert.equal(unrelatedKills, 0);
});

for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
  test(`${signal} waits for cleanup then exits ${code}, including a concurrent finally stop`, async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    f.parent.emit(signal);
    const stopped = app.stop();
    await Promise.resolve();
    assert.deepEqual(f.parent.exits, []);
    assert.equal(f.child.kills, 1);
    f.child.exitCode = 0;
    f.child.emit('exit', 0);
    await stopped;
    await Promise.resolve();
    assert.deepEqual(f.parent.exits, [code]);
    assert.equal(f.child.kills, 1);
  });
}

function assertCleanStop(f) {
  assert.equal(f.child.listenerCount('exit'), 0);
  // The startup error observer remains; cleanup adds no lasting error listener.
  assert.equal(f.child.listenerCount('error'), 1);
  assert.equal(f.timers.size, 0);
}

test('a stubborn child gets only owned SIGKILL after the full grace period', async () => {
  const f = await fixture();
  const unrelated = new EventEmitter();
  let unrelatedKills = 0;
  unrelated.kill = () => { unrelatedKills++; };
  const app = f.create('DEMO_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  const stopped = app.stop();
  f.advance(4999);
  assert.deepEqual(f.child.signals, ['SIGTERM']);
  unrelated.emit('exit');
  f.advance(1);
  assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
  assert.equal(stopped, app.stop());
  assert.equal(f.timers.size, 1);
  f.advance(4999);
  f.child.signalCode = 'SIGKILL';
  f.child.emit('exit', null, 'SIGKILL');
  await stopped;
  f.advance(10000);
  assertCleanStop(f);
  assert.equal(f.child.unrefs, 0);
  assert.equal(unrelatedKills, 0);
});

test('final exit timeout rejects every waiter and releases the live child handle', async () => {
  const f = await fixture();
  const app = f.create('EXPORT_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  const first = app.stop();
  const rejected = assert.rejects(first, /owned child PID 12345 did not exit within 5000 ms after SIGKILL/);
  assert.equal(first, app.stop());
  f.advance(10000);
  await rejected;
  assert.equal(first, app.stop());
  await assert.rejects(app.stop(), /cleanup failed/);
  assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
  assert.equal(f.child.unrefs, 1);
  assertCleanStop(f);
  f.child.emit('exit', 0);
  f.advance(10000);
  assert.equal(f.child.unrefs, 1);
});

for (const outcome of ['false', 'throw', 'error']) {
  test('SIGTERM ' + outcome + ' immediately escalates and can still observe exit', async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    const kill = f.child.kill;
    f.child.kill = signal => {
      kill(signal);
      if (signal === 'SIGKILL') { f.child.emit('exit', null, signal); return true; }
      if (outcome === 'throw') throw new Error('denied');
      if (outcome === 'error') f.child.emit('error', new Error('denied'));
      return false;
    };
    const first = app.stop();
    assert.equal(first, app.stop());
    await first;
    assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
    assertCleanStop(f);
  });

  test('SIGKILL ' + outcome + ' is bounded and preserves useful failure detail', async () => {
    const f = await fixture();
    const app = f.create('EXPORT_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    const kill = f.child.kill;
    f.child.kill = signal => {
      kill(signal);
      if (signal === 'SIGTERM') return true;
      if (outcome === 'throw') throw new Error('denied');
      if (outcome === 'error') f.child.emit('error', new Error('denied'));
      return false;
    };
    const stopped = app.stop();
    const rejected = assert.rejects(stopped, outcome === 'false' ? /SIGKILL kill[(][)] returned false/ : /SIGKILL: denied/);
    f.advance(10000);
    await rejected;
    assert.equal(stopped, app.stop());
    assert.equal(f.child.unrefs, 1);
    assertCleanStop(f);
  });
}

test('false for both kills without events retains both outcomes', async () => {
  const f = await fixture();
  const app = f.create('DEMO_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  f.child.kill = signal => { f.child.signals.push(signal); return false; };
  const stopped = app.stop();
  const rejected = assert.rejects(stopped, /SIGTERM kill[(][)] returned false; SIGKILL kill[(][)] returned false/);
  assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
  f.advance(5000);
  await rejected;
  assertCleanStop(f);
});

test('an asynchronous graceful kill error escalates without duplicate force attempts', async () => {
  const f = await fixture();
  const app = f.create('DEMO_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  const stopped = app.stop();
  f.child.emit('error', new Error('SIGTERM failed'));
  f.child.emit('error', new Error('SIGKILL failed'));
  assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
  f.child.exitCode = 0;
  f.child.emit('exit', 0);
  await stopped;
  assertCleanStop(f);
});

for (const phase of ['SIGTERM', 'SIGKILL']) {
  test('synchronous exit during ' + phase + ' clears waits and shares a reentrant stop', async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    let reentrant;
    const kill = f.child.kill;
    f.child.kill = signal => {
      kill(signal);
      reentrant = app.stop();
      if (signal === phase) f.child.emit('exit', 0);
      return false;
    };
    const first = app.stop();
    assert.equal(first, reentrant);
    await first;
    assert.deepEqual(f.child.signals, phase === 'SIGTERM' ? ['SIGTERM'] : ['SIGTERM', 'SIGKILL']);
    assertCleanStop(f);
  });
}

for (const elapsed of [5000, 10000]) {
  test('exit state racing a timeout at ' + elapsed + ' ms wins without an exit event', async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    const stopped = app.stop();
    f.advance(elapsed - 1);
    f.child.exitCode = 0;
    f.advance(1);
    await stopped;
    assert.equal(f.child.kills, elapsed === 5000 ? 1 : 2);
    assertCleanStop(f);
  });
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  test(signal + ' reports rejected cleanup and exits 1 without an unhandled rejection', async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    f.parent.emit(signal);
    const stopped = app.stop();
    const rejected = assert.rejects(stopped, /cleanup failed/);
    f.advance(10000);
    await rejected;
    assert.deepEqual(f.parent.exits, [1]);
    assert.match(f.calls.errors[0], /owned child PID 12345/);
    assertCleanStop(f);
  });
}

for (const script of ['demo.mjs', 'export-replays.mjs']) {
  test(script + ' explicitly reports cleanup rejection in its finally path', async () => {
    const errors = [];
    const parent = { exitCode: 0 };
    let stops = 0;
    const context = createContext({ process: parent, console: { error: message => errors.push(message) } });
    const lifecycle = { root: '.', createWorkbench: () => ({
      build() { throw new Error('build failed'); },
      async stop() { stops++; throw new Error('cleanup failed'); },
    }) };
    const modules = { 'node:path': path, 'node:child_process': { spawnSync() {} },
      'node:fs': Object.fromEntries(['mkdirSync', 'readdirSync', 'readFileSync', 'rmSync', 'writeFileSync', 'copyFileSync']
        .map(name => [name, () => {}])), './workbench-lifecycle.mjs': lifecycle,
      './vendor-into-site.mjs': { refuseLinkedPath() {}, replaceFile() {}, realLocation: dir => dir } };
    const module = new SourceTextModule(readFileSync(new URL(script, import.meta.url), 'utf8'), { context });
    await module.link(specifier => {
      const values = modules[specifier];
      return new SyntheticModule(Object.keys(values), function () {
        for (const [key, value] of Object.entries(values)) this.setExport(key, value);
      }, { context });
    });
    await module.evaluate();
    assert.equal(stops, 1);
    assert.equal(parent.exitCode, 1);
    assert.deepEqual(errors, ['build failed', 'cleanup failed']);
  });
}

for (const second of ['SIGINT', 'SIGTERM']) {
  test('a second ' + second + ' in the grace window forces SIGKILL but exits only after the child', async () => {
    const f = await fixture();
    const app = f.create('DEMO_SKIP_BUILD');
    await app.start('app.jar', 'app.log');
    f.parent.emit('SIGINT');
    assert.equal(f.calls.logs.at(-1), 'Stopping workbench PID 12345 (Ctrl+C again to force)');
    f.advance(1000);
    assert.deepEqual(f.child.signals, ['SIGTERM']);
    f.parent.emit(second);
    assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
    f.parent.emit(second);
    assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
    await Promise.resolve();
    assert.deepEqual(f.parent.exits, []);
    assert.equal(f.calls.logs.filter(line => line.startsWith('Stopping')).length, 1);
    f.child.signalCode = 'SIGKILL';
    f.child.emit('exit', null, 'SIGKILL');
    await app.stop();
    await Promise.resolve();
    assert.deepEqual(f.parent.exits, [130]);
    assertCleanStop(f);
  });
}

test('a forced child that never exits still reports the bounded cleanup failure', async () => {
  const f = await fixture();
  const app = f.create('DEMO_SKIP_BUILD');
  await app.start('app.jar', 'app.log');
  f.parent.emit('SIGTERM');
  f.parent.emit('SIGINT');
  const rejected = assert.rejects(app.stop(), /did not exit within 5000 ms after SIGKILL/);
  f.advance(4999);
  assert.deepEqual(f.parent.exits, []);
  f.advance(1);
  await rejected;
  await Promise.resolve();
  assert.deepEqual(f.parent.exits, [1]);
  assert.deepEqual(f.child.signals, ['SIGTERM', 'SIGKILL']);
  assertCleanStop(f);
});

test('signals without an owned child print no hint and repeat harmlessly', async () => {
  const f = await fixture();
  f.create('DEMO_SKIP_BUILD');
  f.parent.emit('SIGINT');
  f.parent.emit('SIGINT');
  await Promise.resolve();
  await Promise.resolve();
  assert.deepEqual(f.parent.exits, [130]);
  assert.deepEqual(f.calls.logs, []);
  assert.equal(f.child.kills, 0);
});

for (const env of [{}, { JAVA_HOME: path.resolve('jdk') }]) {
  test('Windows warns about a PATH java shim only without JAVA_HOME ' + JSON.stringify(Object.keys(env)), async () => {
    const f = await fixture({ platform: 'win32', env });
    await f.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log');
    const warned = f.calls.logs.some(line => /launcher shim/.test(line));
    assert.equal(warned, !env.JAVA_HOME);
    const posix = await fixture();
    await posix.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log');
    assert.equal(posix.calls.logs.some(line => /launcher shim/.test(line)), false);
  });
}

for (const platform of ['linux', 'win32']) {
  test(`javaBin on ${platform}: JAVA_HOME's java when set, else java on the PATH, from the env argument`, async () => {
    const jdk = path.resolve('jdk');
    const exe = platform === 'win32' ? 'java.exe' : 'java';
    const f = await fixture({ platform, env: { JAVA_HOME: jdk } });
    assert.equal(f.javaBin(), path.join(jdk, 'bin', exe));
    assert.equal(f.javaBin({ JAVA_HOME: jdk }), path.join(jdk, 'bin', exe));
    assert.equal(f.javaBin({}), 'java');
    const unset = await fixture({ platform });
    assert.equal(unset.javaBin(), 'java');
    assert.equal(unset.javaBin({ JAVA_HOME: '' }), 'java');
  });
}

// findAppJar reads the real filesystem; the fixture above stubs the lifecycle module's imports only.
test('findAppJar on a real directory: missing, none, one, and two jars named in order', async () => {
  // Imported inside the test: a module without findAppJar then fails only this test, not the file.
  const { findAppJar } = await import('./workbench-lifecycle.mjs');
  const dir = mkdtempSync(path.join(tmpdir(), 'app-jar-'));
  const hint = 'run without DEMO_SKIP_BUILD';
  try {
    assert.throws(() => findAppJar(path.join(dir, 'missing'), hint), { message: `No workbench-app jar; ${hint}` });
    writeFileSync(path.join(dir, 'workbench-app-0.jar.original'), '');
    assert.throws(() => findAppJar(dir, hint), { message: `No workbench-app jar; ${hint}` });
    writeFileSync(path.join(dir, 'workbench-app-0.2.0-SNAPSHOT.jar'), '');
    assert.equal(findAppJar(dir, hint), path.join(dir, 'workbench-app-0.2.0-SNAPSHOT.jar'));
    writeFileSync(path.join(dir, 'workbench-app-0.1.0-SNAPSHOT.jar'), '');
    assert.throws(() => findAppJar(dir, hint), error => error.message.includes(
      '(workbench-app-0.1.0-SNAPSHOT.jar, workbench-app-0.2.0-SNAPSHOT.jar)')
      && error.message.includes('./mvnw clean package'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Class-level check for the escaped defect: a script that picks its own app jar can skip the
// one-jar guard and drift from it. Only the helper may spell the jar pattern, in any code file.
test('only findAppJar names the workbench-app jar pattern', () => {
  const codeFile = /\.(m?js|cjs|ts|sh|ps1|cmd)$/;
  const jarPattern = /workbench-app-(\.\*|\*)\\?\.jar/;
  const found = [];
  const walk = dir => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (codeFile.test(entry.name) && !/\.test\.mjs$/.test(entry.name)
        && jarPattern.test(readFileSync(file, 'utf8'))) found.push(path.relative(repoRoot, file));
    }
  };
  walk(path.join(repoRoot, 'scripts'));
  walk(path.join(repoRoot, '.claude'));
  assert.deepEqual(found, [path.join('scripts', 'workbench-lifecycle.mjs')]);
});

test('start checks the log path for links before opening it, and opens nothing when refused', async () => {
  const f = await fixture();
  await f.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log');
  assert.deepEqual(f.calls.checks.map(args => args[0]), ['app.log']);
  const refused = await fixture({ refuseLog: true });
  await assert.rejects(refused.create('DEMO_SKIP_BUILD').start('app.jar', 'app.log'), /Refusing app\.log/);
  assert.deepEqual(refused.calls.opens, []);
  assert.deepEqual(refused.calls.spawns, []);
});

// export-replays.mjs with its real filesystem writes, against a disposable repository root and a
// stand-in workbench that answers over a stub fetch. onFetch(path, count) runs before each answer.
async function runExport(root, onFetch = () => {}) {
  const errors = [];
  const parent = { exitCode: 0 };
  let fault = null;
  let count = 0;
  const findings = () => fault === null ? [{ severity: 'PASS', checkId: 'auth.token' }, { severity: 'PASS', checkId: 'response.schema' }]
    : [{ severity: 'FAIL', checkId: { 'malformed-card': 'response.schema', 'slow-response': 'perf.latency' }[fault] ?? 'auth.jwt-audience' }];
  async function fetch(address, options = {}) {
    const route = address.replace('http://workbench.test', '');
    onFetch(route, ++count);
    let body;
    if (route === '/api/payers') {
      body = [{ payerId: 'northwind-synthetic', connections: [{ baseUrl: 'http://127.0.0.1:18181', jwksUrl: null }] }];
    } else if (route === '/api/runs' && options.method === 'POST') {
      fault = JSON.parse(options.body).faults[0] ?? null;
      body = { runId: 'run-1' };
    } else {
      body = { workbenchVersion: '0.0.0-test', findings: findings(), verdict: { status: fault ? 'FAIL' : 'PASS' },
        payer: { displayName: 'Northwind' } };
    }
    return { ok: true, json: async () => body, text: async () => JSON.stringify(body) };
  }
  const context = createContext({ process: parent, console: { log() {}, error: message => errors.push(message) },
    fetch, AbortSignal, URL });
  const lifecycle = { root, createWorkbench: () => ({
    build: () => 'app.jar', start: async () => 'http://workbench.test', stop: async () => {},
  }) };
  let vendorModule = {};
  try {
    vendorModule = await import('./vendor-into-site.mjs');
  } catch {
    // an older vendor script is fine: the exporter only links it when it imports it
  }
  const modules = { 'node:path': path, 'node:child_process': { spawnSync: () => ({ status: 1 }) },
    'node:fs': fs, './workbench-lifecycle.mjs': lifecycle, './vendor-into-site.mjs': vendorModule };
  const module = new SourceTextModule(readFileSync(new URL('export-replays.mjs', import.meta.url), 'utf8'), { context });
  await module.link(specifier => {
    const values = modules[specifier];
    return new SyntheticModule(Object.keys(values).filter(key => key !== 'default'), function () {
      for (const [key, value] of Object.entries(values)) if (key !== 'default') this.setExport(key, value);
    }, { context });
  });
  await module.evaluate();
  return { exitCode: parent.exitCode, errors };
}

// A disposable repository root with the files the exporter copies, and a folder outside it with a marker.
function exportFixture() {
  const base = mkdtempSync(path.join(tmpdir(), 'pw-export-test-'));
  const root = path.join(base, 'repo');
  const outside = path.join(base, 'outside');
  for (const name of ['replay.js', 'replay.css', 'index.html']) {
    mkdirSync(path.join(root, 'replay'), { recursive: true });
    writeFileSync(path.join(root, 'replay', name), `replay ${name}`);
  }
  const shared = path.join(root, 'workbench-app', 'src', 'main', 'resources', 'static', 'shared');
  mkdirSync(shared, { recursive: true });
  writeFileSync(path.join(shared, 'present.js'), 'export {}');
  mkdirSync(path.join(outside, 'export-replays'), { recursive: true });
  writeFileSync(path.join(outside, 'export-replays', 'marker.txt'), 'outside dummy marker');
  writeFileSync(path.join(outside, 'victim.txt'), 'outside dummy marker');
  return { base, root, outside, out: path.join(root, 'site-dist') };
}
const dirLink = (to, at) => symlinkSync(to, at, process.platform === 'win32' ? 'junction' : 'dir');

test('export-replays.mjs writes the bundle into a plain repository', async () => {
  const f = exportFixture();
  try {
    const { exitCode, errors } = await runExport(f.root);
    assert.equal(exitCode, 0, errors.join('\n'));
    assert.deepEqual(readdirSync(f.out).sort(), ['index.html', 'manifest.json', 'replay.css', 'replay.js', 'runs', 'shared']);
    assert.equal(readdirSync(path.join(f.out, 'runs')).length, 6);
    assert.equal(readFileSync(path.join(f.out, 'replay.js'), 'utf8'), 'replay replay.js');
  } finally {
    rmSync(f.base, { recursive: true, force: true });
  }
});

test('export-replays.mjs refuses a target folder that links outside the repository, before changing outputs', async () => {
  const f = exportFixture();
  try {
    mkdirSync(f.out);
    writeFileSync(path.join(f.out, 'old.txt'), 'previous export');
    dirLink(f.outside, path.join(f.root, 'target'));
    const { exitCode, errors } = await runExport(f.root);
    assert.equal(exitCode, 1);
    assert.match(errors.join('\n'), /Refusing .*target/);
    assert.equal(readFileSync(path.join(f.outside, 'export-replays', 'marker.txt'), 'utf8'), 'outside dummy marker');
    assert.equal(readFileSync(path.join(f.out, 'old.txt'), 'utf8'), 'previous export');
  } finally {
    rmSync(f.base, { recursive: true, force: true });
  }
});

test('export-replays.mjs replaces an output symlink installed during the run instead of following it', async () => {
  const f = exportFixture();
  try {
    const run = path.join(f.out, 'runs', 'northwind-healthy.json');
    const { exitCode, errors } = await runExport(f.root, (route, count) => {
      if (count === 1) symlinkSync(path.join(f.outside, 'victim.txt'), run, 'file');
    });
    assert.equal(exitCode, 0, errors.join('\n'));
    assert.equal(readFileSync(path.join(f.outside, 'victim.txt'), 'utf8'), 'outside dummy marker');
    assert.ok(lstatSync(run).isFile(), 'the run must be a regular file');
    assert.equal(JSON.parse(readFileSync(run, 'utf8')).payer.displayName, 'Northwind');
  } finally {
    rmSync(f.base, { recursive: true, force: true });
  }
});

test('export-replays.mjs replaces an output hard link installed during the run, leaving the other name unchanged', async () => {
  const f = exportFixture();
  try {
    const { exitCode, errors } = await runExport(f.root, (route, count) => {
      if (count === 1) linkSync(path.join(f.outside, 'victim.txt'), path.join(f.out, 'replay.js'));
    });
    assert.equal(exitCode, 0, errors.join('\n'));
    assert.equal(readFileSync(path.join(f.outside, 'victim.txt'), 'utf8'), 'outside dummy marker');
    assert.equal(readFileSync(path.join(f.out, 'replay.js'), 'utf8'), 'replay replay.js');
  } finally {
    rmSync(f.base, { recursive: true, force: true });
  }
});

test('export-replays.mjs refuses to write through an output folder swapped for a link during the run', async () => {
  const f = exportFixture();
  try {
    const away = path.join(f.outside, 'runs-elsewhere');
    mkdirSync(away);
    const { exitCode, errors } = await runExport(f.root, (route, count) => {
      if (count === 1) {
        rmSync(path.join(f.out, 'runs'), { recursive: true });
        dirLink(away, path.join(f.out, 'runs'));
      }
    });
    assert.equal(exitCode, 1);
    assert.match(errors.join('\n'), /Refusing/);
    assert.deepEqual(readdirSync(away), []);
  } finally {
    rmSync(f.base, { recursive: true, force: true });
  }
});
