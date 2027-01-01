'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const nodeModule = require('node:module');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const ROOT = path.resolve(__dirname, '../..');
const SCRIPT = path.join(ROOT, 'scripts/checks/verify.js');

function temporaryRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-verify-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function mockNode(t, version, registerHooks) {
  for (const [object, key, value] of [
    [process.versions, 'node', version],
    [nodeModule, 'registerHooks', registerHooks],
  ]) {
    const original = Object.getOwnPropertyDescriptor(object, key);
    Object.defineProperty(object, key, { configurable: true, value });
    t.after(() => {
      if (original) Object.defineProperty(object, key, original);
      else delete object[key];
    });
  }
}

function cli(t) {
  const preload = path.join(temporaryRoot(t), 'no-child.cjs');
  fs.writeFileSync(preload, `require('node:child_process').spawnSync = () => {
    throw new Error('verify launched a command before validating its arguments');
  };`);
  return (args) => spawnSync(process.execPath, ['--require', preload, SCRIPT, ...args], {
    cwd: ROOT, encoding: 'utf8',
  });
}

function fixture(t, { platform = 'linux', respond = () => ({}) } = {}) {
  t.mock.method(console, 'log', () => {});
  t.mock.method(console, 'error', () => {});
  const root = temporaryRoot(t);
  const calls = [];
  const triple = platform === 'win32' ? 'x86_64-pc-windows-msvc' : 'x86_64-unknown-linux-gnu';
  let binaryRoot;
  function spawn(file, args, options) {
    const relativeArgs = args.map((arg) => {
      const relative = arg.startsWith(root + path.sep) ? path.relative(root, arg) : arg;
      return relative.split(path.sep).join('/');
    });
    const command = [file === process.execPath ? 'node' : file, ...relativeArgs].join(' ');
    calls.push(command);
    let stdout = command.startsWith('node scripts/build/build.js --check ')
      ? `Build environment ready for ${triple}\n` : '';
    if (command.startsWith('node scripts/build/build.js --debug ') && command.includes('--workspace --json')) {
      binaryRoot = path.join(root, 'build-fixture', triple);
      const debug = path.join(binaryRoot, 'debug');
      fs.mkdirSync(debug, { recursive: true });
      const binaries = Object.fromEntries(['nexcab', 'nexcabd'].map((name) => {
        const executable = path.join(debug, name + (platform === 'win32' ? '.exe' : ''));
        fs.writeFileSync(executable, 'fixture');
        return [name, executable];
      }));
      stdout = JSON.stringify({ binaries, target: triple }) + '\n';
    }
    if (command.startsWith('node scripts/checks/versions.js ')) {
      const suffix = platform === 'win32' ? '.exe' : '';
      assert.deepEqual(args.slice(-4), [
        '--bin-nexcab', path.join(binaryRoot, 'debug', `nexcab${suffix}`),
        '--bin-nexcabd', path.join(binaryRoot, 'debug', `nexcabd${suffix}`),
      ]);
    }
    const result = { status: 0, stdout, stderr: '', ...respond(command, options, root) };
    for (const [index, output] of [[1, result.stdout], [2, result.stderr]]) {
      const destination = options.stdio?.[index];
      if (output && typeof destination === 'number') fs.writeSync(destination, output);
    }
    return result;
  }
  function log() {
    const files = fs.readdirSync(root, { recursive: true }).filter((file) => path.basename(file) === 'run.log');
    assert.equal(files.length, 1);
    return fs.readFileSync(path.join(root, files[0]), 'utf8');
  }
  return { calls, log, run: (...args) => require(SCRIPT).main(args, { platform, root, spawn }) };
}

test('verify help is available before checking prerequisites', (t) => {
  const run = cli(t);
  for (const flag of ['-h', '--help']) {
    const result = run([flag]);
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    for (const option of ['--platform', '--full', '--rust', '--docs', '--build-only', '--offline']) {
      assert.ok(result.stdout.includes(option), `${option} missing from help`);
    }
  }
});

test('verify rejects invalid options before launching tasks', (t) => {
  const run = cli(t);
  for (const args of [
    ['--unknown'], ['--platform', 'macos'], ['--platform', '--rust'], ['--docs', '--rust'], ['--rust', '--rust'],
  ]) {
    const result = run(args);
    assert.ifError(result.error);
    assert.equal(result.status, 2, `${args.join(' ')}\n${result.stdout}\n${result.stderr}`);
    assert.match(result.stderr, /--(?:unknown|platform|rust|docs)/);
    assert.doesNotMatch(result.stdout, /run\.log|cargo|docker/i);
  }
});

test('verify runs the locked Rust checks on the native toolchain in order', (t) => {
  const verify = fixture(t);
  assert.equal(verify.run('--rust'), 0);
  assert.deepEqual(verify.calls, [
    'node scripts/build/build.js --check --debug',
    'cargo fmt --version',
    'cargo clippy --version',
    'node scripts/build/prepare-russh.js',
    'cargo fmt --all -- --check',
    'cargo check --workspace --locked',
    'cargo clippy --workspace --all-targets --locked -- -D warnings',
    'node scripts/checks/rust-tests.js',
    'node scripts/build/build.js --debug --target x86_64-unknown-linux-gnu --workspace --json',
  ]);
  const log = verify.log();
  assert.match(log, /linux/i);
  assert.match(log, /native/i);
  assert.match(log, /rust-tests\.js/);
  assert.match(log, /(?:passed|success)/i);
});

test('verify stops at a failing check and preserves its exit status and output', (t) => {
  const failure = 'fixture compiler diagnostic';
  const verify = fixture(t, {
    respond(command) {
      if (command === 'cargo check --workspace --locked') return { status: 19, stderr: `${failure}\n` };
    },
  });
  assert.equal(verify.run('--rust'), 19);
  assert.equal(verify.calls.at(-1), 'cargo check --workspace --locked');
  const log = verify.log();
  assert.match(log, new RegExp(failure));
  assert.match(log, /(?:exit(?: code)?|status)\s+19/i);
});

test('verify rejects a native preflight error without trying another environment', (t) => {
  const verify = fixture(t, { respond: () => ({ status: 1 }) });
  assert.equal(verify.run('--rust'), 1);
  assert.deepEqual(verify.calls, ['node scripts/build/build.js --check --debug']);
});

test('verify leaves Windows Rust verification native and explains how to check a build alone', (t) => {
  const verify = fixture(t, { platform: 'win32', respond: () => ({ status: 3 }) });
  assert.equal(verify.run('--rust'), 3);
  assert.deepEqual(verify.calls, ['node scripts/build/build.js --check --debug']);
  assert.match(verify.log(), /--build-only/);
});

test('verify falls back to same-platform Docker after a missing native toolchain', (t) => {
  const verify = fixture(t, {
    respond(command) {
      if (command.includes('--check --debug')) return { status: 3, stdout: '' };
    },
  });
  assert.equal(verify.run('--rust', '--offline'), 0);
  assert.deepEqual(verify.calls, [
    'node scripts/build/build.js --check --debug --offline',
    'bash scripts/build.sh --docker --target linux-musl --verify rust --offline',
  ]);
  assert.match(verify.log(), /docker/i);
});

test('verify falls back when installed native Cargo lacks its validation components', (t) => {
  const verify = fixture(t, {
    respond(command) {
      if (command === 'cargo fmt --version') {
        return { status: 1, stderr: "error: 'cargo-fmt' is not installed for the toolchain '1.100.0'" };
      }
      if (command === 'cargo clippy --version') {
        return { status: 101, stderr: 'error: no such command: `clippy`' };
      }
    },
  });
  assert.equal(verify.run('--rust'), 0);
  assert.deepEqual(verify.calls, [
    'node scripts/build/build.js --check --debug',
    'cargo fmt --version',
    'cargo clippy --version',
    'bash scripts/build.sh --docker --target linux-musl --verify rust',
  ]);
  assert.match(verify.log(), /cargo-fmt.*not installed/);
  assert.match(verify.log(), /no such command: `clippy`/);
});

test('verify fails with the Docker diagnostic when the fallback is unavailable', (t) => {
  const verify = fixture(t, {
    respond(command) {
      const stderr = command.startsWith('bash ') ? 'Docker Compose is unavailable.\n' : '';
      return { status: 3, stdout: '', stderr };
    },
  });
  assert.equal(verify.run('--rust'), 3);
  assert.equal(verify.calls.at(-1), 'bash scripts/build.sh --docker --target linux-musl --verify rust');
  assert.match(verify.log(), /Docker Compose is unavailable/);
});

test('verify sends the default Linux version check to Docker with the build', (t) => {
  mockNode(t, '20.19.0', undefined);
  const verify = fixture(t, {
    respond(command) {
      if (command.includes('--check --debug')) return { status: 3, stdout: '' };
    },
  });
  assert.equal(verify.run('--offline'), 0);
  assert.equal(verify.calls.at(-1), 'bash scripts/build.sh --docker --target linux-musl --verify default --offline');
  assert.doesNotMatch(verify.calls.join('\n'), /versions\.js|^cargo /m);
});

test('verify only builds when another platform is explicitly selected', (t) => {
  const verify = fixture(t);
  assert.equal(verify.run('--platform', 'windows'), 0);
  const [command] = verify.calls;
  assert.equal(verify.calls.length, 1);
  assert.match(command, /^bash scripts\/build\.sh /);
  assert.match(command, / --docker\b/);
  assert.match(command, / --target windows-gnu\b/);
  assert.match(verify.log(), /windows/i);
});

test('verify documentation mode bypasses the native and Docker build environments', (t) => {
  const verify = fixture(t, { platform: 'win32' });
  assert.equal(verify.run('--docs'), 0);
  assert.deepEqual(verify.calls.map((command) => command.split(' ').at(-1)), ['--version', 'scripts/checks/docs.js', 'test-docs']);
});

test('verify reports a missing Git executable before running host script checks', (t) => {
  const verify = fixture(t, {
    respond(command) {
      assert.equal(command, 'git --version');
      return { status: null, error: { code: 'ENOENT', message: 'spawnSync git ENOENT' } };
    },
  });
  assert.equal(verify.run('--docs'), 1);
  assert.deepEqual(verify.calls, ['git --version']);
  assert.match(verify.log(), /Check host Git failed \(spawnSync git ENOENT\)/);
});

test('verify defaults to the host and runs the common checks without full platform fixtures', (t) => {
  const verify = fixture(t, { platform: 'win32' });
  assert.equal(verify.run(), 0);
  const commands = verify.calls.join('\n');
  assert.match(commands, /node scripts\/build\/build\.js --debug --target x86_64-pc-windows-msvc\b/);
  assert.match(commands, / run test-verify$/m);
  assert.match(commands, / run test-prepare$/m);
  assert.match(commands, /node scripts\/checks\/docs\.js$/m);
  assert.match(commands, /node scripts\/checks\/versions\.js --mode dev --check-ci --bin-nexcab .+\/nexcab\.exe --bin-nexcabd .+\/nexcabd\.exe$/m);
  assert.doesNotMatch(commands, /docker|--crt static|test-archives|test-upgrade/i);
});

test('verify full Windows checks hand off the static CRT debug binaries to the archive tests', (t) => {
  const target = 'x86_64-pc-windows-msvc';
  let binaryRoot;
  const verify = fixture(t, {
    platform: 'win32',
    respond(command, { env }, root) {
      if (command.includes('--crt static')) {
        assert.ok(env.CARGO_TARGET_DIR.startsWith(root + path.sep));
        binaryRoot = path.join(env.CARGO_TARGET_DIR, 'dev-123456789abc', target);
        const debug = path.join(binaryRoot, 'debug');
        fs.mkdirSync(debug, { recursive: true });
        const binaries = Object.fromEntries(['nexcab', 'nexcabd'].map((name) => {
          const file = path.join(debug, `${name}.exe`);
          fs.writeFileSync(file, 'fixture');
          return [name, file];
        }));
        return { stdout: JSON.stringify({ binaries, target }) + '\n' };
      }
      if (command.endsWith(' run test-archives')) {
        assert.equal(env.CARGO_TARGET_DIR, binaryRoot);
        assert.equal(env.NEXCAB_TEST_PROFILE, 'debug');
      }
    },
  });
  assert.equal(verify.run('--full'), 0);
  const workspace = verify.calls.findIndex((command) => command.includes('--workspace') && command.includes('build.js --debug'));
  const staticCrt = verify.calls.findIndex((command) => command.includes('--crt static'));
  const archives = verify.calls.findIndex((command) => command.endsWith(' run test-archives'));
  assert.ok(workspace >= 0 && workspace < staticCrt && staticCrt < archives, verify.calls.join('\n'));
  assert.doesNotMatch(verify.calls.join('\n'), /docker|test-upgrade|test-packaging/i);
});

test('verify full Linux checks use the current workspace binaries for packaging and upgrade', (t) => {
  mockNode(t, '22.15.0', () => {});
  const verify = fixture(t, {
    respond(command, { env }, root) {
      if (command.endsWith(' run test-packaging') || command.endsWith(' run test-upgrade')) {
        assert.equal(env.CARGO_TARGET_DIR, path.join(root, 'build-fixture', 'x86_64-unknown-linux-gnu'));
        assert.equal(env.NEXCAB_TEST_PROFILE, 'debug');
        assert.equal(env.CARGO_NET_OFFLINE, 'true');
        assert.equal(env.GIT_NO_LAZY_FETCH, '1');
        assert.equal(env.npm_config_offline, 'true');
      }
    },
  });
  assert.equal(verify.run('--full', '--offline'), 0);
  const commands = verify.calls.join('\n');
  assert.match(commands, /test-archives$/m);
  assert.match(commands, /test-packaging$/m);
  assert.match(commands, /test-upgrade$/m);
  assert.match(commands, /test-workflows$/m);
  assert.doesNotMatch(commands, /docker|--crt static/i);
});

for (const [version, registerHooks] of [['22.14.0', () => {}], ['23.0.0', undefined]]) {
  test(`verify full Linux rejects host Node.js ${version} before selecting a Rust environment`, (t) => {
    mockNode(t, version, registerHooks);
    const verify = fixture(t);
    assert.equal(verify.run('--full'), 1);
    assert.deepEqual(verify.calls, []);
    assert.match(verify.log(), /requires host Node\.js 22\.15 or newer with module\.registerHooks/);
  });
}
