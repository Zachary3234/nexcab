'use strict';
// Run with: node --test tests/build/test-prepare-russh.js
//
// Encode the archive directly so its member names and links are independent
// of the host filesystem and the permissions of the user running the tests.
const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const { writeTarGz } = require('../../scripts/lib/archive.js');
const { prepare, validateMemberName, VERSION } = require('../../scripts/build/prepare-russh.js');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const PATCH_OK =
  '--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-original\n+patched\n';
const PATCH_BAD =
  '--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-missing\n+bad\n';

let root;
beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-prepare-test-'));
  fs.mkdirSync(path.join(root, 'patches'), { recursive: true });
  fs.writeFileSync(path.join(root, 'patches', VERSION + '.patch'), 'patch');
  fs.mkdirSync(path.join(root, 'target', 'russh-patched'), { recursive: true });
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

// Build a tar.gz crate at the path prepare() expects from members that all live
// under VERSION/. Returns the archive SHA256.
function buildCrate(members) {
  const data = writeTarGz(members.map((m) => ({
    name: m.path, mode: 0o644, data: Buffer.from(m.content || ''),
    type: m.type, linkname: m.linkname,
  })));
  const crate = path.join(root, 'target', 'russh-patched', VERSION + '.crate');
  fs.writeFileSync(crate, data);
  return sha256(data);
}

function cargoToml() {
  return path.join(root, 'target', 'russh-patched', VERSION, 'Cargo.toml');
}

test('help and unknown arguments exit before preparation or download', () => {
  const script = path.join(root, 'scripts', 'build', 'prepare-russh.js');
  fs.mkdirSync(path.dirname(script), { recursive: true });
  fs.copyFileSync(require.resolve('../../scripts/build/prepare-russh.js'), script);
  const noDownload = path.join(root, 'no-download.cjs');
  fs.writeFileSync(noDownload, 'globalThis.fetch = () => process.exit(99);');
  for (const args of [['-h'], ['--help'], ['--offiline'], ['--offline', 'unexpected']]) {
    const result = spawnSync(process.execPath, ['--require', noDownload, script, ...args], { encoding: 'utf8' });
    const help = args[0] === '-h' || args[0] === '--help';
    assert.strictEqual(result.status, help ? 0 : 2);
    assert.match(help ? result.stdout : result.stderr, /Usage: .*--offline/);
    assert.ok(!fs.existsSync(path.join(root, 'target', 'russh-patched', 'prepare.lock')));
  }
});

test('checksum mismatch is rejected', async () => {
  fs.writeFileSync(
    path.join(root, 'target', 'russh-patched', VERSION + '.crate'),
    Buffer.from('bad')
  );
  await assert.rejects(() => prepare(root, { offline: true }), /checksum mismatch/);
});

test('validateMemberName rejects unsafe names and accepts safe ones', () => {
  const unsafe = [
    VERSION + '/../escape',
    '/etc/passwd',
    VERSION + '\\back',
    VERSION + '/sub:evil',
    'other/Cargo.toml',
    '',
  ];
  for (const name of unsafe) {
    assert.throws(
      () => validateMemberName(name),
      /unsafe archive member/,
      'expected rejection: ' + JSON.stringify(name)
    );
  }
  validateMemberName(VERSION + '/Cargo.toml');
  validateMemberName(VERSION + '/');
});

test('prepare rejects an unsafe archive member end-to-end', async () => {
  const sha = buildCrate([{ path: VERSION + '/sub:evil', content: 'x' }]);
  await assert.rejects(
    () => prepare(root, { offline: true, expectedSha256: sha }),
    /unsafe archive member/
  );
});

test('offline preparation rejects a missing archive', async () => {
  await assert.rejects(() => prepare(root, { offline: true }), /offline archive missing/);
});

test('archive links are rejected before extraction', async () => {
  const sha = buildCrate([
    { path: VERSION + '/Cargo.toml', content: 'original' },
    { path: VERSION + '/link', type: 'symlink', linkname: 'Cargo.toml' },
  ]);
  await assert.rejects(
    () => prepare(root, { offline: true, expectedSha256: sha }),
    /unsafe archive member type/
  );
  assert.ok(!fs.existsSync(path.join(root, 'target', 'russh-patched', VERSION)));
});

test('real patch applies, cache short-circuits, failed patch preserves output', async () => {
  execFileSync('git', ['init', '-q', root]);
  const sha = buildCrate([{ path: VERSION + '/Cargo.toml', content: 'original\n' }]);
  fs.writeFileSync(path.join(root, 'patches', VERSION + '.patch'), PATCH_OK);

  await prepare(root, { offline: true, expectedSha256: sha });
  assert.strictEqual(fs.readFileSync(cargoToml(), 'utf8'), 'patched\n');

  // A cache hit must not invoke git apply.
  let gitApplyCalled = false;
  await prepare(root, {
    offline: true,
    expectedSha256: sha,
    gitApply: () => {
      gitApplyCalled = true;
      throw new Error('cache missed');
    },
  });
  assert.strictEqual(gitApplyCalled, false, 'cache hit must not invoke git apply');

  // A modified tree is rebuilt and the patch is re-applied.
  fs.writeFileSync(cargoToml(), 'modified\n');
  await prepare(root, { offline: true, expectedSha256: sha });
  assert.strictEqual(fs.readFileSync(cargoToml(), 'utf8'), 'patched\n');

  // A failing patch leaves the previous output intact.
  fs.writeFileSync(path.join(root, 'patches', VERSION + '.patch'), PATCH_BAD);
  await assert.rejects(() => prepare(root, { offline: true, expectedSha256: sha }));
  assert.strictEqual(fs.readFileSync(cargoToml(), 'utf8'), 'patched\n');
});

test('the cache includes every regular file regardless of its property name', async () => {
  const sha = buildCrate([
    { path: VERSION + '/Cargo.toml', content: 'original' },
    { path: VERSION + '/__proto__', content: 'fixture' },
  ]);
  const options = { offline: true, expectedSha256: sha, gitApply: () => {} };
  await prepare(root, options);
  const tree = path.dirname(cargoToml());
  const manifest = JSON.parse(fs.readFileSync(tree + '.json', 'utf8'));
  assert.equal(manifest.files.__proto__, sha256('fixture'));
  fs.writeFileSync(path.join(tree, '__proto__'), 'modified');
  await prepare(root, options);
  assert.equal(fs.readFileSync(path.join(tree, '__proto__'), 'utf8'), 'fixture');
});

test('existing lock is not removed', async () => {
  const lock = path.join(root, 'target', 'russh-patched', 'prepare.lock');
  fs.mkdirSync(lock);
  await assert.rejects(() => prepare(root, { offline: true }), /lock exists/);
  assert.ok(fs.statSync(lock).isDirectory(), 'lock directory must be preserved');
});

test('rebuild discards modified output', async () => {
  const sha = buildCrate([{ path: VERSION + '/Cargo.toml', content: 'original' }]);
  await prepare(root, {
    offline: true,
    expectedSha256: sha,
    gitApply: () => {},
  });
  assert.strictEqual(fs.readFileSync(cargoToml(), 'utf8'), 'original');
  fs.writeFileSync(cargoToml(), 'modified');
  await prepare(root, {
    offline: true,
    expectedSha256: sha,
    gitApply: () => {},
  });
  assert.ok(
    fs.readFileSync(cargoToml()).equals(Buffer.from('original')),
    'rebuild must restore the original output'
  );
});
