'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { text } = require('node:stream/consumers');
const test = require('node:test');

const SCRIPT = require.resolve('../../scripts/checks/versions.js');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd,
    env: options.env || process.env,
    encoding: 'utf8',
  });
  if (result.error) {
    throw result.error;
  }
  return result;
}

function git(root, args) {
  const result = run('git', ['-C', root, ...args]);
  assert.equal(result.status, 0, `git ${args.join(' ')} failed: ${result.stderr}`);
  return result.stdout.trim();
}

function initRepo(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-version-check-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = path.join(dir, 'repo');
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(path.join(root, 'crates', 'a', 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'crates', 'b', 'src'), { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(
    path.join(root, 'Cargo.toml'),
    `[workspace]
resolver = "2"
members = ["crates/a", "crates/b"]

[workspace.package]
version = "0.1.0"
edition = "2021"
`,
  );
  for (const name of ['a', 'b']) {
    fs.writeFileSync(
      path.join(root, 'crates', name, 'Cargo.toml'),
      `[package]
name = "fixture-${name}"
version.workspace = true
edition.workspace = true
`,
    );
    fs.writeFileSync(path.join(root, 'crates', name, 'src', 'lib.rs'), 'pub fn value() -> u32 { 1 }\n');
  }
  const lock = run('cargo', ['generate-lockfile', '--offline'], { cwd: root });
  assert.equal(lock.status, 0, `cargo generate-lockfile failed: ${lock.stderr}`);
  git(root, ['init']);
  git(root, ['config', 'user.name', 'Check Test']);
  git(root, ['config', 'user.email', 'check-test@example.invalid']);
  git(root, ['add', '.']);
  git(root, ['commit', '-m', 'fixture baseline']);
  return { dir, root, binDir, commit: git(root, ['rev-parse', 'HEAD']) };
}

function writeBin(binDir, name, display) {
  const file = path.join(binDir, name);
  fs.writeFileSync(file, `#!/bin/sh\nprintf '%s\\n' '${name} ${display}'\n`, { mode: 0o755 });
  return file;
}

function gitDirty(root) {
  return git(root, ['status', '--porcelain', '--untracked-files=normal']).length > 0;
}

function devDisplay(root, version) {
  const sha = git(root, ['rev-parse', 'HEAD']).slice(0, 12);
  return `${version}+dev.${sha}${gitDirty(root) ? '.dirty' : ''}`;
}

function runChecker(args, envOverrides = null) {
  const env = envOverrides ? { ...process.env, ...envOverrides } : process.env;
  const result = run(process.execPath, [SCRIPT, ...args, '--json'], { env });
  let parsed = null;
  if (result.stdout.trim().startsWith('{')) {
    parsed = JSON.parse(result.stdout);
  }
  return { ...result, json: parsed };
}

function injectGitWrapper(fixture, failPredicate) {
  const realGit = spawnSync('which', ['git'], { encoding: 'utf8' }).stdout.trim();
  assert.ok(realGit, 'git must be installed for regression fixtures');
  const fakeBin = path.join(fixture.dir, 'fakebin');
  fs.mkdirSync(fakeBin, { recursive: true });
  const wrapper = path.join(fakeBin, 'git');
  fs.writeFileSync(
    wrapper,
    `#!${process.execPath}
const { spawnSync } = require('node:child_process');
const args = process.argv.slice(2);
if (args.join(' ').includes(${JSON.stringify(failPredicate)})) {
  console.error('injected git failure for: ' + args.join(' '));
  process.exit(128);
}
const result = spawnSync(${JSON.stringify(realGit)}, args, { stdio: 'inherit' });
process.exit(result.status === null ? 1 : result.status);
`,
    { mode: 0o755 },
  );
  return { PATH: `${fakeBin}:${process.env.PATH}` };
}

function checkObjects(result) {
  return result.json.checks.map((check) => check.object);
}

function writeDeclaration(dir, fields = {}) {
  const file = path.join(dir, 'declaration.json');
  const base = {
    object: 'documentation only',
    values: 'old and new unchanged; no version bump because no external behavior changes',
    compatibility: 'compatible with previous formal release',
    rejection: 'no behavior change',
    samples: 'existing fixed samples unchanged; regression tests pass',
    migration: 'no data migration; rollback is a plain revert',
    approver: 'release-owner',
  };
  fs.writeFileSync(file, JSON.stringify({ ...base, ...fields }, null, 2));
  return file;
}

function packageFile(dir, name, content) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, content);
  return {
    path: file,
    sha256: crypto.createHash('sha256').update(content).digest('hex'),
    size: Buffer.byteLength(content),
  };
}

function writeManifest(dir, version, tag, channel, packageEntry, extra = {}) {
  const file = path.join(dir, 'manifest.json');
  fs.writeFileSync(
    file,
    JSON.stringify(
      {
        version,
        tag,
        channel,
        source_commit: extra.source_commit,
        source_tree: extra.source_tree,
        approvals: { review: 'reviewer', qa: 'qa', owner: 'release-owner' },
        packages: [
          {
            platform: 'linux',
            arch: 'x86_64',
            version,
            path: packageEntry.path,
            sha256: packageEntry.sha256,
            size: packageEntry.size,
          },
        ],
        ...extra,
      },
      null,
      2,
    ),
  );
  return file;
}

test('dev mode passes clean source and reports channel display', (t) => {
  const fixture = initRepo(t);
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const result = runChecker([
    '--mode', 'dev',
    '--root', fixture.root,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.json.ok, true);
  assert.ok(checkObjects(result).includes('workspace-version'));
  assert.ok(checkObjects(result).includes('nexcab-version'));
  assert.ok(result.json.checks.every((check) => typeof check.baseline === 'string' && typeof check.actual === 'string' && typeof check.expected === 'string'));
});

test('dev mode blocks member drift and explicit member version', (t) => {
  const fixture = initRepo(t);
  const manifest = path.join(fixture.root, 'crates', 'b', 'Cargo.toml');
  fs.writeFileSync(
    manifest,
    `[package]\nname = "fixture-b"\nversion = "0.1.1"\nedition.workspace = true\n`,
  );
  const lock = run('cargo', ['generate-lockfile', '--offline'], { cwd: fixture.root });
  assert.equal(lock.status, 0, lock.stderr);
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const result = runChecker([
    '--mode', 'dev',
    '--root', fixture.root,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 1);
  assert.equal(result.json.ok, false);
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'workspace-version'));
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'member-version-inheritance'));
});

test('pr mode requires trusted baseline, declaration and blocks undeclared sample drift', (t) => {
  const fixture = initRepo(t);
  const sample = path.join(fixture.root, 'docs', 'protocols', 'samples', 'hello_v1_0.frame.hex');
  fs.mkdirSync(path.dirname(sample), { recursive: true });
  fs.writeFileSync(sample, '82a0\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add sample']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  fs.writeFileSync(sample, '82a1\n');
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const missing = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(missing.status, 1);
  assert.ok(missing.json.checks.some((check) => !check.ok && check.object === 'trusted-baseline'));
  const drift = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--baseline', baseline,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(drift.status, 1);
  assert.ok(drift.json.checks.some((check) => !check.ok && check.object === 'sample-and-contract-drift'));
  assert.ok(drift.json.checks.some((check) => !check.ok && check.object === 'change-declaration'));

  const declaration = writeDeclaration(fixture.dir);
  const declared = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--baseline', baseline,
    '--declaration', declaration,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(declared.status, 0, declared.stdout);
});

test('pr mode blocks missing declaration field and checker self-modification', (t) => {
  const fixture = initRepo(t);
  const checker = path.join(fixture.root, 'scripts', 'checks', 'versions.js');
  fs.mkdirSync(path.dirname(checker), { recursive: true });
  fs.writeFileSync(checker, '// baseline checker fixture\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add checker fixture']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  fs.writeFileSync(checker, '// candidate attempted checker change\n');
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const incomplete = writeDeclaration(fixture.dir, { migration: '' });
  const result = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--baseline', baseline,
    '--declaration', incomplete,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 1);
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'change-declaration'));
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'checker-self-modification'));
});

test('pr mode accepts declaration and trusted frozen allowed sample update', (t) => {
  const fixture = initRepo(t);
  const sampleRel = 'docs/protocols/samples/fixed.frame.hex';
  const sample = path.join(fixture.root, sampleRel);
  fs.mkdirSync(path.dirname(sample), { recursive: true });
  fs.writeFileSync(sample, 'base\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add fixed sample']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  fs.writeFileSync(sample, 'approved-change\n');
  const oldHash = crypto.createHash('sha256').update('base\n').digest('hex');
  const newHash = crypto.createHash('sha256').update('approved-change\n').digest('hex');
  const frozen = path.join(fixture.dir, 'frozen.json');
  fs.writeFileSync(
    frozen,
    JSON.stringify({
      baseline_commit: baseline,
      baseline_tree: git(fixture.root, ['rev-parse', 'HEAD^{tree}']),
      allowed_files: [sampleRel],
      samples: { [sampleRel]: oldHash },
      approved_reset: [
        {
          file: sampleRel,
          old_sha256: oldHash,
          new_sha256: newHash,
          approver: 'release-owner',
        },
      ],
    }),
  );
  const declaration = writeDeclaration(fixture.dir);
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const result = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--frozen', frozen,
    '--declaration', declaration,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 0, result.stdout);
  assert.ok(result.json.checks.find((check) => check.object === `sample-hash:${sampleRel}`).ok === true);
});

test('pr mode binds exact added and deleted paths in a real Git working tree', (t) => {
  const fixture = initRepo(t);
  const deleted = 'docs/protocols/samples/delete.frame.hex';
  const added = 'docs/protocols/samples/new[1].frame.hex';
  const sibling = 'docs/protocols/samples/new1.frame.hex';
  const absolute = path.join(fixture.root, deleted);
  const hash = (data) => crypto.createHash('sha256').update(data).digest('hex');
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, 'old');
  fs.writeFileSync(path.join(fixture.root, sibling), 'similar baseline name');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add protected baseline samples']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  const frozen = path.join(fixture.dir, 'exact-paths.json');
  const spec = {
    baseline_commit: baseline,
    baseline_tree: git(fixture.root, ['rev-parse', 'HEAD^{tree}']),
    samples: { [deleted]: hash('old') },
    allowed_files: [added, deleted],
    approved_reset: [
      { file: added, old_sha256: 'absent', new_sha256: hash('new'), approver: 'release-owner' },
      { file: deleted, old_sha256: hash('old'), new_sha256: 'absent', approver: 'release-owner' },
    ],
  };
  fs.writeFileSync(frozen, JSON.stringify(spec));
  fs.writeFileSync(path.join(fixture.root, added), 'new');
  fs.unlinkSync(absolute);
  git(fixture.root, ['add', '.']);
  const display = devDisplay(fixture.root, '0.1.0');
  const args = ['--mode', 'pr', '--root', fixture.root, '--frozen', frozen,
    '--declaration', writeDeclaration(fixture.dir),
    '--bin-nexcab', writeBin(fixture.binDir, 'nexcab', display),
    '--bin-nexcabd', writeBin(fixture.binDir, 'nexcabd', display)];
  const accepted = runChecker(args);
  assert.equal(accepted.status, 0, accepted.stdout);
  assert.ok(accepted.json.checks.some((check) => check.object === `protected-drift:${added}` && check.ok));
  assert.ok(accepted.json.checks.some((check) => check.object === `sample-hash:${deleted}` && check.ok));

  for (const create of [() => fs.mkdirSync(absolute), () => fs.symlinkSync('missing', absolute)]) {
    create();
    const rejected = runChecker(args);
    assert.equal(rejected.status, 1, rejected.stdout);
    assert.ok(rejected.json.checks.some((check) => check.object === `sample-hash:${deleted}`
      && !check.ok && check.baseline === 'current path read failed'), rejected.stdout);
    if (fs.lstatSync(absolute).isDirectory()) fs.rmdirSync(absolute);
    else fs.unlinkSync(absolute);
  }

  const blob = git(fixture.root, ['rev-parse', `${baseline}:${deleted}`]);
  fs.unlinkSync(path.join(fixture.root, '.git', 'objects', blob.slice(0, 2), blob.slice(2)));
  const missingBlob = runChecker(args);
  assert.equal(missingBlob.status, 1, missingBlob.stdout);
  assert.ok(missingBlob.json.checks.some((check) => check.object === `sample-hash:${deleted}`
    && !check.ok && check.fix.includes('git baseline path read failed')), missingBlob.stdout);

  fs.writeFileSync(frozen, JSON.stringify({ ...spec, baseline_commit: 'missing-baseline-ref' }));
  const badRef = runChecker(args);
  assert.equal(badRef.status, 1, badRef.stdout);
  assert.ok(badRef.json.checks.some((check) => check.object === 'trusted-frozen-baseline' && !check.ok));
});

test('moving protected tools and package assets requires approval for both sides of each move', (t) => {
  const { root, dir, binDir } = initRepo(t);
  const moves = [
    ['scripts/check-versions.js', 'scripts/checks/versions.js'],
    ['scripts/test-versions.js', 'tests/checks/test-versions.js'],
    ['scripts/package.js', 'scripts/build/package.js'],
    ['packaging/windows/install.ps1', 'scripts/build/packaging/windows/install.ps1'],
    ['tests/release/first.js', 'scripts/release/first.js'],
  ];
  const approvals = [];
  for (const [from, to] of moves) {
    const bytes = `// fixture for ${from}\n`;
    fs.mkdirSync(path.dirname(path.join(root, from)), { recursive: true });
    fs.writeFileSync(path.join(root, from), bytes);
    const hash = crypto.createHash('sha256').update(bytes).digest('hex');
    approvals.push(
      { file: from, old_sha256: hash, new_sha256: 'absent', approver: 'release-owner' },
      { file: to, old_sha256: 'absent', new_sha256: hash, approver: 'release-owner' },
    );
  }
  git(root, ['add', '.']);
  git(root, ['commit', '-m', 'record original checker paths']);
  for (const [from, to] of moves) {
    fs.mkdirSync(path.dirname(path.join(root, to)), { recursive: true });
    fs.renameSync(path.join(root, from), path.join(root, to));
  }
  // The removed files are tracked, while their replacements are still untracked.
  const frozen = path.join(dir, 'moved-tools.json');
  const spec = {
    baseline_commit: git(root, ['rev-parse', 'HEAD']),
    baseline_tree: git(root, ['rev-parse', 'HEAD^{tree}']),
    allowed_files: moves.flat(),
    samples: {},
  };
  const display = devDisplay(root, '0.1.0');
  const args = ['--mode', 'pr', '--root', root, '--frozen', frozen,
    '--declaration', writeDeclaration(dir),
    '--bin-nexcab', writeBin(binDir, 'nexcab', display),
    '--bin-nexcabd', writeBin(binDir, 'nexcabd', display)];
  for (const file of [
    'scripts/build/docker/entry.js', 'scripts/build/compose.yaml', 'scripts/build.sh', 'scripts/build.ps1',
    'scripts/checks/rust-tests.js', 'scripts/lib/archive.js', '.dockerignore', '.github/workflows/package.yml',
    '.github/workflows/release.yml', 'tests/build/test-publication.js', 'tests/checks/test-workflows.js',
    'scripts/release/custody.js', 'tests/release/test-summary.js', 'package-lock.json', 'package.json',
    'crates/daemon/src/storage.rs', 'crates/daemon/src/storage/scheduler/pool.rs',
    'crates/daemon/src/storage/volume.rs', 'crates/daemon/src/storage/fence.rs',
    'crates/daemon/src/maintenance.rs', 'crates/platform/src/paths.rs',
    'crates/daemon/src/maintenance/database.rs', 'crates/daemon/src/maintenance/service/verify.rs',
    'crates/daemon/src/maintenance/files.rs', 'crates/daemon/src/maintenance/service/mod.rs',
    'crates/daemon/src/maintenance/service/windows_path.rs', 'crates/daemon/src/maintenance/restore.rs',
    'crates/daemon/src/maintenance/switch.rs', 'crates/daemon/src/maintenance/stage.rs',
    'scripts/release/check.cjs', 'tests/release/check.mjs', 'tests/build/container.cjs',
    'crates/daemon/src/storage/nested\u2028path/state.rs', 'scripts/release/nested\u2028path/cli.cjs',
    'crates/daemon/src/maintenance/preflight/space.rs', 'crates/daemon/src/maintenance/backup.rs',
    'crates/daemon/src/maintenance/stage/migration.rs', 'crates/daemon/src/maintenance/recovery.rs',
  ]) {
    const dest = path.join(root, file);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const bytes = 'new protected tool\n';
    fs.writeFileSync(dest, bytes);
    spec.allowed_files.push(file);
    approvals.push({ file, old_sha256: 'absent', new_sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      approver: 'release-owner' });
  }
  fs.writeFileSync(frozen, JSON.stringify({ ...spec, approved_reset: [] }));
  const unapproved = runChecker(args);
  assert.equal(unapproved.status, 1, unapproved.stdout);
  assert.deepEqual(unapproved.json.checks.filter((check) => !check.ok).map((check) => check.object).sort(),
    spec.allowed_files.map((file) => 'protected-drift:' + file).sort(), unapproved.stdout);
  for (const missing of approvals.slice(0, moves.length * 2)) {
    const entries = approvals.filter((entry) => entry !== missing);
    fs.writeFileSync(frozen, JSON.stringify({ ...spec, approved_reset: entries }));
    const result = runChecker(args);
    assert.equal(result.status, 1, result.stdout);
    const failures = result.json.checks.filter((check) => !check.ok).map((check) => check.object);
    assert.deepEqual(failures, [`protected-drift:${missing.file}`], result.stdout);
  }
  fs.writeFileSync(frozen, JSON.stringify({ ...spec, approved_reset: approvals }));
  const accepted = runChecker(args);
  assert.equal(accepted.status, 0, accepted.stdout);
});

test('pr mode rejects frozen baseline inside candidate root', (t) => {
  const fixture = initRepo(t);
  const inside = path.join(fixture.root, 'frozen.json');
  fs.writeFileSync(inside, JSON.stringify({ baseline_commit: fixture.commit, baseline_tree: 'x', allowed_files: [], samples: {}, approved_reset: true }));
  const declaration = writeDeclaration(fixture.dir);
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const result = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--frozen', inside,
    '--declaration', declaration,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 1);
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'trusted-frozen-baseline'));
});

test('candidate mode checks rc version, absent tag uniqueness and package digests', (t) => {
  const fixture = initRepo(t);
  const rootToml = path.join(fixture.root, 'Cargo.toml');
  fs.writeFileSync(rootToml, fs.readFileSync(rootToml, 'utf8').replace('version = "0.1.0"', 'version = "0.1.0-rc.1"'));
  const lock = run('cargo', ['generate-lockfile', '--offline'], { cwd: fixture.root });
  assert.equal(lock.status, 0, lock.stderr);
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'release candidate source']);
  const head = git(fixture.root, ['rev-parse', 'HEAD']);
  const tree = git(fixture.root, ['rev-parse', 'HEAD^{tree}']);
  const pkg = packageFile(fixture.dir, 'nexcab-linux.tar.gz', 'candidate package contents');
  const manifest = writeManifest(fixture.dir, '0.1.0-rc.1', 'v0.1.0-rc.1', 'candidate', pkg, {
    source_commit: head,
    source_tree: tree,
  });
  const declaration = writeDeclaration(fixture.dir);
  const cli = writeBin(fixture.binDir, 'nexcab', '0.1.0-rc.1');
  const daemon = writeBin(fixture.binDir, 'nexcabd', '0.1.0-rc.1');
  const baseArgs = [
    '--mode', 'candidate',
    '--root', fixture.root,
    '--baseline', fixture.commit,
    '--declaration', declaration,
    '--manifest', manifest,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ];
  const success = runChecker([...baseArgs, '--tag', 'v0.1.0-rc.1']);
  assert.equal(success.status, 0, success.stdout);
  const wrongTag = runChecker([...baseArgs, '--tag', 'v0.1.0']);
  assert.equal(wrongTag.status, 1);
  assert.ok(wrongTag.json.checks.some((check) => !check.ok && check.object === 'candidate-tag-input'));
  git(fixture.root, ['tag', 'v0.1.0-rc.1']);
  const duplicateTag = runChecker([...baseArgs, '--tag', 'v0.1.0-rc.1']);
  assert.equal(duplicateTag.status, 1);
  assert.ok(duplicateTag.json.checks.some((check) => !check.ok && check.object === 'candidate-tag-unique'));
});

test('tag mode rejects missing/wrong tag, package version mismatch and duplicate release', (t) => {
  const fixture = initRepo(t);
  const head = fixture.commit;
  const tree = git(fixture.root, ['rev-parse', 'HEAD^{tree}']);
  const pkg = packageFile(fixture.dir, 'nexcab-windows.zip', 'formal package contents');
  const declaration = writeDeclaration(fixture.dir);
  const cli = writeBin(fixture.binDir, 'nexcab', '0.1.0');
  const daemon = writeBin(fixture.binDir, 'nexcabd', '0.1.0');
  const manifest = path.join(fixture.dir, 'manifest.json');
  writeManifest(fixture.dir, '0.1.0', 'v0.1.0', 'release', pkg, {
    source_commit: head,
    source_tree: tree,
  });
  const baseArgs = [
    '--mode', 'tag',
    '--root', fixture.root,
    '--baseline', fixture.commit,
    '--declaration', declaration,
    '--manifest', manifest,
    '--tag', 'v0.1.0',
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ];
  const noTag = runChecker(baseArgs);
  assert.equal(noTag.status, 1);
  assert.ok(noTag.json.checks.some((check) => !check.ok && check.object === 'formal-tag-target'));

  git(fixture.root, ['tag', 'v0.1.0']);
  const success = runChecker(baseArgs);
  assert.equal(success.status, 0, success.stdout);

  writeManifest(fixture.dir, '0.1.0', 'v0.1.0', 'release', { ...pkg, version: '0.0.9' }, {
    source_commit: head,
    source_tree: tree,
    packages: [{ platform: 'linux', arch: 'x86_64', version: '0.0.9', path: pkg.path, sha256: pkg.sha256, size: pkg.size }],
  });
  const badPackage = runChecker(baseArgs);
  assert.equal(badPackage.status, 1);
  assert.ok(badPackage.json.checks.some((check) => !check.ok && check.object.startsWith('package-0:linux/x86_64:version')));

  writeManifest(fixture.dir, '0.1.0', 'v0.1.0', 'release', pkg, {
    source_commit: head,
    source_tree: tree,
  });
  const released = path.join(fixture.dir, 'released.json');
  fs.writeFileSync(released, JSON.stringify({ packages: [{ version: '0.1.0', platform: 'windows', arch: 'x86_64' }], tags: [] }));
  const duplicate = runChecker([...baseArgs, '--released', released]);
  assert.equal(duplicate.status, 1);
  assert.ok(duplicate.json.checks.some((check) => !check.ok && check.object === 'duplicate-release'));
});

test('ci hard-coded version assertion mismatch is blocked', (t) => {
  const fixture = initRepo(t);
  const ci = path.join(fixture.root, '.github', 'workflows', 'ci.yml');
  fs.mkdirSync(path.dirname(ci), { recursive: true });
  fs.writeFileSync(ci, 'expected="nexcab 0.0.0"\nexpected="nexcabd 0.0.0"\n');
  const display = devDisplay(fixture.root, '0.1.0');
  const cli = writeBin(fixture.binDir, 'nexcab', display);
  const daemon = writeBin(fixture.binDir, 'nexcabd', display);
  const result = runChecker([
    '--mode', 'dev',
    '--root', fixture.root,
    '--check-ci',
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 1);
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'ci-version-assertion'));
  fs.writeFileSync(ci, 'run: node scripts/checks/versions.js --mode dev --check-ci\n');
  const fixed = runChecker([
    '--mode', 'dev',
    '--root', fixture.root,
    '--check-ci',
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(fixed.status, 0, fixed.stdout);
});

test('frozen-only mode binds baseline commit/tree and blocks unapproved tracked protected changes', (t) => {
  const fixture = initRepo(t);
  const sampleRel = 'docs/protocols/samples/checker-sample.frame.hex';
  const sample = path.join(fixture.root, sampleRel);
  const checker = path.join(fixture.root, 'scripts', 'checks', 'versions.js');
  const ci = path.join(fixture.root, '.github', 'workflows', 'ci.yml');
  fs.mkdirSync(path.dirname(sample), { recursive: true });
  fs.mkdirSync(path.dirname(checker), { recursive: true });
  fs.mkdirSync(path.dirname(ci), { recursive: true });
  fs.writeFileSync(sample, 'base-sample\n');
  fs.writeFileSync(checker, '// baseline checker\n');
  fs.writeFileSync(ci, 'name: CI\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add protected baseline files']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  const baselineTree = git(fixture.root, ['rev-parse', 'HEAD^{tree}']);
  const oldSampleHash = crypto.createHash('sha256').update('base-sample\n').digest('hex');
  const frozen = path.join(fixture.dir, 'frozen-protected.json');
  const frozenWith = (overrides = {}) =>
    JSON.stringify({
      baseline_commit: baseline,
      baseline_tree: baselineTree,
      allowed_files: [sampleRel, 'scripts/checks/versions.js', '.github/workflows/ci.yml'],
      samples: { [sampleRel]: oldSampleHash },
      approved_reset: [],
      ...overrides,
    });
  fs.writeFileSync(frozen, frozenWith());
  const declaration = writeDeclaration(fixture.dir);
  const cli = path.join(fixture.binDir, 'nexcab');
  const daemon = path.join(fixture.binDir, 'nexcabd');
  const refreshBins = () => {
    const display = devDisplay(fixture.root, '0.1.0');
    writeBin(fixture.binDir, 'nexcab', display);
    writeBin(fixture.binDir, 'nexcabd', display);
  };
  refreshBins();
  const args = [
    '--mode', 'pr',
    '--root', fixture.root,
    '--frozen', frozen,
    '--declaration', declaration,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ];

  // No change against baseline passes.
  const unchanged = runChecker(args);
  assert.equal(unchanged.status, 0, unchanged.stdout);

  // Tracked checker/CI/sample changes without exact approval must fail even
  // though they are not untracked.
  fs.writeFileSync(sample, 'unapproved-sample\n');
  fs.writeFileSync(checker, '// candidate self-modified checker\n');
  fs.writeFileSync(ci, 'name: CI modified\n');
  refreshBins();
  const unprotected = runChecker(args);
  assert.equal(unprotected.status, 1, unprotected.stdout);
  const objects = checkObjects(unprotected);
  assert.ok(objects.includes(`protected-drift:${sampleRel}`), objects.join(','));
  assert.ok(objects.includes('protected-drift:scripts/checks/versions.js'), objects.join(','));
  assert.ok(objects.includes('protected-drift:.github/workflows/ci.yml'), objects.join(','));
  assert.ok(objects.includes(`sample-hash:${sampleRel}`), objects.join(','));

  // Boolean/non-exact approved_reset cannot bypass the checks.
  fs.writeFileSync(frozen, frozenWith({ approved_reset: true }));
  const booleanReset = runChecker(args);
  assert.equal(booleanReset.status, 1, booleanReset.stdout);
  assert.ok(booleanReset.json.checks.some((check) => !check.ok && check.object === 'trusted-frozen-baseline'));

  // Wrong baseline tree is rejected even if the field exists.
  fs.writeFileSync(frozen, frozenWith({ baseline_tree: '0'.repeat(40) }));
  const wrongTree = runChecker(args);
  assert.equal(wrongTree.status, 1, wrongTree.stdout);
  assert.ok(wrongTree.json.checks.some((check) => !check.ok && check.object === 'trusted-frozen-baseline'));

  // Exact old/new hashes with matching approver only for the sample pass;
  // checker/CI must be restored rather than left untracked-unapproved.
  const newSampleHash = crypto.createHash('sha256').update('unapproved-sample\n').digest('hex');
  fs.writeFileSync(
    frozen,
    frozenWith({
      allowed_files: [sampleRel],
      approved_reset: [
        {
          file: sampleRel,
          old_sha256: oldSampleHash,
          new_sha256: newSampleHash,
          approver: 'release-owner',
        },
      ],
    }),
  );
  const sampleApproved = runChecker(args);
  assert.equal(sampleApproved.status, 1, sampleApproved.stdout);
  assert.ok(sampleApproved.json.checks.find((check) => check.object === `sample-hash:${sampleRel}`).ok === true);
  assert.ok(sampleApproved.json.checks.some((check) => !check.ok && check.object === 'protected-drift:scripts/checks/versions.js'));
  assert.ok(sampleApproved.json.checks.some((check) => !check.ok && check.object === 'protected-drift:.github/workflows/ci.yml'));

  // Wrong declared new digest for the allowed sample is blocked.
  fs.writeFileSync(checker, '// baseline checker\n');
  fs.writeFileSync(ci, 'name: CI\n');
  refreshBins();
  fs.writeFileSync(
    frozen,
    frozenWith({
      allowed_files: [sampleRel],
      approved_reset: [
        {
          file: sampleRel,
          old_sha256: oldSampleHash,
          new_sha256: 'f'.repeat(64),
          approver: 'release-owner',
        },
      ],
    }),
  );
  const wrongDigest = runChecker(args);
  assert.equal(wrongDigest.status, 1, wrongDigest.stdout);
  assert.ok(wrongDigest.json.checks.some((check) => !check.ok && check.object === `sample-hash:${sampleRel}`));

  // Exact approved linked modification passes when only that sample changes.
  fs.writeFileSync(
    frozen,
    frozenWith({
      allowed_files: [sampleRel],
      approved_reset: [
        {
          file: sampleRel,
          old_sha256: oldSampleHash,
          new_sha256: newSampleHash,
          approver: 'release-owner',
        },
      ],
    }),
  );
  const approved = runChecker(args);
  assert.equal(approved.status, 0, approved.stdout);
});

test('git command failures fail closed instead of looking clean, absent or drift-free', (t) => {
  // Non-Git directory: HEAD/status failure must be reported, not treated as
  // a clean versionless source.
  const fixture = initRepo(t);
  const sampleRel = 'docs/protocols/samples/git-failure.frame.hex';
  const sample = path.join(fixture.root, sampleRel);
  fs.mkdirSync(path.dirname(sample), { recursive: true });
  fs.writeFileSync(sample, 'base\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add git failure sample']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  const baselineTree = git(fixture.root, ['rev-parse', 'HEAD^{tree}']);
  const declaration = writeDeclaration(fixture.dir);
  const cli = writeBin(fixture.binDir, 'nexcab', devDisplay(fixture.root, '0.1.0'));
  const daemon = writeBin(fixture.binDir, 'nexcabd', devDisplay(fixture.root, '0.1.0'));
  const baseArgs = [
    '--root', fixture.root,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ];

  // Tracked diff failure against a trusted baseline must fail the check.
  const diffFailureEnv = injectGitWrapper(fixture, 'diff --name-status');
  const diffFailure = runChecker(
    ['--mode', 'pr', '--declaration', declaration, '--baseline', baseline, ...baseArgs],
    diffFailureEnv,
  );
  assert.equal(diffFailure.status, 1, diffFailure.stdout);
  assert.ok(diffFailure.json.checks.some((check) => !check.ok && check.object === 'baseline-diff'));

  // Untracked scan failure must fail the check.
  const untrackedEnv = injectGitWrapper(fixture, 'ls-files');
  const untrackedFailure = runChecker(
    ['--mode', 'pr', '--declaration', declaration, '--baseline', baseline, ...baseArgs],
    untrackedEnv,
  );
  assert.equal(untrackedFailure.status, 1, untrackedFailure.stdout);
  assert.ok(untrackedFailure.json.checks.some((check) => !check.ok && check.object === 'untracked-files'));

  // Frozen baseline file hash failure must not be treated as absent.
  const oldHash = crypto.createHash('sha256').update('base\n').digest('hex');
  const frozen = path.join(fixture.dir, 'frozen-git-failure.json');
  fs.writeFileSync(
    frozen,
    JSON.stringify({
      baseline_commit: baseline,
      baseline_tree: baselineTree,
      allowed_files: [sampleRel],
      samples: { [sampleRel]: oldHash },
      approved_reset: [],
    }),
  );
  const showEnv = injectGitWrapper(fixture, ' show ');
  const showFailure = runChecker(
    ['--mode', 'pr', '--declaration', declaration, '--frozen', frozen, ...baseArgs],
    showEnv,
  );
  assert.equal(showFailure.status, 1, showFailure.stdout);
  assert.ok(showFailure.json.checks.some((check) => !check.ok && check.object === `sample-hash:${sampleRel}`), JSON.stringify(showFailure.json));
  assert.ok(showFailure.json.checks.every((check) => !(check.object === `sample-hash:${sampleRel}` && check.ok)));

  // Candidate tag uniqueness query failure must not be treated as an absent tag.
  const rootToml = path.join(fixture.root, 'Cargo.toml');
  fs.writeFileSync(rootToml, fs.readFileSync(rootToml, 'utf8').replace('version = "0.1.0"', 'version = "0.1.0-rc.1"'));
  const lock = run('cargo', ['generate-lockfile', '--offline'], { cwd: fixture.root });
  assert.equal(lock.status, 0, lock.stderr);
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'candidate source']);
  const head = git(fixture.root, ['rev-parse', 'HEAD']);
  const tree = git(fixture.root, ['rev-parse', 'HEAD^{tree}']);
  const pkg = packageFile(fixture.dir, 'candidate-git-failure.tar.gz', 'pkg');
  const manifest = writeManifest(fixture.dir, '0.1.0-rc.1', 'v0.1.0-rc.1', 'candidate', pkg, {
    source_commit: head,
    source_tree: tree,
  });
  const candidateCli = writeBin(fixture.binDir, 'nexcab', '0.1.0-rc.1');
  const candidateDaemon = writeBin(fixture.binDir, 'nexcabd', '0.1.0-rc.1');
  const refEnv = injectGitWrapper(fixture, 'show-ref');
  const refFailure = runChecker(
    [
      '--mode', 'candidate',
      '--root', fixture.root,
      '--declaration', declaration,
      '--baseline', baseline,
      '--manifest', manifest,
      '--tag', 'v0.1.0-rc.1',
      '--bin-nexcab', candidateCli,
      '--bin-nexcabd', candidateDaemon,
    ],
    refEnv,
  );
  assert.equal(refFailure.status, 1, refFailure.stdout);
  assert.ok(refFailure.json.checks.some((check) => !check.ok && check.object === 'candidate-tag-unique'));

  // Remove Git metadata entirely: dev mode must now report the source failure.
  fs.rmSync(path.join(fixture.root, '.git'), { recursive: true, force: true });
  const noGit = runChecker([
    '--mode', 'dev',
    '--root', fixture.root,
    '--bin-nexcab', candidateCli,
    '--bin-nexcabd', candidateDaemon,
  ]);
  assert.equal(noGit.status, 1, noGit.stdout);
  assert.ok(noGit.json.checks.some((check) => !check.ok && check.object === 'git-source-commit'));
});

test('renaming protected files, checker or CI still exposes old paths and blocks bypass', (t) => {
  const fixture = initRepo(t);
  const protocolRel = 'crates/protocol/src/version.rs';
  const checkerRel = 'scripts/checks/versions.js';
  const ciRel = '.github/workflows/ci.yml';
  const protocolFile = path.join(fixture.root, protocolRel);
  const checkerFile = path.join(fixture.root, checkerRel);
  const ciFile = path.join(fixture.root, ciRel);
  fs.mkdirSync(path.dirname(protocolFile), { recursive: true });
  fs.mkdirSync(path.dirname(checkerFile), { recursive: true });
  fs.mkdirSync(path.dirname(ciFile), { recursive: true });
  fs.writeFileSync(protocolFile, 'pub const PROTOCOL_VERSION: u8 = 1;\n');
  fs.writeFileSync(checkerFile, '// baseline checker\n');
  fs.writeFileSync(ciFile, 'name: CI\n');
  git(fixture.root, ['add', '.']);
  git(fixture.root, ['commit', '-m', 'add rename-protected baseline']);
  const baseline = git(fixture.root, ['rev-parse', 'HEAD']);
  git(fixture.root, ['mv', protocolRel, 'crates/protocol/src/renamed_version.rs']);
  git(fixture.root, ['mv', checkerRel, 'scripts/renamed-checker.js']);
  git(fixture.root, ['mv', ciRel, '.github/workflows/renamed-ci.yml']);
  fs.writeFileSync(path.join(fixture.root, 'crates/protocol/src/renamed_version.rs'), 'pub const PROTOCOL_VERSION: u8 = 2;\n');
  fs.writeFileSync(path.join(fixture.root, 'scripts/renamed-checker.js'), '// changed checker\n');
  fs.writeFileSync(path.join(fixture.root, '.github/workflows/renamed-ci.yml'), 'name: CI changed\n');
  const cli = writeBin(fixture.binDir, 'nexcab', devDisplay(fixture.root, '0.1.0'));
  const daemon = writeBin(fixture.binDir, 'nexcabd', devDisplay(fixture.root, '0.1.0'));
  const declaration = writeDeclaration(fixture.dir);
  const result = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--baseline', baseline,
    '--declaration', declaration,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(result.status, 1, result.stdout);
  assert.ok(result.json.checks.some((check) => !check.ok && (check.object === `protected-drift:${checkerRel}` || check.object === 'checker-self-modification')), result.stdout);
  assert.ok(result.json.checks.some((check) => !check.ok && check.object === 'checker-self-modification'), result.stdout);
  // Without a declaration the renamed protocol protected file also blocks drift.
  const noDecl = runChecker([
    '--mode', 'pr',
    '--root', fixture.root,
    '--baseline', baseline,
    '--bin-nexcab', cli,
    '--bin-nexcabd', daemon,
  ]);
  assert.equal(noDecl.status, 1, noDecl.stdout);
  assert.ok(noDecl.json.checks.some((check) => !check.ok && check.object === 'sample-and-contract-drift'));
});

for (const format of ['json', 'text']) {
  test(`large ${format} report reaches the pipe intact`, async (t) => {
    const { root, dir, binDir, commit } = initRepo(t);
    const display = devDisplay(root, '0.1.0');
    const frozen = path.join(dir, 'frozen.json');
    // Malformed digests generate many real failures without a Git lookup per sample.
    const paths = Array.from({ length: 3000 }, (_, i) => `docs/protocols/samples/${i}.hex`);
    fs.writeFileSync(frozen, JSON.stringify({
      baseline_commit: commit,
      baseline_tree: git(root, ['rev-parse', 'HEAD^{tree}']),
      allowed_files: [],
      approved_reset: [],
      samples: Object.fromEntries(paths.map((file) => [file, 'invalid'])),
    }));
    const args = [
      SCRIPT, '--mode', 'pr', '--root', root, '--frozen', frozen,
      '--declaration', writeDeclaration(dir),
      '--bin-nexcab', writeBin(binDir, 'nexcab', display),
      '--bin-nexcabd', writeBin(binDir, 'nexcabd', display),
    ];
    if (format === 'json') args.push('--json');

    const file = path.join(dir, 'report');
    const child = spawn(process.execPath, args);
    const closed = once(child, 'close');
    const stderr = text(child.stderr);
    const chunks = [];
    let direct;
    for await (const chunk of child.stdout) {
      // Hold back the reader after the first chunk while collecting the file reference.
      if (!direct) {
        const fd = fs.openSync(file, 'w');
        try {
          direct = spawnSync(process.execPath, args, { stdio: ['ignore', fd, 'pipe'] });
        } finally {
          fs.closeSync(fd);
        }
      }
      chunks.push(chunk);
    }
    assert.deepEqual(await closed, [1, null]);
    assert.equal(await stderr, '');
    assert.ok(direct, 'empty pipe');
    assert.ifError(direct.error);
    assert.equal(direct.status, 1);
    assert.equal(direct.stderr.toString(), '');
    const output = Buffer.concat(chunks);
    const reference = fs.readFileSync(file);
    assert.equal(output.length, reference.length);
    assert.ok(output.equals(reference));
    assert.equal(output.at(-1), 10);
    if (format === 'json') {
      const report = JSON.parse(output.toString());
      assert.equal(report.ok, false);
      const failed = report.checks.filter((check) => !check.ok);
      assert.deepEqual(failed.map((check) => check.object), paths.map((file) => `sample-hash:${file}`));
      assert.equal(report.external_checks.length, 4);
    } else {
      const report = output.toString();
      assert.equal(report.split('  fix: repair the trusted frozen sample digest\n').length - 1, paths.length);
      assert.match(report, /FAILED: \d+ passed, 3000 failed \(pr\)\nExternal controls not verified by this script: .*public activation completion\.\n$/);
    }
  });
}

test('help and argument errors stop before workspace checks', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-no-workspace-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const args = [SCRIPT, '--root', root, '--mode', 'invalid'];
  const help = run(process.execPath, [...args, '--help', '--unknown']);
  assert.equal(help.status, 0);
  assert.equal(help.stderr, '');
  assert.match(help.stdout, /^Usage: node scripts\/checks\/versions\.js/);
  const short = run(process.execPath, [...args, '-h', '--unknown']);
  assert.equal(short.status, 0);
  assert.equal(short.stdout, help.stdout);
  assert.equal(short.stderr, '');
  const error = run(process.execPath, [...args, '--unknown', '-h']);
  assert.equal(error.status, 2);
  assert.equal(error.stdout, '');
  assert.equal(error.stderr, `check-versions: unknown option: --unknown\n${help.stdout}`);
  const missing = runChecker(['--root', root]);
  assert.equal(missing.status, 1);
  assert.deepEqual(checkObjects(missing), ['workspace']);
});
