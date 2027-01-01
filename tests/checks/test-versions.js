'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { releaseNotes } = require('../../scripts/release/notes.js');

const SCRIPT = require.resolve('../../scripts/checks/versions.js');

const gitEnv = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')));
Object.assign(gitEnv, {
  GIT_CONFIG_GLOBAL: os.devNull,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_OPTIONAL_LOCKS: '0',
  GIT_TERMINAL_PROMPT: '0',
});

function run(command, args, env = gitEnv) {
  const result = spawnSync(command, args, { env, encoding: 'utf8', timeout: 30000 });
  assert.ifError(result.error);
  return result;
}

function git(root, ...args) {
  const result = run('git', ['-C', root, ...args]);
  assert.equal(result.status, 0, args.join(' ') + '\n' + result.stderr);
  return result.stdout.trim();
}

function put(root, file, text) {
  const absolute = path.join(root, file);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, text);
  return absolute;
}

function commit(root, message) {
  git(root, 'add', '--all');
  git(root, 'commit', '-m', message);
  return git(root, 'rev-parse', 'HEAD');
}

function fixture(t, version = '0.1.0') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-versions-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = path.join(dir, 'repo');
  const bin = path.join(dir, 'bin');
  put(root, 'Cargo.toml', [
    '[workspace]', 'members = ["crates/a", "crates/b"]', '',
    '[workspace.package]', 'version = "' + version + '"', '',
  ].join('\n'));
  for (const member of ['a', 'b']) {
    put(root, 'crates/' + member + '/Cargo.toml',
      '[package]\nname = "fixture-' + member + '"\nversion.workspace = true\n');
  }
  put(root, 'Cargo.lock', [
    'version = 4', '',
    '[[package]]', 'name = "fixture-a"', 'version = "' + version + '"', '',
    '[[package]]', 'name = "fixture-b"', 'version = "' + version + '"', '',
  ].join('\n'));
  put(root, 'crates/a/src/lib.rs', 'pub const VALUE: usize = 1;\n');
  put(root, 'scripts/build/recipe.js', '// initial recipe\n');
  put(root, '.github/RELEASE.md', '## 新增功能\n\n- Release fixture\n');
  put(root, 'docs/protocols/samples/original.hex', '0100\n');
  git(root, 'init', '--quiet', '--template=');
  git(root, 'config', 'user.name', 'Version Fixture');
  git(root, 'config', 'user.email', 'version@example.invalid');
  git(root, 'config', 'core.autocrlf', 'false');
  fs.mkdirSync(bin);
  const baseline = commit(root, 'initial source');
  return { dir, root, bin, baseline };
}

function checker({ root }, argv, env = gitEnv) {
  const result = run(process.execPath, [SCRIPT, '--root', root, '--json', ...argv], env);
  return { ...result, report: result.stdout.startsWith('{') ? JSON.parse(result.stdout) : null };
}

function expect(result, status, object) {
  assert.equal(result.status, status, result.stdout + result.stderr);
  if (object) {
    const check = result.report?.checks.find((item) => item.object === object);
    assert.equal(check?.ok, status === 0, result.stdout);
  }
  return result;
}

function app(bin, name, version) {
  const file = put(bin, name, '#!/bin/sh\nprintf "%s\\n" "' + name + ' ' + version + '"\n');
  fs.chmodSync(file, 0o755);
  return file;
}

function declaration(dir, values = {}) {
  return put(dir, 'compatibility.json', JSON.stringify({
    impact: 'Fixed sample updated',
    compatibility: 'No migration or new rejection',
    verification: 'Protocol sample regression',
    ...values,
  }));
}

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

test('dev reads both program versions and checks CI assertions', (t) => {
  const repo = fixture(t);
  const { root, baseline, bin } = repo;
  const display = '0.1.0+dev.' + baseline.slice(0, 12);
  const files = ['--bin-nexcab', app(bin, 'nexcab', display), '--bin-nexcabd', app(bin, 'nexcabd', display)];
  expect(checker(repo, ['--mode', 'dev', '--check-ci', ...files]), 0, 'nexcab-version');
  expect(checker(repo, ['--mode', 'dev', ...files]), 0, 'nexcabd-version');
  put(root, '.github/workflows/ci.yml', 'expected="nexcab 99.0.0"\n');
  expect(checker(repo, ['--mode', 'dev', '--check-ci', ...files]), 1, 'ci-version-assertion');
  put(root, '.github/workflows/ci.yml', 'run: node scripts/checks/versions.js --mode dev --check-ci\n');
  expect(checker(repo, ['--mode', 'dev', ...files]), 1, 'nexcab-version');
  app(bin, 'nexcab', display + '.dirty');
  app(bin, 'nexcabd', display + '.dirty');
  expect(checker(repo, ['--mode', 'dev', ...files]), 0, 'nexcabd-version');
});

test('release checks clean workspace version and local tag before any build', (t) => {
  const repo = fixture(t);
  const trap = put(repo.bin, 'cargo', '#!/bin/sh\ntouch "' + path.join(repo.dir, 'cargo-called') + '"\nexit 98\n');
  fs.chmodSync(trap, 0o755);
  const env = { ...gitEnv, PATH: repo.bin + path.delimiter + gitEnv.PATH };
  expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.0'], env), 0, 'tag-ref');
  expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.1'], env), 1, 'tag-name');
  expect(checker(repo, ['--mode', 'tag', '--tag', 'v0.1.0'], env), 1, 'tag-ref');
  expect(checker(repo, ['--mode', 'freeze'], env), 0);
  expect(checker(repo, ['--mode', 'release'], env), 2);
  expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.0', '--manifest', '/unused'], env), 2);
  assert.equal(fs.existsSync(path.join(repo.dir, 'cargo-called')), false);
  assert.deepEqual(fs.readdirSync(repo.bin), ['cargo']);
});

test('release and tag require nonempty UTF-8 notes tracked as a regular file', (t) => {
  const repo = fixture(t);
  const { root } = repo;
  const notes = '.github/RELEASE.md';
  const release = () => checker(repo, ['--mode', 'release', '--tag', 'v0.1.0']);
  expect(release(), 0, 'release-notes');
  for (const value of [' \r\n\t', Buffer.from([0xff]), 'text\0']) {
    put(root, notes, value);
    commit(root, 'invalid notes');
    expect(release(), 1, 'release-notes');
  }
  fs.unlinkSync(path.join(root, notes));
  fs.symlinkSync('../Cargo.toml', path.join(root, notes));
  commit(root, 'symlink notes');
  expect(release(), 1, 'release-notes');
  fs.unlinkSync(path.join(root, notes));
  put(root, '.gitignore', notes + '\n');
  commit(root, 'no tracked notes');
  put(root, notes, 'untracked notes');
  assert.equal(git(root, 'status', '--porcelain'), '');
  assert.equal(releaseNotes(root, repo.baseline), '## 新增功能\n\n- Release fixture\n');
  expect(release(), 1, 'release-notes');
  git(root, 'tag', 'v0.1.0');
  expect(checker(repo, ['--mode', 'tag', '--tag', 'v0.1.0']), 1, 'release-notes');
});

test('formal tag must exist as a lightweight reference to the exact commit', (t) => {
  const repo = fixture(t);
  const { root, baseline } = repo;
  const check = (mode) => checker(repo, ['--mode', mode, '--tag', 'v0.1.0']);
  git(root, 'tag', '-a', 'v0.1.0', '-m', 'synthetic annotated tag');
  expect(check('tag'), 1, 'tag-ref');
  git(root, 'tag', '-d', 'v0.1.0');
  git(root, 'tag', 'v0.1.0');
  expect(check('tag'), 0, 'tag-ref');
  expect(check('release'), 1, 'tag-ref');
  const tree = git(root, 'rev-parse', 'HEAD^{tree}');
  git(root, 'commit', '--allow-empty', '-m', 'same files at a different commit');
  assert.equal(git(root, 'rev-parse', 'HEAD^{tree}'), tree);
  assert.notEqual(git(root, 'rev-parse', 'HEAD'), baseline);
  expect(check('tag'), 1, 'tag-ref');
});

test('a candidate version can be checked without a release package or tag', (t) => {
  const repo = fixture(t, '0.1.0-rc.2');
  const candidate = ['--mode', 'candidate', '--tag', 'v0.1.0-rc.2'];
  expect(checker(repo, candidate), 0, 'tag-ref');
  expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.0-rc.2']), 1, 'tag-version');
  git(repo.root, 'tag', 'v0.1.0-rc.2');
  expect(checker(repo, candidate), 1, 'tag-ref');
  expect(checker(repo, ['--mode', 'tag', '--tag', 'v0.1.0-rc.2']), 1, 'tag-version');
});

test('version checks reject an overriding member and a stale or missing lock entry', (t) => {
  const repo = fixture(t);
  const check = () => checker(repo, ['--mode', 'release', '--tag', 'v0.1.0']);
  const member = path.join(repo.root, 'crates/b/Cargo.toml');
  const originalMember = fs.readFileSync(member, 'utf8');
  fs.writeFileSync(member, originalMember.replace('version.workspace = true', 'version = "0.1.0"'));
  commit(repo.root, 'override member version');
  expect(check(), 1, 'member-version-inheritance');
  fs.writeFileSync(member, originalMember);
  const lock = path.join(repo.root, 'Cargo.lock');
  const originalLock = fs.readFileSync(lock, 'utf8');
  fs.writeFileSync(lock, originalLock.replace('name = "fixture-b"\nversion = "0.1.0"', 'name = "fixture-b"\nversion = "0.1.1"'));
  commit(repo.root, 'leave member version stale');
  expect(check(), 1, 'workspace-lock-versions');
  fs.writeFileSync(lock, originalLock.replace(/\[\[package\]\]\nname = "fixture-b"[^]*$/, ''));
  commit(repo.root, 'remove a member from the lock');
  expect(check(), 1, 'workspace-lock-versions');
});

test('release and freeze reject dirty, shallow and falsely clean source', (t) => {
  const repo = fixture(t);
  const { root, dir } = repo;
  const release = ['--mode', 'release', '--tag', 'v0.1.0'];
  const untracked = put(root, 'unexpected.txt', 'untracked\n');
  expect(checker(repo, release), 1, 'clean-source');
  expect(checker(repo, ['--mode', 'freeze']), 1, 'clean-source');
  fs.unlinkSync(untracked);
  const relative = 'crates/a/src/lib.rs';
  git(root, 'update-index', '--assume-unchanged', '--', relative);
  put(root, relative, 'pub const VALUE: usize = 2;\n');
  assert.equal(git(root, 'status', '--porcelain'), '');
  expect(checker(repo, release), 1, 'clean-source');
  expect(checker(repo, ['--mode', 'freeze']), 1, 'clean-source');
  const clone = path.join(dir, 'shallow');
  git(dir, 'clone', '--quiet', '--depth=1', 'file://' + root, clone);
  expect(checker({ root: clone }, release), 1, 'git-source-history');
});

test('first freeze is deterministic and only compares with an external original', (t) => {
  const repo = fixture(t);
  const freeze = ['--mode', 'freeze'];
  const draft = expect(checker(repo, freeze), 0);
  assert.equal(expect(checker(repo, freeze), 0).stdout, draft.stdout);
  assert.equal(draft.report.baseline_commit, repo.baseline);
  assert.equal(draft.report.source_tree, git(repo.root, 'rev-parse', 'HEAD^{tree}'));
  assert.equal(draft.report.product_version, '0.1.0');
  assert.match(draft.report.source_inputs_sha256, /^[0-9a-f]{64}$/);
  assert.equal(draft.report.protected['scripts/build/recipe.js'], sha256('// initial recipe\n'));
  assert.deepEqual(draft.report.changes, []);
  assert.equal(Object.hasOwn(draft.report, 'owner'), false);
  expect(checker(repo, ['--mode', 'pr', '--baseline', repo.baseline]), 1, 'trusted-baseline');
  const reference = put(repo.dir, 'frozen.json', draft.stdout);
  expect(checker(repo, [...freeze, '--frozen', reference]), 0);
  expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.0', '--frozen', reference]), 0, 'trusted-frozen-baseline');
  git(repo.root, 'tag', 'v0.1.0');
  expect(checker(repo, ['--mode', 'tag', '--tag', 'v0.1.0', '--frozen', reference]), 0, 'trusted-frozen-baseline');

  const inTree = put(repo.root, 'frozen.json', draft.stdout);
  commit(repo.root, 'put candidate generated material into the source');
  expect(checker(repo, [...freeze, '--frozen', inTree]), 1, 'trusted-frozen-baseline');
  git(repo.root, 'reset', '--hard', repo.baseline);
  git(repo.root, 'commit', '--allow-empty', '-m', 'same tree at another commit');
  assert.equal(git(repo.root, 'rev-parse', 'HEAD^{tree}'), draft.report.source_tree);
  expect(checker(repo, [...freeze, '--frozen', reference]), 1, 'trusted-frozen-baseline');
  fs.writeFileSync(reference, JSON.stringify(draft.report));
  git(repo.root, 'reset', '--hard', repo.baseline);
  expect(checker(repo, [...freeze, '--frozen', reference]), 1, 'trusted-frozen-baseline');
});

test('PR must compare protected changes to an independent ancestor even with a freeze', (t) => {
  const repo = fixture(t);
  put(repo.root, 'docs/protocols/samples/original.hex', '0101\n');
  put(repo.root, 'scripts/build/recipe.js', '// updated recipe\n');
  const head = commit(repo.root, 'update protected sample and recipe');
  const freeze = ['--mode', 'freeze'];
  const self = put(repo.dir, 'self.json', expect(checker(repo, freeze), 0).stdout);
  const pr = ['--mode', 'pr'];
  for (const [args, object] of [
    [['--baseline', head], 'trusted-baseline'],
    [['--frozen', self], 'trusted-frozen-baseline'],
    [['--baseline', head, '--frozen', self], 'trusted-frozen-baseline'],
  ]) {
    const result = expect(checker(repo, [...pr, ...args]), 1, object);
    assert.match(result.stdout, /baseline ancestor other than HEAD/);
  }
  const ancestor = expect(checker(repo, [...freeze, '--baseline', repo.baseline]), 0);
  const original = put(repo.dir, 'ancestor.json', ancestor.stdout);
  expect(checker(repo, [...pr, '--frozen', original]), 1, 'change-declaration');
  expect(checker(repo, [...pr, '--frozen', original, '--declaration', declaration(repo.dir)]),
    0, 'trusted-frozen-baseline');
});

test('a later product version must name a prior baseline to generate a freeze', (t) => {
  const repo = fixture(t, '0.1.1');
  expect(checker(repo, ['--mode', 'freeze']), 1, 'trusted-baseline');
  expect(checker(repo, ['--mode', 'freeze', '--baseline', repo.baseline]), 1, 'trusted-baseline');
  git(repo.root, 'commit', '--allow-empty', '-m', 'second commit');
  expect(checker(repo, ['--mode', 'freeze', '--baseline', repo.baseline]), 0);
});

test('only protected contract or sample changes require a compatibility declaration', (t) => {
  const repo = fixture(t);
  const pr = ['--mode', 'pr', '--baseline', repo.baseline];
  put(repo.root, 'README.md', 'ordinary docs\n');
  commit(repo.root, 'edit ordinary documentation');
  expect(checker(repo, pr), 0, 'sample-and-contract-drift');

  put(repo.root, 'docs/protocols/samples/added.hex', '0101\n');
  expect(checker(repo, pr), 1, 'change-declaration');
  expect(checker(repo, [...pr, '--declaration', declaration(repo.dir, { verification: '' })]), 1, 'change-declaration');
  expect(checker(repo, [...pr, '--declaration', declaration(repo.dir)]), 0, 'change-declaration');
  const markdown = put(repo.dir, 'compatibility.md', '## 影响\nSample\n## 兼容性\nPreserved\n## 验证\nRegression\n');
  expect(checker(repo, [...pr, '--declaration', markdown]), 0, 'change-declaration');
  fs.appendFileSync(markdown, '## 影响\nRepeated section\n');
  expect(checker(repo, [...pr, '--declaration', markdown]), 1, 'change-declaration');
});

test('each framing or raw codec change requires a complete compatibility declaration', (t) => {
  const repo = fixture(t);
  const files = ['frame.rs', 'framing.rs', 'raw.rs'].map((name) => 'crates/protocol/src/' + name);
  for (const file of files) put(repo.root, file, '// original codec\n');
  const baseline = commit(repo.root, 'add codec fixtures');
  put(repo.root, 'crates/protocol/README.md', 'ordinary docs\n');
  commit(repo.root, 'edit ordinary protocol documentation');
  const pr = ['--mode', 'pr', '--baseline', baseline];
  const docs = expect(checker(repo, pr), 0, 'sample-and-contract-drift');
  assert.equal(docs.report.checks.some(({ object }) => object === 'change-declaration'), false);
  for (const file of files) {
    put(repo.root, file, '// modified codec\n');
    const failed = expect(checker(repo, pr), 1, 'change-declaration');
    assert.equal(failed.report.checks.find(({ object }) => object === 'sample-and-contract-drift').actual, file);
    for (const field of ['impact', 'compatibility', 'verification']) {
      const incomplete = declaration(repo.dir, { [field]: '' });
      expect(checker(repo, [...pr, '--declaration', incomplete]), 1, 'change-declaration');
    }
    expect(checker(repo, [...pr, '--declaration', declaration(repo.dir)]), 0, 'change-declaration');
    put(repo.root, file, '// original codec\n');
  }
});

test('protected tool moves require the exact external freeze with both paths', (t) => {
  const repo = fixture(t);
  const { root, baseline, dir } = repo;
  const old = 'scripts/build/recipe.js';
  const moved = 'scripts/release/recipe.js';
  const updated = '// moved recipe\n';
  fs.unlinkSync(path.join(root, old));
  put(root, moved, updated);
  commit(root, 'move and update the recipe');
  const pr = ['--mode', 'pr', '--baseline', baseline];
  expect(checker(repo, pr), 1, 'checker-self-modification');
  const draft = expect(checker(repo, ['--mode', 'freeze', '--baseline', baseline]), 0);
  assert.deepEqual(draft.report.changes, [
    { file: old, old_sha256: sha256('// initial recipe\n'), new_sha256: 'absent' },
    { file: moved, old_sha256: 'absent', new_sha256: sha256(updated) },
  ]);
  const reference = put(dir, 'frozen.json', draft.stdout);
  expect(checker(repo, [...pr, '--frozen', reference]), 0, 'trusted-frozen-baseline');
  for (const changes of [draft.report.changes.slice(1), [...draft.report.changes].reverse()]) {
    put(dir, 'frozen.json', JSON.stringify({ ...draft.report, changes }, null, 2) + '\n');
    expect(checker(repo, [...pr, '--frozen', reference]), 1, 'trusted-frozen-baseline');
  }
  put(dir, 'frozen.json', draft.stdout);
  put(root, moved, '// tampered after owner retained the original\n');
  expect(checker(repo, [...pr, '--frozen', reference]), 1, 'clean-source');
});

test('Git query failure cannot be interpreted as an absent tag', (t) => {
  const repo = fixture(t);
  const realGit = run('which', ['git']).stdout.trim();
  const wrapper = put(repo.bin, 'git', [
    '#!/bin/sh',
    'if [ "$3" = show-ref ]; then',
    '  echo "failed tag query" >&2',
    '  exit 128',
    'fi',
    'exec "' + realGit + '" "$@"',
    '',
  ].join('\n'));
  fs.chmodSync(wrapper, 0o755);
  const env = { ...gitEnv, PATH: repo.bin + path.delimiter + gitEnv.PATH };
  const result = expect(checker(repo, ['--mode', 'release', '--tag', 'v0.1.0'], env), 1, 'tag-ref');
  assert.match(result.stdout, /failed tag query/);
});
