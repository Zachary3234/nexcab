#!/usr/bin/env node
'use strict';

// Read-only source, version and local tag checks.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { parseArgs: parseOptions } = require('node:util');
const { parseStrictJson, parseToml } = require('../lib/metadata.js');
const { inputDigest } = require('../build/package.js');
const { releaseNotes } = require('../release/notes.js');

const PROTECTED_SAMPLE_PREFIX = 'docs/protocols/samples/';
const PROTECTED_FILES = new Set([
  'crates/protocol/src/version.rs',
  'crates/protocol/src/message.rs',
  'crates/protocol/src/enrollment.rs',
  'crates/protocol/src/admin.rs',
  'crates/protocol/src/frame.rs',
  'crates/protocol/src/framing.rs',
  'crates/protocol/src/raw.rs',
  'crates/daemon/src/storage.rs',
  'crates/daemon/src/maintenance.rs',
  'crates/platform/src/paths.rs',
]);

// The format depends on file admission, WAL, transaction scheduling and
// offline maintenance as well as the schema itself.
function isProtectedContract(file) {
  return file.startsWith(PROTECTED_SAMPLE_PREFIX) || PROTECTED_FILES.has(file) ||
    (file.endsWith('.rs') &&
      ['crates/daemon/src/storage/', 'crates/daemon/src/maintenance/'].some((prefix) => file.startsWith(prefix)));
}

const PROTECTED_CHECKER_FILES = new Set([
  'scripts/checks/versions.js',
  'tests/checks/test-versions.js',
  // Baselines predating the move must also protect deletion of the original files.
  'scripts/check-versions.js',
  'scripts/test-versions.js',
  'scripts/archive.js',
  'scripts/metadata.js',
  'scripts/package.js',
  'scripts/prepare-russh.js',
  'scripts/build.sh',
  'scripts/build.ps1',
  'scripts/checks/rust-tests.js',
  'tests/checks/test-workflows.js',
  'tests/checks/test-release-workflow.js',
  'crates/platform/build.rs',
  '.dockerignore',
  '.gitattributes',
  'LICENSE',
  'rust-toolchain.toml',
  'Cargo.toml',
  'Cargo.lock',
  'package.json',
  'package-lock.json',
]);

// Cover both sides of layout changes, including tooling newly added below a protected root.
function isProtectedTool(file) {
  if (/\.md$/i.test(file) && /^(scripts|tests)\//.test(file) &&
      !file.startsWith('scripts/build/packaging/')) {
    return false;
  }
  return PROTECTED_CHECKER_FILES.has(file) || /^crates\/[^/]+\/Cargo\.toml$/.test(file) ||
    ['.github/workflows/', '.github/actions/', '.cargo/', 'packaging/', 'scripts/build/',
      'scripts/lib/', 'scripts/release/', 'tests/release/', 'tests/build/'].some((prefix) => file.startsWith(prefix));
}

function isProtected(file) {
  return isProtectedContract(file) || isProtectedTool(file);
}

const DECLARATION_FIELDS = [
  ['impact', '影响'],
  ['compatibility', '兼容性'],
  ['verification', '验证'],
];
const TAG_MODES = ['candidate', 'release', 'tag'];
const SOURCE_MODES = [...TAG_MODES, 'freeze'];
const STABLE_VERSION = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
const CANDIDATE_VERSION = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-rc\.[1-9][0-9]*$/;

function usage() {
  return `Usage: node scripts/checks/versions.js [options]

  --mode <dev|pr|candidate|release|tag|freeze>  Default: dev
  --root <path>             Cargo workspace root
  --tag <name>              Required in candidate, release and tag modes
  --baseline <commit>       Full commit ID of the trusted comparison baseline
  --frozen <path>           Compare with the unedited freeze output held outside the checkout
  --declaration <path>      Compatibility impact (JSON or Markdown)
  --bin-nexcab <path>       Read the development CLI version from this executable
  --bin-nexcabd <path>      Read the development daemon version from this executable
  --check-ci                Also verify hard-coded CI version assertions
  --json                    Print machine-readable output
  --help                    Show this help
`;
}

function parseArgs(args) {
  const text = ['mode', 'root', 'baseline', 'frozen', 'declaration', 'tag', 'bin-nexcab', 'bin-nexcabd'];
  const { values, tokens } = parseOptions({
    args,
    tokens: true,
    options: {
      ...Object.fromEntries(text.map((name) => [name, { type: 'string' }])),
      'check-ci': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const names = tokens.map(({ name }) => name);
  if (new Set(names).size !== names.length) throw new Error('duplicate option');
  if (values.help) return { help: true };
  const mode = values.mode ?? 'dev';
  if (!['dev', 'pr', ...SOURCE_MODES].includes(mode)) throw new Error(`unsupported mode: ${mode}`);
  if (text.some((name) => Object.hasOwn(values, name) && !values[name].trim())) {
    throw new Error('options must have a nonempty value');
  }
  const tagMode = TAG_MODES.includes(mode);
  if (tagMode !== Boolean(values.tag)) throw new Error('--tag is required in candidate, release and tag modes only');
  const comparison = values.baseline || values.frozen || values.declaration;
  if (comparison && mode === 'dev') throw new Error('use pr or release source modes for baseline comparison');
  if (mode === 'freeze' && (values.declaration || values['check-ci'])) {
    throw new Error('freeze accepts only --root, --baseline, --frozen and --json');
  }
  if (values.baseline && !isCommitHex(values.baseline)) throw new Error('--baseline requires a full Git commit ID');
  if (mode !== 'dev' && (values['bin-nexcab'] || values['bin-nexcabd'])) {
    throw new Error('--bin-nexcab and --bin-nexcabd are available in dev mode');
  }
  return {
    mode,
    root: path.resolve(values.root ?? path.resolve(__dirname, '../..')),
    tag: values.tag,
    baseline: values.baseline,
    frozen: values.frozen && path.resolve(values.frozen),
    declaration: values.declaration && path.resolve(values.declaration),
    binNexcab: values['bin-nexcab'] && path.resolve(values['bin-nexcab']),
    binNexcabd: values['bin-nexcabd'] && path.resolve(values['bin-nexcabd']),
    checkCi: values['check-ci'],
    json: values.json,
  };
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd,
    env: options.env || process.env,
    encoding: 'utf8',
    stdio: options.stdio || ['ignore', 'pipe', 'pipe'],
    maxBuffer: options.maxBuffer,
    timeout: options.timeout,
  });
  if (result.error) {
    return { ok: false, status: null, stdout: '', stderr: result.error.message };
  }
  return {
    ok: result.status === 0,
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
  };
}

process.env.GIT_NO_LAZY_FETCH = '1';
process.env.GIT_NO_REPLACE_OBJECTS = '1';
const gitEnvironment = { ...process.env, GIT_OPTIONAL_LOCKS: '0' };

function git(root, args) {
  return run('git', ['-C', root, ...args], { env: gitEnvironment, maxBuffer: 16 * 1024 * 1024, timeout: 30_000 });
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function isCommitHex(value) {
  return typeof value === 'string' && /^[0-9a-f]{40}$/.test(value);
}

function gitRefState(root, ref) {
  const result = git(root, ['show-ref', '--verify', '--quiet', ref]);
  if (result.status === 0) {
    return { ok: true, exists: true, error: null };
  }
  if (result.status === 1) {
    return { ok: true, exists: false, error: null };
  }
  return {
    ok: false,
    exists: null,
    error: result.stderr.trim() || result.error || `git show-ref exited ${result.status}`,
  };
}

function gitResolve(root, rev) {
  const result = git(root, ['rev-parse', '--verify', '--end-of-options', rev]);
  if (!result.ok) {
    return {
      ok: false,
      value: null,
      error: result.stderr.trim() || result.error || `git rev-parse exited ${result.status}`,
    };
  }
  return { ok: true, value: result.stdout.trim(), error: null };
}

function isInside(child, parent) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative));
}

function readJson(file, object) {
  try {
    return { ok: true, value: parseStrictJson(fs.readFileSync(file)) };
  } catch (error) {
    return { ok: false, error: `${object}: cannot parse ${file}: ${error.message}` };
  }
}

function isText(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function parseDeclaration(file) {
  let value;
  if (file.endsWith('.json')) {
    const parsed = readJson(file, 'change-declaration');
    if (!parsed.ok) return parsed;
    value = parsed.value;
  } else {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (error) {
      return { ok: false, error: error.message };
    }
    const sections = new Map();
    let active = null;
    for (const line of text.split(/\r?\n/)) {
      const heading = /^\s*#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
      if (heading) {
        const label = heading[1].trim().toLowerCase();
        active = DECLARATION_FIELDS.find(([key, name]) => label === key || label === name)?.[0];
        if (!active) continue;
        if (sections.has(active)) return { ok: false, error: `duplicate heading: ${active}` };
        sections.set(active, []);
      } else if (active) {
        sections.get(active).push(line);
      }
    }
    value = Object.fromEntries([...sections].map(([key, lines]) => [key, lines.join('\n')]));
  }
  const missing = DECLARATION_FIELDS.map(([key]) => key).filter((key) => !isText(value?.[key]));
  return missing.length
    ? { ok: false, error: `missing or empty required fields: ${missing.join(', ')}` }
    : { ok: true };
}

function checkWorkspace(add, root) {
  let workspace;
  let lock;
  try {
    workspace = parseToml(fs.readFileSync(path.join(root, 'Cargo.toml'))).workspace;
    lock = parseToml(fs.readFileSync(path.join(root, 'Cargo.lock')));
  } catch (error) {
    add('workspace-source', 'Cargo.toml and Cargo.lock', error.message, 'readable workspace manifest and lockfile', false,
      'repair the workspace manifest or lockfile');
    return null;
  }

  const version = workspace?.package?.version;
  const versionOk = typeof version === 'string' && version === version.trim() &&
    (STABLE_VERSION.test(version) || CANDIDATE_VERSION.test(version));
  add('workspace-version', 'root Cargo [workspace.package]', String(version), 'X.Y.Z or X.Y.Z-rc.N', versionOk,
    'set the workspace product version in the root manifest');

  const entries = workspace?.members;
  if (!Array.isArray(entries) || entries.length === 0 || new Set(entries).size !== entries.length ||
      entries.some((member) => typeof member !== 'string' || !/^[\w-]+(?:\/[\w-]+)*$/.test(member))) {
    add('workspace-members', 'root Cargo [workspace].members', 'invalid member list', 'unique explicit workspace member paths', false,
      'list every member manifest explicitly in Cargo.toml');
    return null;
  }
  const names = new Set();
  const nonInheriting = [];
  for (const member of entries) {
    try {
      const pkg = parseToml(fs.readFileSync(path.join(root, member, 'Cargo.toml'))).package;
      if (!/^[\w-]+$/.test(pkg?.name ?? '') || names.has(pkg.name)) throw new Error('invalid or duplicate package name');
      names.add(pkg.name);
      if (pkg.version?.workspace !== true) nonInheriting.push(pkg.name);
    } catch (error) {
      add('workspace-members', member, error.message, 'readable and unique workspace member', false,
        'repair the workspace member Cargo.toml');
    }
  }
  add('member-version-inheritance', entries.length + ' workspace members',
    nonInheriting.join(', ') || 'all members inherit the version', 'version.workspace = true in every member',
    nonInheriting.length === 0 && names.size === entries.length,
    'inherit the root product version in each member manifest');

  const localEntries = Array.isArray(lock.package) ? lock.package.filter((entry) => !Object.hasOwn(entry, 'source')) : [];
  const inconsistent = [...names].filter((name) => {
    const matches = localEntries.filter((entry) => entry.name === name);
    return matches.length !== 1 || matches[0].version !== version;
  });
  add('workspace-lock-versions', 'Cargo.lock', inconsistent.join(', ') || 'all members match the workspace version',
    'one local lockfile entry at the workspace version per member', inconsistent.length === 0 && names.size === entries.length && versionOk,
    'regenerate Cargo.lock for the current workspace version');
  return versionOk ? version : null;
}

function devDisplay(version, { shaFull, dirty }) {
  const sha = shaFull?.slice(0, 12) ?? 'unknown';
  return version + '+dev.' + sha + (dirty ? '.dirty' : '');
}

function checkBinaryOutput(add, object, binName, binPath, root, expectedDisplay) {
  let result;
  if (binPath) {
    result = run(binPath, ['--version'], { cwd: root });
  } else {
    result = run('cargo', ['run', '--locked', '--quiet', '--manifest-path', path.join(root, 'Cargo.toml'), '--bin', binName, '--', '--version'], { cwd: root });
  }
  const expected = `${binName} ${expectedDisplay}`;
  if (!result.ok && result.status === null) {
    add(object, 'none', result.stderr.trim(), expected, false, `build or locate ${binName} and rerun the checker`);
    return;
  }
  const actual = result.stdout.trim();
  const ok = result.status === 0 && actual === expected;
  add(
    object,
    `product ${expectedDisplay}`,
    result.status === 0 ? actual : `exit ${result.status}: ${result.stderr.trim() || actual}`,
    expected,
    ok,
    ok ? '' : `rebuild ${binName} through crates/platform/build.rs with the expected channel/version and do not override display strings`,
  );
}

function checkCiAssertions(add, root, expectedDisplay) {
  const ciPath = path.join(root, '.github', 'workflows', 'ci.yml');
  if (!fs.existsSync(ciPath)) {
    return;
  }
  const text = fs.readFileSync(ciPath, 'utf8');
  const mismatches = [];
  let hardcoded = 0;
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/expected="(nexcab|nexcabd) ([^"]+)"/);
    if (!match) {
      continue;
    }
    hardcoded += 1;
    const expected = `${match[1]} ${expectedDisplay}`;
    if (line.trim() !== `expected="${expected}"`) {
      mismatches.push(`${match[1]} assertion '${match[2]}'`);
    }
  }
  add(
    'ci-version-assertion',
    'workflow expected lines',
    mismatches.length === 0 ? (hardcoded ? `${hardcoded} assertion(s) match` : 'no hard-coded expected lines') : mismatches.join('; '),
    `expected="nexcab ${expectedDisplay}" and expected="nexcabd ${expectedDisplay}" or delegate to scripts/checks/versions.js`,
    mismatches.length === 0,
    mismatches.length === 0 ? '' : 'replace hard-coded version expectations with scripts/checks/versions.js or the derived channel version',
  );
}

function gitInventory(root, commit) {
  const listing = git(root, ['ls-tree', '-r', '-z', '--full-tree', commit]);
  if (!listing.ok) throw new Error(`git ls-tree failed: ${listing.stderr.trim()}`);
  const blobs = new Map();
  for (const record of listing.stdout.split('\0').filter(Boolean)) {
    const entry = /^(\d+) (\w+) ([0-9a-f]{40})\t([\s\S]+)$/.exec(record);
    if (!entry) throw new Error('invalid Git tree record');
    const [, mode, type, object, file] = entry;
    if (!isProtected(file)) continue;
    if (type !== 'blob' || !['100644', '100755'].includes(mode)) {
      throw new Error(`expected regular Git file: ${file}`);
    }
    blobs.set(file, object);
  }
  return blobs;
}

function baselineHashes(root, inventory) {
  const objects = [...new Set(inventory.values())];
  if (objects.length === 0) return new Map();
  const result = spawnSync('git', ['-C', root, 'cat-file', '--batch'], {
    input: objects.join('\n') + '\n',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 30_000,
    env: gitEnvironment,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`git cat-file failed: ${result.error?.message || result.stderr.toString().trim()}`);
  }
  const hashes = new Map();
  let offset = 0;
  for (const object of objects) {
    const headerEnd = result.stdout.indexOf(10, offset);
    const header = headerEnd === -1 ? '' : result.stdout.toString('ascii', offset, headerEnd);
    const match = /^([0-9a-f]{40}) blob ([0-9]+)$/.exec(header);
    if (!match || match[1] !== object) throw new Error('invalid Git blob header');
    const end = headerEnd + 1 + Number(match[2]);
    if (result.stdout[end] !== 10) throw new Error('invalid Git blob size');
    hashes.set(object, crypto.createHash('sha256').update(result.stdout.subarray(headerEnd + 1, end)).digest('hex'));
    offset = end + 1;
  }
  if (offset !== result.stdout.length) throw new Error('unexpected Git blob data');
  return new Map([...inventory].map(([file, object]) => [file, hashes.get(object)]));
}

function currentFileHash(root, file) {
  const absolute = path.join(root, file);
  try {
    const stat = fs.lstatSync(absolute);
    if (!stat.isFile() || !isInside(fs.realpathSync(absolute), fs.realpathSync(root))) {
      throw new Error(`expected a regular file inside the source root: ${file}`);
    }
    return sha256File(absolute);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return 'absent';
    throw error;
  }
}

function changedPaths(root, baseline) {
  const diff = git(root, ['diff', '--name-status', '--no-renames', '--no-ext-diff', '--ignore-submodules=none', '-z', baseline, '--', '.']);
  if (!diff.ok) throw new Error(`git diff failed: ${diff.stderr.trim()}`);
  const tokens = diff.stdout.split('\0');
  const files = new Set();
  for (let index = 0; index < tokens.length - 1; index += 2) {
    if (!tokens[index] || !tokens[index + 1] || /^[RC]/.test(tokens[index])) {
      throw new Error('invalid rename-free Git diff');
    }
    files.add(tokens[index + 1]);
  }
  const untracked = git(root, ['ls-files', '-z', '--others', '--exclude-standard']);
  if (!untracked.ok) throw new Error(`git ls-files failed: ${untracked.stderr.trim()}`);
  for (const file of untracked.stdout.split('\0').filter(Boolean)) files.add(file);
  return files;
}

function requireGitObject(root, ref) {
  const object = gitResolve(root, ref);
  if (!object.ok || !isCommitHex(object.value)) {
    throw new Error(`invalid Git object ${ref}: ${object.error || object.value}`);
  }
  return object.value;
}

function collectProtected(root, baseline, source) {
  const baselineTree = requireGitObject(root, `${baseline}^{tree}`);
  const sourceTree = requireGitObject(root, `${source}^{tree}`);
  const ancestry = git(root, ['merge-base', '--is-ancestor', baseline, source]);
  if (!ancestry.ok) throw new Error(`baseline is not a verifiable ancestor: ${ancestry.stderr.trim()}`);
  const old = baselineHashes(root, gitInventory(root, baseline));
  const target = baseline === source ? old : gitInventory(root, source);
  const changed = changedPaths(root, baseline);
  const paths = [...new Set([...old.keys(), ...target.keys(), ...changed])].filter(isProtected).sort();
  const differences = [];
  const protectedFiles = new Map();
  for (const file of paths) {
    const before = old.get(file) ?? 'absent';
    const after = currentFileHash(root, file);
    if (after !== 'absent') protectedFiles.set(file, after);
    if (changed.has(file) || before !== after) {
      differences.push({ file, old_sha256: before, new_sha256: after });
    }
  }
  return {
    baseline_commit: baseline,
    baseline_tree: baselineTree,
    source_commit: source,
    source_tree: sourceTree,
    protected: Object.fromEntries(protectedFiles),
    changes: differences,
  };
}

function checkDeclaration(add, file, needed) {
  if (!needed && !file) return;
  const result = file ? parseDeclaration(file) : { ok: false, error: 'missing declaration' };
  add('change-declaration', 'protected contracts and samples', result.ok ? 'declaration complete' : result.error,
    'impact, compatibility and verification', result.ok,
    'describe the impact, compatibility (including rejection, migration and recovery) and verification');
}

function loadFrozen(root, file) {
  const realRoot = fs.realpathSync(root);
  if (isInside(file, realRoot) || isInside(fs.realpathSync(file), realRoot)) {
    throw new Error('frozen reference must be outside the source root');
  }
  if (!fs.lstatSync(file).isFile()) throw new Error('frozen reference must be a regular file');
  const bytes = fs.readFileSync(file);
  const reference = parseStrictJson(bytes);
  if (!isCommitHex(reference?.baseline_commit)) throw new Error('frozen reference has no full baseline commit ID');
  return { bytes, baseline: reference.baseline_commit };
}

function baselineFor(options, reference, version, gitInfo) {
  const { root, mode } = options;
  if (options.baseline && reference && options.baseline !== reference.baseline) {
    throw new Error('baseline differs from the external freeze');
  }
  const baseline = reference?.baseline ?? options.baseline ?? (mode === 'freeze' ? gitInfo.shaFull : null);
  if (!baseline || !gitInfo.shaFull || requireGitObject(root, baseline + '^{commit}') !== baseline) {
    throw new Error('a trusted baseline commit and known source are required');
  }
  if (mode === 'pr' && baseline === gitInfo.shaFull) {
    throw new Error('PR comparison requires a baseline ancestor other than HEAD');
  }
  if (baseline === gitInfo.shaFull &&
      (version !== '0.1.0' || gitInfo.dirty || (mode !== 'freeze' && !reference))) {
    throw new Error('the first clean 0.1.0 source needs the externally retained freeze when used as its own baseline');
  }
  return baseline;
}

function freezeBytes(actual, version, sourceInputs) {
  return Buffer.from(JSON.stringify({
    ...actual,
    product_version: version,
    source_inputs_sha256: sourceInputs,
  }, null, 2) + '\n');
}

function compareSource(add, options, version, gitInfo, sourceInputs) {
  const { root, mode } = options;
  const frozen = options.frozen ? loadFrozen(root, options.frozen) : null;
  const baseline = baselineFor(options, frozen, version, gitInfo);
  const actual = collectProtected(root, baseline, gitInfo.shaFull);
  let bytes;
  if (frozen || mode === 'freeze') {
    bytes = freezeBytes(actual, version, sourceInputs);
    if (frozen && !bytes.equals(frozen.bytes)) throw new Error('external freeze differs from the current source and protected bytes');
  }
  if (mode === 'freeze') return bytes;
  const contracts = actual.changes.filter(({ file }) => isProtectedContract(file));
  const tools = actual.changes.filter(({ file }) => isProtectedTool(file));
  add('sample-and-contract-drift', baseline, contracts.map(({ file }) => file).join(', ') || 'no protected changes',
    'declare protected contract or sample changes', contracts.length === 0 || Boolean(options.declaration),
    'provide a compatibility declaration for the protected changes');
  checkDeclaration(add, options.declaration, contracts.length > 0);
  if (tools.length && !frozen) {
    add('checker-self-modification', baseline, tools.map(({ file }) => file).join(', '),
      'external freeze for protected tool changes', false, 'compare the source with the freeze retained by the release owner');
  }
  if (frozen) add('trusted-frozen-baseline', baseline, 'external freeze matches', 'exact frozen bytes', true);
}

function checkTag(add, { mode, root, tag }, version, { shaFull }) {
  const candidate = mode === 'candidate';
  const validVersion = (candidate ? CANDIDATE_VERSION : STABLE_VERSION).test(version);
  const expected = candidate ? 'X.Y.Z-rc.N with N >= 1' : 'X.Y.Z without a suffix';
  add('tag-version', 'workspace version', version, expected, validVersion,
    'use the product version for the selected channel');

  const expectedTag = 'v' + version;
  add('tag-name', 'workspace version', tag, expectedTag, tag === expectedTag, 'use the tag that matches the workspace version');
  if (!validVersion || tag !== expectedTag) return;
  const ref = 'refs/tags/' + tag;
  const state = gitRefState(root, ref);
  if (!state.ok) {
    add('tag-ref', ref, state.error, 'readable local tag reference', false, 'repair access to the checked-out Git repository');
  } else if (mode !== 'tag') {
    add('tag-ref', ref, state.exists ? 'already exists' : 'absent', 'unused local tag', !state.exists,
      'use an available version and tag');
  } else {
    const target = state.exists ? gitResolve(root, ref) : { error: 'tag does not exist' };
    add('tag-ref', ref, target.value ?? target.error, 'lightweight tag at ' + (shaFull ?? 'HEAD'),
      Boolean(shaFull) && target.value === shaFull, 'check out the commit and its exact lightweight tag');
  }
}

function readGit(add, root) {
  const head = gitResolve(root, 'HEAD^{commit}');
  const shaFull = head.ok && isCommitHex(head.value) ? head.value : null;
  const top = git(root, ['rev-parse', '--show-toplevel']);
  const rootMatches = top.ok && fs.realpathSync(top.stdout.trim()) === fs.realpathSync(root);
  const status = git(root, ['status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=none']);
  add('git-source-commit', 'HEAD', shaFull ?? head.error ?? 'unavailable', 'readable Git commit', Boolean(shaFull),
    'run the checker inside a readable Git worktree');
  add('git-source-root', root, rootMatches ? 'Git worktree root' : 'worktree root mismatch',
    'Cargo workspace at the Git worktree root', rootMatches, 'point --root at the workspace checkout');
  add('git-worktree-status', 'git status --porcelain', status.ok ? 'worktree readable' : status.stderr.trim(),
    'successful Git worktree status query', status.ok, 'repair Git worktree access');
  return { shaFull, dirty: !status.ok || status.stdout.length > 0 };
}

function checkCompleteSource(add, root, gitInfo, requireClean) {
  const shallow = git(root, ['rev-parse', '--is-shallow-repository']);
  const complete = shallow.ok && shallow.stdout.trim() === 'false';
  add('git-source-history', 'Git history', complete ? 'complete' : 'shallow or unreadable checkout',
    'complete and readable history', complete, 'use the complete trusted checkout');
  if (!requireClean) return null;
  try {
    if (gitInfo.dirty) throw new Error('worktree is dirty');
    const digest = inputDigest(true, root);
    if (gitResolve(root, 'HEAD^{commit}').value !== gitInfo.shaFull) throw new Error('HEAD changed during source checks');
    add('clean-source', gitInfo.shaFull, digest, 'clean worktree with committed source bytes', true);
    return digest;
  } catch (error) {
    add('clean-source', gitInfo.shaFull, error.message, 'clean worktree with committed source bytes', false,
      'use a clean full checkout and preserve the committed bytes');
    return null;
  }
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write('check-versions: ' + error.message + '\n' + usage());
    return 2;
  }
  if (options.help) {
    process.stdout.write(usage());
    return 0;
  }

  const { root, mode } = options;
  const checks = [];
  const add = (object, baseline, actual, expected, ok, fix) => {
    checks.push({ object, baseline, actual, expected, ok: Boolean(ok), fix: ok ? '' : fix });
  };
  const gitInfo = readGit(add, root);
  const version = checkWorkspace(add, root);
  const display = version ? devDisplay(version, gitInfo) : null;
  if (mode === 'dev' && display && checks.every(({ ok }) => ok)) {
    checkBinaryOutput(add, 'nexcab-version', 'nexcab', options.binNexcab, root, display);
    checkBinaryOutput(add, 'nexcabd-version', 'nexcabd', options.binNexcabd, root, display);
  }
  if ((mode === 'dev' || options.checkCi) && version) {
    checkCiAssertions(add, root, TAG_MODES.includes(mode) ? version : display);
  }
  if (checks.some(({ ok }) => !ok)) return finish(options, checks);

  const requireClean = SOURCE_MODES.includes(mode) || Boolean(options.frozen);
  const sourceInputs = mode !== 'dev' ? checkCompleteSource(add, root, gitInfo, requireClean) : null;
  if (TAG_MODES.includes(mode)) checkTag(add, options, version, gitInfo);
  if (mode === 'release' || mode === 'tag') {
    try {
      releaseNotes(root, gitInfo.shaFull);
      add('release-notes', '.github/RELEASE.md', 'valid', 'committed UTF-8 Markdown', true);
    } catch {
      add('release-notes', '.github/RELEASE.md', 'missing or invalid', 'committed UTF-8 Markdown', false,
        'commit a nonempty regular UTF-8 file at .github/RELEASE.md');
    }
  }
  if (checks.some(({ ok }) => !ok)) return finish(options, checks);

  if (mode === 'pr' || mode === 'freeze' || options.frozen || options.baseline || options.declaration) {
    try {
      const bytes = compareSource(add, options, version, gitInfo, sourceInputs);
      if (bytes) {
        process.stdout.write(bytes);
        return 0;
      }
    } catch (error) {
      add(options.frozen ? 'trusted-frozen-baseline' : 'trusted-baseline',
        'Git source and baseline', error.message, 'complete comparison inputs', false,
        'select the trusted baseline and use the source owner’s original freeze when applicable');
    }
  }
  return finish(options, checks);
}

function finish({ mode, json }, checks) {
  const failed = checks.filter((check) => !check.ok);
  const result = { mode, ok: failed.length === 0, checks };
  if (json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    for (const { object, actual, expected, ok, fix } of checks) {
      process.stdout.write((ok ? 'PASS ' : 'FAIL ') + object + ': ' + actual + ' (expected ' + expected + ')\n');
      if (!ok && fix) process.stdout.write('  fix: ' + fix + '\n');
    }
    process.stdout.write((failed.length === 0 ? 'OK' : 'FAILED') + ': ' + mode + '\n');
  }
  return failed.length === 0 ? 0 : 1;
}

process.exitCode = main();
