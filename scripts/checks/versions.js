#!/usr/bin/env node
'use strict';

/**
 * Local version and release-input consistency checks for NexCab.
 *
 * Modes:
 *   dev       workspace version/source, channel display and actual binary output
 *   pr        dev checks plus trusted baseline/manifest drift and declaration
 *   candidate candidate version/tag/package manifest checks
 *   tag       formal tag version/source/package manifest checks
 *
 * The checker never creates tags, pushes, uploads, signs, or approves a
 * release. Protected branches, approval authority and release credentials are
 * external controls and are reported as external checks only.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const PROTECTED_SAMPLE_PREFIX = 'docs/protocols/samples/';
const PROTECTED_FILES = new Set([
  'crates/protocol/src/version.rs',
  'crates/protocol/src/message.rs',
  'crates/protocol/src/enrollment.rs',
  'crates/protocol/src/admin.rs',
  'crates/daemon/src/storage.rs',
  'crates/daemon/src/maintenance/database.rs',
  'crates/daemon/src/maintenance/backup.rs',
  'crates/daemon/src/maintenance/preflight.rs',
  'crates/daemon/src/maintenance/preflight/space.rs',
  'crates/daemon/src/maintenance/operation.rs',
  'crates/daemon/src/maintenance/stage/migration.rs',
  'crates/daemon/src/maintenance/service/verify.rs',
  'crates/daemon/src/maintenance/recovery.rs',
]);

// The format depends on file admission, WAL, transaction scheduling and
// offline maintenance as well as the schema itself.
function isProtectedContract(file) {
  return file.startsWith(PROTECTED_SAMPLE_PREFIX) || PROTECTED_FILES.has(file) ||
    (file.startsWith('crates/daemon/src/storage/') && file.endsWith('.rs'));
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
  'package.json',
  'package-lock.json',
]);

// Cover both sides of layout changes, including tooling newly added below a protected root.
function isProtectedTool(file) {
  return PROTECTED_CHECKER_FILES.has(file) ||
    ['.github/workflows/', 'packaging/', 'scripts/build/', 'scripts/lib/'].some((prefix) => file.startsWith(prefix)) ||
    /^(scripts|tests)\/release\/.*\.js$/.test(file) ||
    /^tests\/build\/.*\.js$/.test(file);
}
const DECLARATION_FIELDS = [
  ['object', '对象与触发契约'],
  ['values', '旧值/新值'],
  ['compatibility', '兼容方向与支持窗口'],
  ['rejection', '失效或拒绝方式'],
  ['samples', '测试与固定样本'],
  ['migration', '迁移与回退'],
  ['approver', '审批人'],
];

function usage() {
  return `Usage: node scripts/checks/versions.js [options]

Options:
  --mode <dev|pr|candidate|tag>   Check input class (default: dev)
  --root <path>                   Cargo workspace root (default: repository root)
  --baseline <git-rev>            Trusted baseline commit (required for pr unless --frozen)
  --frozen <path>                 Trusted frozen baseline manifest outside candidate root
  --declaration <path>            Compatibility impact declaration (JSON or Markdown)
  --manifest <path>               Platform package manifest (required for candidate/tag)
  --released <path>               Previously released package/tag ledger fixture (JSON)
  --tag <name>                    Candidate/formal tag input (vX.Y.Z-rc.N or vX.Y.Z)
  --bin-nexcab <path>             Use this executable instead of cargo run
  --bin-nexcabd <path>            Use this executable instead of cargo run
  --check-ci                      Also verify hard-coded CI version assertions
  --json                          Print machine-readable JSON only
  --help                          Show this help
`;
}

function parseArgs(argv) {
  const options = {
    mode: 'dev',
    root: path.resolve(__dirname, '../..'),
    baseline: null,
    frozen: null,
    declaration: null,
    manifest: null,
    released: null,
    tag: null,
    binNexcab: null,
    binNexcabd: null,
    checkCi: false,
    json: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const next = () => {
      index += 1;
      if (index >= argv.length) {
        throw new Error(`missing value for ${arg}`);
      }
      return argv[index];
    };
    switch (arg) {
      case '--mode':
        options.mode = next();
        break;
      case '--root':
        options.root = path.resolve(next());
        break;
      case '--baseline':
        options.baseline = next();
        break;
      case '--frozen':
        options.frozen = path.resolve(next());
        break;
      case '--declaration':
        options.declaration = path.resolve(next());
        break;
      case '--manifest':
        options.manifest = path.resolve(next());
        break;
      case '--released':
        options.released = path.resolve(next());
        break;
      case '--tag':
        options.tag = next();
        break;
      case '--bin-nexcab':
        options.binNexcab = path.resolve(next());
        break;
      case '--bin-nexcabd':
        options.binNexcabd = path.resolve(next());
        break;
      case '--check-ci':
        options.checkCi = true;
        break;
      case '--json':
        options.json = true;
        break;
      case '--help':
      case '-h':
        return { help: true };
      default:
        throw new Error(`unknown option: ${arg}`);
    }
  }
  if (!['dev', 'pr', 'candidate', 'tag'].includes(options.mode)) {
    throw new Error(`unsupported mode: ${options.mode}`);
  }
  return options;
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd,
    env: options.env || process.env,
    encoding: 'utf8',
    stdio: options.stdio || ['ignore', 'pipe', 'pipe'],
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

function git(root, args) {
  return run('git', ['-C', root, ...args]);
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
  const result = git(root, ['rev-parse', '--verify', rev]);
  if (!result.ok) {
    return {
      ok: false,
      value: null,
      error: result.stderr.trim() || result.error || `git rev-parse exited ${result.status}`,
    };
  }
  return { ok: true, value: result.stdout.trim(), error: null };
}

function normalizeSlashes(value) {
  return value.split(path.sep).join('/');
}

function isInside(child, parent) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative));
}

function readJson(file, object) {
  try {
    return { ok: true, value: JSON.parse(fs.readFileSync(file, 'utf8')) };
  } catch (error) {
    return { ok: false, error: `${object}: cannot parse ${file}: ${error.message}` };
  }
}

function nonEmpty(value) {
  if (typeof value === 'string') {
    return value.trim().length > 0;
  }
  if (Array.isArray(value)) {
    return value.length > 0 && value.every((entry) => nonEmpty(entry));
  }
  if (value && typeof value === 'object') {
    return Object.keys(value).length > 0 && Object.values(value).every((entry) => nonEmpty(entry));
  }
  return false;
}

function parseDeclaration(file) {
  if (!file) {
    return { ok: false, value: null, error: 'no declaration file supplied' };
  }
  if (!fs.existsSync(file)) {
    return { ok: false, value: null, error: `declaration file not found: ${file}` };
  }
  const text = fs.readFileSync(file, 'utf8');
  if (file.endsWith('.json')) {
    const parsed = readJson(file, 'change-declaration');
    if (!parsed.ok) {
      return parsed;
    }
    const value = {};
    const failures = [];
    for (const [key, label] of DECLARATION_FIELDS) {
      if (!nonEmpty(parsed.value[key])) {
        failures.push(label);
      }
      value[key] = parsed.value[key];
    }
    if (failures.length > 0) {
      return { ok: false, value, error: `missing or empty required fields: ${failures.join(', ')}` };
    }
    return { ok: true, value, error: null };
  }
  const sections = new Map();
  let active = null;
  for (const line of text.split(/\r?\n/)) {
    const heading = line.match(/^\s*(?:#{1,6}\s+|(?:\d+\.\s+)?\*\*)(.+?)(?:\*\*)?\s*$/)
      || line.match(/^\s*\d+\.\s+(.+?)\s*$/);
    if (heading) {
      let matched = null;
      for (const [key, label] of DECLARATION_FIELDS) {
        if (heading[1].includes(label) || (key === 'values' && heading[1].includes('新值')) || (key === 'approver' && heading[1].includes('审批'))) {
          matched = key;
          break;
        }
      }
      active = matched;
      if (active) {
        sections.set(active, []);
      }
      continue;
    }
    if (active) {
      sections.get(active).push(line);
    }
  }
  const value = {};
  const failures = [];
  for (const [key, label] of DECLARATION_FIELDS) {
    const content = (sections.get(key) || []).join('\n').trim();
    value[key] = content;
    if (content.length === 0) {
      failures.push(label);
    }
  }
  if (failures.length > 0) {
    return { ok: false, value, error: `missing or empty required fields: ${failures.join(', ')}` };
  }
  return { ok: true, value, error: null };
}

function readCargoMetadata(root) {
  const manifest = path.join(root, 'Cargo.toml');
  const result = run('cargo', ['metadata', '--locked', '--no-deps', '--format-version', '1', '--manifest-path', manifest], { cwd: root });
  if (!result.ok) {
    return { ok: false, error: `cargo metadata failed: ${result.stderr.trim() || result.stdout.trim()}`, metadata: null };
  }
  try {
    return { ok: true, error: null, metadata: JSON.parse(result.stdout) };
  } catch (error) {
    return { ok: false, error: `cargo metadata returned invalid JSON: ${error.message}`, metadata: null };
  }
}

function memberInheritsVersion(manifestPath) {
  const text = fs.readFileSync(manifestPath, 'utf8');
  let inPackage = false;
  let inherits = false;
  let explicitVersion = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (line.startsWith('[') && line.endsWith(']')) {
      inPackage = line === '[package]';
      continue;
    }
    if (!inPackage || line.length === 0) {
      continue;
    }
    const compact = line.replace(/\s+/g, '');
    if (compact === 'version.workspace=true' || compact === 'package.version.workspace=true') {
      inherits = true;
    } else if (/^version\s*=/.test(line)) {
      explicitVersion = true;
    }
  }
  return inherits && !explicitVersion;
}

function detectChannelDisplay(version, mode, sha, dirty) {
  if (mode === 'dev' || mode === 'pr') {
    const suffix = dirty ? '.dirty' : '';
    return `${version}+dev.${sha || 'unknown'}${suffix}`;
  }
  return version;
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

function gitFileHash(root, commit, file) {
  const listing = git(root, ['--literal-pathspecs', 'ls-tree', '-z', '--full-tree', commit, '--', file]);
  if (!listing.ok) {
    return { ok: false, hash: null, error: listing.error || listing.stderr.trim() || `git ls-tree exited ${listing.status}` };
  }
  if (listing.stdout === '') {
    return { ok: true, hash: null, error: null };
  }
  const record = /^100(?:644|755) blob [0-9a-f]{40}\t([^\0]+)\0$/.exec(listing.stdout);
  if (!record || record[1] !== file || record[0] !== listing.stdout) {
    return { ok: false, hash: null, error: 'expected one exact regular Git blob' };
  }
  const result = spawnSync('git', ['-C', root, 'show', `${commit}:${file}`], {
    encoding: null,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (!result.error && result.status === 0 && result.stdout) {
    return { ok: true, hash: crypto.createHash('sha256').update(result.stdout).digest('hex'), error: null };
  }
  return { ok: false, hash: null, error: result.error?.message
    || result.stderr?.toString('utf8').trim() || `git show exited ${result.status}` };
}

function currentFileHash(root, file) {
  const absolute = path.join(root, file);
  let stat;
  try {
    stat = fs.lstatSync(absolute);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') {
      return { ok: true, hash: 'absent' };
    }
    return { ok: false, error: error.message };
  }
  if (!stat.isFile()) {
    return { ok: false, error: 'expected a regular file' };
  }
  try {
    return { ok: true, hash: sha256File(absolute) };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

function frozenApprovalEntries(frozen) {
  if (Array.isArray(frozen.approved_reset)) {
    return frozen.approved_reset;
  }
  if (frozen.approved_reset && Array.isArray(frozen.approved_reset.entries)) {
    return frozen.approved_reset.entries;
  }
  return null;
}

function validateApprovalEntries(add, entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return false;
  }
  const seen = new Set();
  let valid = true;
  for (const entry of entries) {
    const fieldsOk =
      entry &&
      ['file', 'old_sha256', 'new_sha256', 'approver'].every(
        (key) => typeof entry[key] === 'string' && entry[key].trim().length > 0,
      );
    const hashesOk =
      fieldsOk &&
      (entry.old_sha256 === 'absent' || /^[0-9a-f]{64}$/.test(entry.old_sha256)) &&
      (entry.new_sha256 === 'absent' || /^[0-9a-f]{64}$/.test(entry.new_sha256));
    const duplicate = fieldsOk && seen.has(entry.file);
    if (fieldsOk) {
      seen.add(entry.file);
    }
    if (!fieldsOk || !hashesOk || duplicate) {
      valid = false;
      add(
        'trusted-frozen-baseline',
        'approved_reset entry',
        JSON.stringify(entry),
        'unique entries with file, old_sha256, new_sha256 and approver (hashes hex64 or absent)',
        false,
        'replace boolean/arbitrary reset flags with exact old/new digest approvals bound to an approver',
      );
      break;
    }
  }
  return valid;
}

function approvalFor(frozen, file) {
  const entries = frozenApprovalEntries(frozen) || [];
  return entries.find((entry) => entry.file === file) || null;
}

function approvingFile(add, root, frozen, file, declaration, actualHash, oldHashKnown) {
  const entry = approvalFor(frozen, file);
  if (!entry) {
    return { ok: false, reason: 'no exact approved_reset entry for file' };
  }
  const allowed = Array.isArray(frozen.allowed_files) && frozen.allowed_files.includes(file);
  let baselineOld = oldHashKnown;
  if (baselineOld === undefined) {
    const baselineFile = gitFileHash(root, frozen.baselineCommit, file);
    if (!baselineFile.ok) {
      return { ok: false, reason: `git baseline read failed: ${baselineFile.error}` };
    }
    baselineOld = baselineFile.hash || 'absent';
  }
  if (baselineOld === null) {
    return { ok: false, reason: 'git baseline path lookup failed' };
  }
  const currentFile = actualHash === undefined ? currentFileHash(root, file) : { ok: true, hash: actualHash };
  if (!currentFile.ok) {
    return { ok: false, reason: `current path read failed: ${currentFile.error}` };
  }
  const current = currentFile.hash;
  const approverOk = Boolean(declaration && declaration.approver === entry.approver);
  const ok =
    allowed &&
    entry.old_sha256 === baselineOld &&
    entry.new_sha256 === current &&
    approverOk;
  let reason = 'exact approval matches';
  if (!allowed) reason = 'file missing from allowed_files';
  else if (entry.old_sha256 !== baselineOld) reason = `old_sha256 ${entry.old_sha256} != baseline ${baselineOld}`;
  else if (entry.new_sha256 !== current) reason = `new_sha256 ${entry.new_sha256} != actual ${current}`;
  else if (!approverOk) reason = 'declaration approver does not match approved_reset approver';
  return { ok, reason };
}

function checkFrozen(add, root, frozenPath, declaration) {
  if (!frozenPath) {
    return { ok: true, frozen: null };
  }
  const realRoot = fs.realpathSync(root);
  const realFrozen = fs.existsSync(frozenPath) ? fs.realpathSync(frozenPath) : frozenPath;
  if (isInside(realFrozen, realRoot)) {
    add('trusted-frozen-baseline', 'path inside candidate root', realFrozen, 'trusted manifest outside candidate root', false, 'store the frozen manifest with the release owner or protected CI outside the candidate tree');
    return { ok: false, frozen: null };
  }
  const parsed = readJson(frozenPath, 'trusted-frozen-baseline');
  if (!parsed.ok) {
    add('trusted-frozen-baseline', 'missing/invalid', parsed.error, 'valid JSON frozen manifest outside candidate root', false, 'provide the trusted frozen manifest and keep it outside the candidate tree');
    return { ok: false, frozen: null };
  }
  const frozen = parsed.value;
  const required = ['baseline_commit', 'baseline_tree', 'allowed_files', 'samples', 'approved_reset'];
  const missing = required.filter((key) => !(key in frozen));
  if (missing.length > 0) {
    add('trusted-frozen-baseline', 'missing fields', missing.join(', '), required.join(', '), false, 'complete the trusted frozen manifest with baseline commit/tree, allowed files, samples and exact approved reset entries');
    return { ok: false, frozen: null };
  }
  if (
    typeof frozen.baseline_commit !== 'string' ||
    typeof frozen.baseline_tree !== 'string' ||
    !Array.isArray(frozen.allowed_files) ||
    typeof frozen.samples !== 'object' ||
    frozen.samples === null
  ) {
    add('trusted-frozen-baseline', 'invalid field types', 'baseline_commit/baseline_tree/allowed_files/samples', 'string commit/tree, array allowed_files, object samples', false, 'repair the trusted frozen manifest shape');
    return { ok: false, frozen: null };
  }
  const resolved = gitResolve(root, `${frozen.baseline_commit}^{commit}`);
  if (!resolved.ok || !isCommitHex(resolved.value)) {
    add('trusted-frozen-baseline', 'baseline_commit', frozen.baseline_commit, 'reachable commit in repository history', false, `bind the frozen manifest to a real trusted baseline commit${resolved.error ? `: ${resolved.error}` : ''}`);
    return { ok: false, frozen: null };
  }
  const baselineCommit = resolved.value;
  const actualTree = gitResolve(root, `${baselineCommit}^{tree}`);
  if (!actualTree.ok || !isCommitHex(actualTree.value)) {
    add('trusted-frozen-baseline', 'baseline_tree', frozen.baseline_tree, 'valid commit tree resolvable from repository Git objects', false, `verify Git baseline tree read: ${actualTree.error || 'invalid tree output'}`);
    return { ok: false, frozen: null };
  }
  const treeValue = actualTree.value;
  if (treeValue !== frozen.baseline_tree) {
    add('trusted-frozen-baseline', 'baseline_tree', frozen.baseline_tree, `commit tree ${treeValue}`, false, 'bind baseline_tree to the actual tree of baseline_commit; candidate cannot substitute either end');
    return { ok: false, frozen: null };
  }
  const head = gitResolve(root, 'HEAD');
  if (!head.ok || !isCommitHex(head.value)) {
    add('trusted-frozen-baseline', 'HEAD', head.value || 'unresolved', 'valid HEAD commit to verify frozen baseline ancestry', false, `verify Git HEAD/tag repository state: ${head.error || 'invalid commit output'}`);
    return { ok: false, frozen: null };
  }
  const ancestor = git(root, ['merge-base', '--is-ancestor', baselineCommit, 'HEAD']);
  if (!ancestor.ok) {
    add('trusted-frozen-baseline', baselineCommit, 'not an ancestor of HEAD', 'trusted baseline ancestor of candidate', false, `use the trusted baseline commit from the target branch or approved frozen manifest${ancestor.stderr.trim() ? `: ${ancestor.stderr.trim()}` : ''}`);
    return { ok: false, frozen: null };
  }
  const entries = frozenApprovalEntries(frozen);
  if (entries === null) {
    add('trusted-frozen-baseline', 'approved_reset shape', JSON.stringify(frozen.approved_reset), 'array of exact {file, old_sha256, new_sha256, approver} entries', false, 'replace boolean/arbitrary approved_reset with exact digest approvals');
    return { ok: false, frozen: null };
  }
  if (entries.length > 0 && !validateApprovalEntries(add, entries)) {
    return { ok: false, frozen: null };
  }
  for (const entry of entries) {
    if (!frozen.allowed_files.includes(entry.file)) {
      add('trusted-frozen-baseline', `approved_reset:${entry.file}`, 'not in allowed_files', 'entry file listed in allowed_files', false, 'list every exact approved file in allowed_files');
      return { ok: false, frozen: null };
    }
  }
  const checked = { ...frozen, baselineCommit };
  let ok = true;
  for (const [samplePath, expectedHash] of Object.entries(frozen.samples || {})) {
    if (!/^[0-9a-f]{64}$/.test(String(expectedHash))) {
      add(`sample-hash:${samplePath}`, 'frozen hash', String(expectedHash), '64 lowercase hex SHA-256', false, 'repair the trusted frozen sample digest');
      ok = false;
      continue;
    }
    const baselineFile = gitFileHash(root, baselineCommit, samplePath);
    if (!baselineFile.ok) {
      add(`sample-hash:${samplePath}`, 'manifest sample digest', expectedHash, `readable baseline file digest`, false, `git baseline path read failed: ${baselineFile.error}`);
      ok = false;
      continue;
    }
    const baselineHash = baselineFile.hash || 'absent';
    if (baselineHash !== expectedHash) {
      add(`sample-hash:${samplePath}`, 'manifest sample digest', expectedHash, `baseline file digest ${baselineHash}`, false, 'frozen sample digest must match the trusted baseline commit content');
      ok = false;
      continue;
    }
    const current = currentFileHash(root, samplePath);
    if (!current.ok) {
      add(`sample-hash:${samplePath}`, 'current path read failed', current.error, 'regular file or absent path', false, 'inspect the current sample path');
      ok = false;
      continue;
    }
    const actualHash = current.hash;
    if (actualHash === expectedHash) {
      add(`sample-hash:${samplePath}`, `frozen ${expectedHash}`, actualHash, `frozen hash ${expectedHash}`, true, '');
      continue;
    }
    const approval = approvingFile(add, root, checked, samplePath, declaration, actualHash, expectedHash);
    add(
      `sample-hash:${samplePath}`,
      `frozen ${expectedHash}`,
      actualHash,
      'frozen hash or exact approved linked old/new digest with matching approver',
      approval.ok,
      approval.ok ? '' : `sample changed without exact approved linked reset: ${approval.reason}`,
    );
    if (!approval.ok) ok = false;
  }
  return { ok, frozen: checked };
}

function checkFrozenAgainstChanges(add, root, frozen, changedFiles, declaration) {
  if (!frozen) {
    return;
  }
  const protectedChanges = changedFiles.filter(
    (file) => isProtectedContract(file) || isProtectedTool(file),
  );
  for (const file of protectedChanges) {
    // Exact old/new digest approval and approver match are required for every
    // protected file change in frozen mode, including already tracked files.
    const approval = approvingFile(add, root, frozen, file, declaration);
    add(
      `protected-drift:${file}`,
      `trusted baseline ${frozen.baselineCommit}`,
      approval.ok ? 'exact approved linked modification' : `modified without valid approval (${approval.reason})`,
      'exact allowed_files + old_sha256/new_sha256 + matching approver entry',
      approval.ok,
      approval.ok ? '' : `restore ${file} or add an exact trusted approved_reset entry with baseline/current digests and matching declaration approver`,
    );
  }
}

function checkDeclaration(add, options, required) {
  if (!options.declaration) {
    if (required) {
      add('change-declaration', 'none', 'missing --declaration', 'all 7 required fields', false, 'add a compatibility impact declaration covering object, old/new values, compatibility, rejection, samples, migration/rollback and approver');
      return null;
    }
    return null;
  }
  const parsed = parseDeclaration(options.declaration);
  add(
    'change-declaration',
    path.basename(options.declaration),
    parsed.ok ? 'complete' : parsed.error,
    'all 7 required fields present and non-empty',
    parsed.ok,
    parsed.ok ? '' : 'complete the compatibility impact declaration; missing fields block merge and release',
  );
  return parsed.ok ? parsed.value : null;
}

function checkBaselineDrift(add, root, options, frozen, declaration) {
  if (!options.baseline) {
    return { ok: true, files: [] };
  }
  const resolved = gitResolve(root, `${options.baseline}^{commit}`);
  if (!resolved.ok || !isCommitHex(resolved.value)) {
    add('trusted-baseline', options.baseline, resolved.error || resolved.value || 'not found in repository history', 'reachable trusted commit', false, 'provide the trusted merge base or latest formal commit; do not invent a baseline');
    return { ok: false, files: [] };
  }
  const baselineCommit = resolved.value;
  if (frozen && frozen.baselineCommit && frozen.baselineCommit !== baselineCommit) {
    add('trusted-baseline', baselineCommit, `differs from frozen baseline ${frozen.baselineCommit}`, 'both inputs name the same trusted baseline', false, 'use one trusted baseline for --baseline and --frozen; candidate cannot substitute either end');
    return { ok: false, files: [] };
  }
  const head = gitResolve(root, 'HEAD');
  if (!head.ok || !isCommitHex(head.value)) {
    add('trusted-baseline', 'HEAD', head.error || head.value || 'unresolved', 'valid HEAD commit for ancestor and diff checks', false, 'verify the Git repository is readable and HEAD exists before trusting baseline comparison');
    return { ok: false, files: [] };
  }
  const ancestor = git(root, ['merge-base', '--is-ancestor', baselineCommit, 'HEAD']);
  if (!ancestor.ok) {
    add('trusted-baseline', baselineCommit, ancestor.stderr.trim() || 'not an ancestor of HEAD', 'trusted merge base ancestor of candidate', false, 'use the trusted base commit from the target branch or a verified frozen manifest');
    return { ok: false, files: [] };
  }
  const changed = new Set();
  const diff = git(root, ['diff', '--name-status', '--no-renames', '-z', baselineCommit, '--']);
  if (!diff.ok) {
    add('baseline-diff', `git diff ${baselineCommit}`, diff.stderr.trim() || diff.error || `exit ${diff.status}`, 'successful tracked diff against trusted baseline', false, 'repair the Git repository/baseline objects; a failed diff is not "no changes"');
    return { ok: false, files: [] };
  }
  const diffTokens = diff.stdout.split('\0');
  for (let index = 0; index + 1 < diffTokens.length; index += 2) {
    const status = diffTokens[index];
    const file = diffTokens[index + 1];
    if (!status) {
      index -= 1;
      continue;
    }
    if (!file) {
      continue;
    }
    if (status.startsWith('R') || status.startsWith('C')) {
      // --no-renames should prevent this, but include both sides defensively.
      if (index + 2 < diffTokens.length) {
        const next = diffTokens[index + 2];
        changed.add(normalizeSlashes(file));
        changed.add(normalizeSlashes(next));
        index += 1;
      }
      continue;
    }
    changed.add(normalizeSlashes(file));
  }
  const untracked = git(root, ['ls-files', '-z', '--others', '--exclude-standard']);
  if (!untracked.ok) {
    add('untracked-files', 'git ls-files --others', untracked.stderr.trim() || untracked.error || `exit ${untracked.status}`, 'successful untracked-file scan', false, 'repair the Git repository/worktree; a failed file scan is not "no untracked files"');
    return { ok: false, files: [] };
  }
  for (const file of untracked.stdout.split('\0')) {
    if (file) {
      changed.add(normalizeSlashes(file));
    }
  }
  const files = [...changed].sort();
  const protectedChanges = files.filter(isProtectedContract);
  const checkerChanges = files.filter(isProtectedTool);
  if (protectedChanges.length > 0 && !declaration) {
    add(
      'sample-and-contract-drift',
      `baseline ${baselineCommit}`,
      `changed without declaration: ${protectedChanges.join(', ')}`,
      'declared compatibility impact with approval, or unchanged samples/contracts',
      false,
      'submit a compatibility impact declaration with approver and sample coverage, or restore the protected samples/contracts',
    );
  } else if (protectedChanges.length > 0) {
    add('sample-and-contract-drift', `baseline ${baselineCommit}`, `declared ${protectedChanges.length} protected change(s)`, 'declared and reviewed changes', true, '');
  } else {
    add('sample-and-contract-drift', `baseline ${baselineCommit}`, 'no protected sample/contract drift', 'unchanged protected files', true, '');
  }
  if (checkerChanges.length > 0 && !frozen) {
    add(
      'checker-self-modification',
      `baseline ${baselineCommit}`,
      `changed checker/CI files: ${checkerChanges.join(', ')}`,
      'trusted frozen manifest with exact old/new digest approval for checker/CI update',
      false,
      'obtain trusted release-owner approval and add exact approved_reset entries for the checker/CI files; candidates cannot self-modify the checker',
    );
  }
  checkFrozenAgainstChanges(add, root, frozen, files, declaration);
  return { ok: true, files, baselineCommit };
}

function checkChannelAndTag(add, options, version, gitInfo) {
  if (options.mode === 'candidate') {
    const okVersion = /^[0-9]+\.[0-9]+\.[0-9]+-rc\.[1-9][0-9]*$/.test(version);
    add('candidate-version', 'root Cargo version', version, 'X.Y.Z-rc.N with N >= 1', okVersion, 'set the candidate version in release preparation only and provide the controlled candidate channel');
    const expectedTag = `v${version}`;
    add('candidate-tag-input', options.tag || 'none', options.tag || 'missing', expectedTag, options.tag === expectedTag, `pass --tag ${expectedTag} as a validation input; do not create tags here`);
    const refState = gitRefState(options.root, `refs/tags/${expectedTag}`);
    if (!refState.ok) {
      add('candidate-tag-unique', expectedTag, `git tag query failed: ${refState.error}`, 'successful tag existence check', false, 'repair Git access/objects; a failed tag query must not be treated as an absent tag');
    } else {
      add('candidate-tag-unique', expectedTag, refState.exists ? 'already exists' : 'absent', 'tag must not already exist', !refState.exists, 'use the next release candidate sequence; never overwrite or reuse an existing tag');
    }
    add('candidate-clean-source', 'git work tree', gitInfo.dirty ? 'dirty' : 'clean', 'clean Git source with known commit', !gitInfo.dirty && Boolean(gitInfo.sha), 'commit the candidate source and build from a clean tree before registering packages');
  }
  if (options.mode === 'tag') {
    const okVersion = /^[0-9]+\.[0-9]+\.[0-9]+$/.test(version);
    add('formal-version', 'root Cargo version', version, 'pure X.Y.Z without prerelease suffix', okVersion, 'set the formal version at release preparation only and build from S_f');
    const expectedTag = `v${version}`;
    add('formal-tag-input', options.tag || 'none', options.tag || 'missing', expectedTag, options.tag === expectedTag, `pass --tag ${expectedTag} as a validation input`);
    const refState = gitRefState(options.root, `refs/tags/${expectedTag}`);
    if (!refState.ok) {
      add('formal-tag-target', expectedTag, `git tag query failed: ${refState.error}`, 'successful tag target check', false, 'repair Git access/objects; a failed tag query must not be treated as an absent or valid tag');
    } else if (!refState.exists) {
      add('formal-tag-target', expectedTag, 'tag does not exist', `tag points to S_f ${gitInfo.sha || 'HEAD'}`, false, 'perform tag creation only after the authorized preflight stage; never synthesize a passing tag');
    } else {
      const resolvedTag = gitResolve(options.root, `refs/tags/${expectedTag}^{commit}`);
      if (!resolvedTag.ok || !isCommitHex(resolvedTag.value)) {
        add('formal-tag-target', expectedTag, `tag target query failed: ${resolvedTag.error || resolvedTag.value}`, 'valid commit target for formal tag', false, 'repair Git tag object accessibility before release verification');
      } else {
        const tagCommit = resolvedTag.value;
        const headCommit = gitResolve(options.root, 'HEAD');
        if (!headCommit.ok || !isCommitHex(headCommit.value)) {
          add('formal-tag-target', expectedTag, `HEAD query failed: ${headCommit.error || headCommit.value}`, 'valid HEAD commit', false, 'repair Git repository HEAD access before comparing the formal tag target');
        } else {
          const headValue = headCommit.value;
          add('formal-tag-target', expectedTag, tagCommit, `tag points to S_f ${headValue}`, tagCommit === headValue, 'restore the tag targets to the approved S_f or stop for release-owner reconciliation');
        }
      }
    }
    add('formal-clean-source', 'git work tree', gitInfo.dirty ? 'dirty' : 'clean', 'clean Git source with known commit', !gitInfo.dirty && Boolean(gitInfo.sha), 'build formal artifacts only from the clean S_f source commit');
  }
  return true;
}

function checkManifest(add, options, version, gitInfo, declaration) {
  if (!['candidate', 'tag'].includes(options.mode)) {
    return null;
  }
  if (!options.manifest) {
    add('package-manifest', 'none', 'missing --manifest', 'manifest with source, approvals and all platform packages', false, 'provide the platform package manifest with version, tag, source commit/tree, approvals and package digests');
    return null;
  }
  const parsed = readJson(options.manifest, 'package-manifest');
  if (!parsed.ok) {
    add('package-manifest', 'invalid', parsed.error, 'valid JSON manifest', false, 'fix the manifest JSON or regenerate it from the actual packaged artifacts');
    return null;
  }
  const manifest = parsed.value;
  const expectedChannel = options.mode === 'candidate' ? 'candidate' : 'release';
  add('manifest-version', 'manifest.version', String(manifest.version), version, manifest.version === version, 'package version must equal the root product version and tag version');
  add('manifest-channel', 'manifest.channel', String(manifest.channel), expectedChannel, manifest.channel === expectedChannel, `declare channel ${expectedChannel} from the controlled build and do not let candidate masquerade as release`);
  add('manifest-tag', 'manifest.tag', String(manifest.tag), options.tag, manifest.tag === options.tag, 'manifest tag must equal the validated tag input');
  const head = git(options.root, ['rev-parse', '--verify', 'HEAD']);
  const tree = git(options.root, ['rev-parse', '--verify', 'HEAD^{tree}']);
  const headCommit = head.ok ? head.stdout.trim() : '';
  const headTree = tree.ok ? tree.stdout.trim() : '';
  add('manifest-source-commit', 'manifest.source_commit', String(manifest.source_commit), headCommit || 'HEAD commit', manifest.source_commit === headCommit && Boolean(headCommit), 'rebuild packages from the exact clean source commit recorded in the manifest');
  add('manifest-source-tree', 'manifest.source_tree', String(manifest.source_tree), headTree || 'HEAD tree', manifest.source_tree === headTree && Boolean(headTree), 'record and build from the matching source tree; do not recycle packages from another tree');
  const approvals = manifest.approvals || {};
  const approvalOk = ['review', 'qa', 'owner'].every((role) => typeof approvals[role] === 'string' && approvals[role].trim().length > 0);
  add('manifest-approvals', 'manifest.approvals', approvalOk ? 'review/qa/owner present' : 'missing role', 'independent review, QA and owner approval summary present and bound to final artifacts', approvalOk, 'record all three approval summaries after reviewing the final packaged artifacts; external authority remains unverified here');
  if (declaration) {
    const ownerMatches = typeof approvals.owner === 'string' && approvals.owner === declaration.approver;
    add('manifest-approval-binding', 'declaration.approver', String(declaration.approver), `manifest.approvals.owner ${String(approvals.owner)}`, ownerMatches, 'bind the declaration approver to the final release owner approval');
  }
  const packages = Array.isArray(manifest.packages) ? manifest.packages : [];
  add('manifest-packages', 'manifest.packages', String(packages.length), 'at least one platform package', packages.length > 0, 'register every platform/arch package with path, size and SHA-256');
  const seenKeys = new Set();
  for (const [index, pkg] of packages.entries()) {
    const label = `${pkg.platform || '?'}/${pkg.arch || '?'}`;
    const key = `${pkg.version || '?'}|${pkg.platform || '?'}|${pkg.arch || '?'}`;
    const duplicate = seenKeys.has(key);
    seenKeys.add(key);
    const validKey = ['platform', 'arch'].every((field) => typeof pkg[field] === 'string' && pkg[field].trim().length > 0);
    const versionOk = pkg.version === version;
    add(`package-${index}:${label}:version`, 'package.version', String(pkg.version), version, versionOk && validKey, 'package contents and manifest must carry the same product version; rebuild the mismatched platform package');
    add(`package-${index}:${label}:duplicate-key`, '(version, platform, arch)', duplicate ? 'duplicate key' : key, 'unique key per platform package', !duplicate, 'register exactly one package per (version, platform, arch); do not overwrite or add duplicate artifacts');
    if (!pkg.path || typeof pkg.path !== 'string') {
      add(`package-${index}:${label}:path`, 'package.path', 'missing', 'existing regular package file', false, 'record the packaged artifact path and digest from the actual built package');
      continue;
    }
    const packagePath = path.resolve(path.dirname(options.manifest), pkg.path);
    if (!fs.existsSync(packagePath) || !fs.statSync(packagePath).isFile()) {
      add(`package-${index}:${label}:path`, 'package.path', packagePath, 'existing regular package file', false, 'point manifest.path to the actual packaged artifact');
      continue;
    }
    const stat = fs.statSync(packagePath);
    const actualHash = sha256File(packagePath);
    add(`package-${index}:${label}:size`, 'actual file size', String(stat.size), String(pkg.size), stat.size === pkg.size, 'regenerate the manifest from the artifact instead of editing size fields');
    add(`package-${index}:${label}:sha256`, 'actual file SHA-256', actualHash, String(pkg.sha256), actualHash === pkg.sha256, 'do not replace or reuse an artifact; rebuild and record the actual digest');
  }
  if (options.released) {
    const releasedParsed = readJson(options.released, 'released-packages');
    if (!releasedParsed.ok) {
      add('duplicate-release', 'released ledger invalid', releasedParsed.error, 'valid released package/tag fixture', false, 'provide the trusted released package ledger');
    } else {
      const released = releasedParsed.value;
      const existingPackages = Array.isArray(released) ? released : (Array.isArray(released.packages) ? released.packages : []);
      const existingTags = Array.isArray(released.tags) ? released.tags : [];
      const sameVersion = existingPackages.filter((entry) => entry && entry.version === version);
      const sameTag = existingTags.includes(options.tag);
      const duplicate = sameVersion.length > 0 || sameTag;
      add(
        'duplicate-release',
        'released versions/tags',
        duplicate ? `already released version/tag for ${version}/${options.tag}` : 'no matching released version/tag',
        'new version and tag not present in released ledger',
        !duplicate,
        'never overwrite or reuse a released version/tag; prepare a new authorized release group and version',
      );
    }
  }
  return manifest;
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`check-versions: ${error.message}\n${usage()}`);
    return 2;
  }
  if (options.help) {
    process.stdout.write(usage());
    return 0;
  }

  const checks = [];
  const add = (object, baseline, actual, expected, ok, fix) => {
    checks.push({ object, baseline, actual, expected, ok: Boolean(ok), fix: ok ? '' : fix });
  };

  if (!fs.existsSync(path.join(options.root, 'Cargo.toml'))) {
    add('workspace', options.root, 'Cargo.toml not found', 'Cargo workspace root', false, 'run from the workspace root or pass --root');
    return finish(options, checks);
  }

  const metadata = readCargoMetadata(options.root);
  let productVersion = null;
  if (!metadata.ok) {
    add('workspace-metadata', 'cargo metadata --locked', metadata.error, 'valid locked workspace metadata', false, 'fix Cargo workspace/lockfile consistency before checking versions');
  } else {
    const memberIds = new Set(metadata.metadata.workspace_members || []);
    const members = (metadata.metadata.packages || []).filter((pkg) => memberIds.has(pkg.id));
    const uniqueVersions = [...new Set(members.map((pkg) => pkg.version))];
    productVersion = uniqueVersions.length === 1 ? uniqueVersions[0] : null;
    add(
      'workspace-version',
      'root Cargo [workspace.package] resolved through cargo metadata',
      uniqueVersions.length === 1 ? uniqueVersions[0] : `mixed: ${members.map((pkg) => `${pkg.name}@${pkg.version}`).join(', ')}`,
      'one shared version for every workspace member',
      uniqueVersions.length === 1 && members.length > 0,
      'inherit version.workspace = true from root [workspace.package] in every member crate and keep Cargo.lock locked',
    );
    const nonInheriting = members.filter((pkg) => !memberInheritsVersion(pkg.manifest_path));
    add(
      'member-version-inheritance',
      `${members.length} member manifests`,
      nonInheriting.length === 0 ? 'all inherit version.workspace = true' : nonInheriting.map((pkg) => pkg.name).join(', '),
      'every member uses version.workspace = true with no explicit package version',
      members.length > 0 && nonInheriting.length === 0,
      'replace per-crate package versions with version.workspace = true; only the root workspace declaration is authoritative',
    );
  }

  const head = gitResolve(options.root, 'HEAD');
  const shaFull = head.ok && isCommitHex(head.value) ? head.value : null;
  if (!head.ok || !shaFull) {
    add(
      'git-source-commit',
      'git rev-parse --verify HEAD',
      head.error || head.value || 'unavailable',
      'readable Git HEAD with 40 lowercase hex commit',
      false,
      'run the checker inside a readable Git worktree; failed Git state queries must not be treated as clean or versionless',
    );
  }
  const sha12 = shaFull ? shaFull.slice(0, 12) : null;
  const status = git(options.root, ['status', '--porcelain', '--untracked-files=normal']);
  if (!status.ok) {
    add(
      'git-worktree-status',
      'git status --porcelain',
      status.stderr.trim() || status.error || `exit ${status.status}`,
      'successful Git worktree status query',
      false,
      'repair Git worktree access; a failed status query must not be treated as clean source',
    );
  }
  const dirty = status.ok ? status.stdout.trim().length > 0 : true;
  const gitInfo = { sha: sha12, shaFull, dirty };

  let expectedDisplay = null;
  if (productVersion) {
    expectedDisplay = detectChannelDisplay(productVersion, options.mode, sha12, dirty);
    if (['candidate', 'tag'].includes(options.mode)) {
      if (dirty || !gitInfo.shaFull) {
        add('clean-source', 'git work tree', dirty ? 'dirty' : 'no commit', 'clean Git source with known commit', false, 'commit or discard all changes and build candidate/formal artifacts only from clean source');
      }
      checkChannelAndTag(add, options, productVersion, gitInfo);
    } else {
      checkChannelAndTag(add, options, productVersion, gitInfo);
    }
    checkBinaryOutput(add, 'nexcab-version', 'nexcab', options.binNexcab, options.root, expectedDisplay);
    checkBinaryOutput(add, 'nexcabd-version', 'nexcabd', options.binNexcabd, options.root, expectedDisplay);
  }

  const needsBaselineOrFrozen = ['pr', 'candidate', 'tag'].includes(options.mode);
  const declarationRequired = ['pr', 'candidate', 'tag'].includes(options.mode);
  const declaration = checkDeclaration(add, options, declarationRequired);
  let frozenResult = { ok: true, frozen: null };
  if (options.frozen) {
    frozenResult = checkFrozen(add, options.root, options.frozen, declaration);
  }
  if (needsBaselineOrFrozen && !options.baseline && !options.frozen) {
    add('trusted-baseline', 'none', 'missing baseline and frozen manifest', 'trusted merge base/latest release or trusted frozen baseline manifest', false, 'pass --baseline <trusted-rev> or --frozen <trusted-manifest>; missing history or baseline blocks PR/release checks');
  }
  if (options.baseline) {
    checkBaselineDrift(add, options.root, options, frozenResult.frozen, declaration);
  } else if (frozenResult.frozen) {
    // Bind frozen-only checks to the manifest's verified baseline and include
    // all tracked changes plus untracked files, not untracked files alone.
    checkBaselineDrift(
      add,
      options.root,
      { ...options, baseline: frozenResult.frozen.baselineCommit },
      frozenResult.frozen,
      declaration,
    );
  }
  const manifest = checkManifest(add, options, productVersion, gitInfo, declaration);
  if (manifest && declaration) {
    // checkManifest already bound the declaration approver when a manifest exists.
  }

  if (options.checkCi || ['dev', 'pr'].includes(options.mode)) {
    checkCiAssertions(add, options.root, expectedDisplay || '');
  }

  return finish(options, checks);
}

function finish(options, checks) {
  const failed = checks.filter((check) => !check.ok);
  const result = {
    mode: options.mode,
    ok: failed.length === 0,
    checks,
    external_checks: [
      'protected branch and tag protection policy',
      'approver identity and authority',
      'release credentials and ledger storage',
      'public activation completion point',
    ],
  };
  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    for (const check of checks) {
      const mark = check.ok ? 'PASS' : 'FAIL';
      process.stdout.write(`${mark} ${check.object}: baseline=${check.baseline}; actual=${check.actual}; expected=${check.expected}\n`);
      if (!check.ok && check.fix) {
        process.stdout.write(`  fix: ${check.fix}\n`);
      }
    }
    process.stdout.write(`${failed.length === 0 ? 'OK' : 'FAILED'}: ${checks.filter((check) => check.ok).length} passed, ${failed.length} failed (${options.mode})\n`);
    process.stdout.write('External controls not verified by this script: protected branches/tags, approver authority, release credentials/ledger, public activation completion.\n');
  }
  return failed.length === 0 ? 0 : 1;
}

process.exitCode = main();
