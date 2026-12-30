#!/usr/bin/env node
'use strict';
// Prepare the pinned upstream russh with the project's local patch.
//
// Download or reuse the cached
// russh-0.66.2.crate, verify its SHA256, extract it into a staging directory
// after rejecting unsafe member names, apply patches/russh-0.66.2.patch with
// git, record a tree-hash manifest, and atomically swap it into
// target/russh-patched/russh-0.66.2. A prepare.lock directory guards against
// concurrent preparation, and a manifest cache short-circuits re-extraction.
//
// tar handling delegates to the system tar (a mature tool); the archive is
// SHA256-verified before extraction and treeHashes() additionally rejects
// symlinks in the prepared tree.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { isDeepStrictEqual, parseArgs } = require('node:util');

const ROOT = path.resolve(__dirname, '../..');
const VERSION = 'russh-0.66.2';
const VERSION_CRATE = VERSION + '.crate';
const PATCH_NAME = VERSION + '.patch';
const URL = 'https://static.crates.io/crates/russh/russh-0.66.2.crate';
const SHA256 = '25af06e8bdcf60aef54e1aae1f26aa586eabdd7692c5167e15f7d5906c9963ec';

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

// Recursively hash a directory tree into { relative posix path: sha256 }.
// Reject symlinks and non-file/dir entries.
function treeHashes(directory) {
  const hashes = [];
  const walk = (dir, prefix) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = prefix ? prefix + '/' + entry.name : entry.name;
      if (entry.isSymbolicLink()) {
        throw new Error('unsupported cached entry: ' + full);
      }
      if (entry.isDirectory()) {
        walk(full, rel);
      } else if (entry.isFile()) {
        hashes.push([rel, sha256(fs.readFileSync(full))]);
      } else {
        throw new Error('unsupported cached entry: ' + full);
      }
    }
  };
  walk(directory, '');
  return Object.fromEntries(hashes);
}

// Reject absolute paths, empty paths, a
// first component other than VERSION, '..', backslashes and colons.
function validateMemberName(name) {
  const absolute = name.startsWith('/');
  const parts = name.split('/').filter((part) => part !== '' && part !== '.');
  const unsafe =
    absolute ||
    parts.length === 0 ||
    parts[0] !== VERSION ||
    parts.includes('..') ||
    name.includes('\\') ||
    name.includes(':');
  if (unsafe) {
    throw new Error('unsafe archive member: ' + name);
  }
}

function defaultGitApply(sourceDir, patchPath) {
  execFileSync('git', ['apply', '--whitespace=nowarn', path.resolve(patchPath)], {
    cwd: sourceDir,
    stdio: 'inherit',
  });
}

async function downloadArchive(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!response.ok) {
    throw new Error('download failed: HTTP ' + response.status);
  }
  return Buffer.from(await response.arrayBuffer());
}

// Recursively sort object keys so the manifest is deterministic.
function sortedJsonValue(value) {
  if (Array.isArray(value)) {
    return value.map(sortedJsonValue);
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortedJsonValue(value[key])]));
  }
  return value;
}

async function prepareLocked(root, options) {
  const offline = options.offline === true;
  const expectedSha256 = options.expectedSha256 || SHA256;
  const gitApply = options.gitApply || defaultGitApply;

  const target = path.join(root, 'target', 'russh-patched');
  const patch = path.join(root, 'patches', PATCH_NAME);
  if (!fs.existsSync(patch) || !fs.statSync(patch).isFile()) {
    throw new Error('missing patch: ' + patch);
  }
  fs.mkdirSync(target, { recursive: true });

  const archive = path.join(target, VERSION_CRATE);
  if (!fs.existsSync(archive)) {
    if (offline) {
      throw new Error('offline archive missing: ' + archive);
    }
    let data;
    try {
      data = await downloadArchive(URL);
    } catch (err) {
      throw new Error('download failed: ' + (err && err.message ? err.message : err));
    }
    if (sha256(data) !== expectedSha256) {
      throw new Error('downloaded archive checksum mismatch');
    }
    fs.writeFileSync(archive, data);
  }

  const data = fs.readFileSync(archive);
  if (sha256(data) !== expectedSha256) {
    throw new Error('archive checksum mismatch: ' + archive);
  }

  const destination = path.join(target, VERSION);
  const manifest = path.join(target, VERSION + '.json');
  const patchHash = sha256(fs.readFileSync(patch));

  // Cache hit: skip re-extraction when the manifest matches the pinned archive,
  // the current patch and the prepared tree.
  try {
    const cached = JSON.parse(fs.readFileSync(manifest, 'utf8'));
    if (
      cached &&
      cached.archive === expectedSha256 &&
      cached.patch === patchHash &&
      fs.existsSync(destination) &&
      fs.statSync(destination).isDirectory() &&
      !fs.lstatSync(destination).isSymbolicLink() &&
      isDeepStrictEqual(cached.files, treeHashes(destination))
    ) {
      return;
    }
  } catch (err) {
    // Missing or malformed manifest, or an unsafe cached tree: rebuild.
  }

  const stage = fs.mkdtempSync(path.join(target, 'prepare-'));
  try {
    // Validate every member name from the tar listing before extracting.
    const listing = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8' });
    for (const name of listing.split('\n')) {
      if (name.length > 0) {
        validateMemberName(name);
      }
    }
    // Both GNU tar and Windows bsdtar prefix verbose entries with their type.
    // Reject links and special files before extracting anything.
    const verbose = execFileSync('tar', ['-tvzf', archive], { encoding: 'utf8' });
    const names = listing.split('\n').filter(Boolean);
    const entries = verbose.split('\n').filter(Boolean);
    if (entries.length !== names.length || entries.some((entry) => !['-', 'd'].includes(entry[0]))) {
      throw new Error('unsafe archive member type');
    }
    execFileSync('tar', ['-xzf', archive], { cwd: stage });

    const source = path.join(stage, VERSION);
    const cargoToml = path.join(source, 'Cargo.toml');
    if (!fs.existsSync(cargoToml) || !fs.statSync(cargoToml).isFile()) {
      throw new Error('archive is missing Cargo.toml');
    }
    await gitApply(source, patch);

    const metadata = {
      archive: expectedSha256,
      patch: patchHash,
      files: treeHashes(source),
    };

    const backup = path.join(stage, 'previous');
    if (fs.existsSync(destination)) {
      fs.renameSync(destination, backup);
    }
    try {
      fs.renameSync(source, destination);
    } catch (err) {
      if (fs.existsSync(backup)) {
        fs.renameSync(backup, destination);
      }
      throw err;
    }

    const tempManifest = path.join(stage, 'manifest.json');
    fs.writeFileSync(tempManifest, JSON.stringify(sortedJsonValue(metadata)));
    fs.renameSync(tempManifest, manifest);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }

  // The lock directory is removed by prepare() after this returns.
}

async function prepare(root, options) {
  options = options || {};
  const target = path.join(root, 'target', 'russh-patched');
  fs.mkdirSync(target, { recursive: true });
  const lock = path.join(target, 'prepare.lock');
  try {
    fs.mkdirSync(lock);
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      throw new Error(
        'preparation lock exists: ' + lock + '; verify its owner before removing it'
      );
    }
    throw err;
  }
  try {
    await prepareLocked(root, options);
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
}

async function main() {
  const usage = 'Usage: node scripts/build/prepare-russh.js [--offline]';
  let values;
  try {
    ({ values } = parseArgs({
      options: { offline: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
    }));
  } catch (error) {
    console.error(error.message + '\n' + usage);
    return 2;
  }
  if (values.help) {
    console.log(usage + '\n  --offline  Require a local archive and never download it.');
    return 0;
  }
  try {
    await prepare(ROOT, { offline: values.offline });
  } catch (err) {
    const detail = err && err.message ? err.message : String(err);
    process.stderr.write('prepare-russh: ' + detail + '\n');
    return 1;
  }
  return 0;
}

module.exports = {
  prepare: prepare,
  treeHashes: treeHashes,
  validateMemberName: validateMemberName,
  VERSION: VERSION,
  URL: URL,
  SHA256: SHA256,
};

if (require.main === module) {
  main().then(function (code) {
    process.exitCode = code;
  });
}
