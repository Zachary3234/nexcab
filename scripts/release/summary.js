"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { isDeepStrictEqual: equal, parseArgs } = require("node:util");
const { inspectBinary } = require("../build/inspect.js");
const {
  PLATFORMS, cargoVersion, digest, objectId, readRootLock, requireCheck, sameKeys,
  verifyInventory, withTemporaryDirectory,
} = require("./rehearse.js");

const TARGETS = { linux: "x86_64-unknown-linux-musl", windows: "x86_64-pc-windows-msvc" };
const TOOLCHAIN_VERSIONS = { linux: "1.100.1", windows: "1.100.0" };
const BINARIES = ["nexcab", "nexcabd"];
const REQUIRED = ["channel", "version", "commit", "tree", "linux", "windows", "out"];
const REBUILDS = ["linux-rebuild", "windows-rebuild"];
const PROOFS = ["linux-rebuild-proof", "windows-rebuild-proof", "rebuild-run"];
const DIGEST = /^[a-f0-9]{64}$/;

function workflowRebuilds(values) {
  requireCheck(values.channel === "release" && !REBUILDS.some((name) => Object.hasOwn(values, name)),
    "workflow rebuild proofs require a release with no local rebuild directories");
  requireCheck(PROOFS.every((name) => values[name]), "both workflow rebuild proofs and their run are required");
  const run = /^([1-9][0-9]*):([1-9][0-9]*)$/.exec(values["rebuild-run"]);
  requireCheck(run?.[0] === values["rebuild-run"], "invalid rebuild workflow run");
  const [, workflow_run_id, workflow_run_attempt] = run;
  return Object.fromEntries(Object.keys(PLATFORMS).map((platform) => {
    const value = values[platform + "-rebuild-proof"];
    const proof = /^([a-f0-9]{64}):([1-9][0-9]*)$/.exec(value);
    requireCheck(proof?.[0] === value && Number.isSafeInteger(Number(proof[2])),
      platform + " invalid workflow rebuild proof");
    return [platform, {
      bytes: Number(proof[2]), sha256: proof[1], identical: true, workflow_run_id, workflow_run_attempt,
    }];
  }));
}

function parseOptions(args) {
  const { values, tokens } = parseArgs({ args, tokens: true, options: {
    ...Object.fromEntries([...REQUIRED, ...REBUILDS, ...PROOFS, "inputs-sha256"].map((key) => [key, { type: "string" }])),
    help: { type: "boolean", short: "h" },
  } });
  const names = tokens.filter(({ kind }) => kind === "option").map(({ name }) => name);
  requireCheck(new Set(names).size === names.length, "duplicate option");
  if (values.help) return values;
  for (const name of REQUIRED) requireCheck(values[name], `missing --${name}`);
  const { channel, version, commit, tree } = values;
  requireCheck(["dev", "candidate", "release"].includes(channel), "unknown channel");
  requireCheck(objectId(commit) && objectId(tree), "expected 40 lowercase hex digits for commit and tree");
  const core = "(?:0|[1-9][0-9]*)";
  const stable = `${core}\\.${core}\\.${core}`;
  const rc = "-rc\\.[1-9][0-9]*";
  const suffix = { dev: `(?:${rc})?`, candidate: rc, release: "" }[channel];
  requireCheck(version === version.trim() && new RegExp(`^${stable}${suffix}$`).test(version),
    "version does not match channel");
  if (PROOFS.some((name) => Object.hasOwn(values, name))) {
    values.workflowRebuilds = workflowRebuilds(values);
    const inputs = values["inputs-sha256"];
    requireCheck(inputs?.length === 64 && DIGEST.test(inputs), "missing or invalid frozen input digest");
  } else if (channel === "release" || REBUILDS.some((name) => Object.hasOwn(values, name))) {
    requireCheck(REBUILDS.every((name) => values[name]), "both rebuild directories are required");
  }
  requireCheck(!Object.hasOwn(values, "inputs-sha256") || values.workflowRebuilds,
    "a frozen input digest requires workflow rebuild proofs");
  return values;
}

function readInput(file, seen) {
  const stat = fs.lstatSync(file, { bigint: true });
  requireCheck(stat.isFile(), `expected a regular file: ${file}`);
  const identity = `${stat.dev}:${stat.ino}`;
  requireCheck(stat.ino === 0n || !seen.has(identity), `reused input file: ${file}`);
  seen.add(identity);
  return fs.readFileSync(file);
}

function checkSource(source, platform, expected) {
  const { channel, version, commit, tree, lock } = expected;
  const { git, build, toolchain, binaries } = source;
  requireCheck(git?.head === commit && git.tree === tree && typeof git.dirty === "boolean"
    && (!git.dirty || channel === "dev"), `${platform} source Git mismatch`);
  requireCheck(source.lock_sha256 === lock, `${platform} Cargo.lock mismatch`);
  requireCheck(typeof source.inputs_sha256 === "string" && source.inputs_sha256.length === 64
    && DIGEST.test(source.inputs_sha256), `${platform} invalid source input digest`);
  requireCheck(!expected.inputs || source.inputs_sha256 === expected.inputs,
    platform + " frozen checkout input digest mismatch");
  const target = TARGETS[platform];
  const cross = build?.cross;
  requireCheck(build?.binary_source === "build" && build.target === target && typeof cross === "boolean"
    && !Object.hasOwn(build, "crt")
    && (!cross || (platform === "windows" && channel === "dev")), `${platform} invalid build source or target`);
  const args = `cargo ${cross ? "xwin " : ""}build --locked --bins --target ${target} --release`;
  requireCheck([args, `${args} --offline`].some((prefix) =>
    build.args === `${prefix} --message-format=json-render-diagnostics`), `${platform} invalid build arguments`);
  for (const tool of ["rustc", "cargo"]) {
    const line = toolchain?.[tool];
    requireCheck(typeof line === "string" && /^[ -~]+$/.test(line) && line === line.trim()
      && equal(line.split(" ", 2), [tool, TOOLCHAIN_VERSIONS[platform]]), `${platform} unexpected ${tool} version`);
  }
  const display = channel === "dev" ? `${version}+dev.${commit.slice(0, 12)}${git.dirty ? ".dirty" : ""}` : version;
  const versions = Object.fromEntries(BINARIES.map((name) => [name, cross ? null : `${name} ${display}`]));
  requireCheck(equal(binaries, versions), `${platform} invalid or missing binary version readback`);
  return {
    target, toolchain: { rustc: toolchain.rustc, cargo: toolchain.cargo }, build_args: build.args,
    cross, native_versions: versions, version_read_back: !cross,
  };
}

async function readPackage(platform, directory, temporary, expected, seen) {
  directory = path.resolve(directory);
  requireCheck(fs.lstatSync(directory, { throwIfNoEntry: false })?.isDirectory(), `missing input directory: ${directory}`);
  requireCheck(fs.realpathSync(directory) !== expected.outputParent, "output must be outside the input directories");
  const name = `nexcab-${expected.version}-${platform}-x86_64.${PLATFORMS[platform]}`;
  const sidecarName = `${name}.sha256`;
  requireCheck(sameKeys(fs.readdirSync(directory), [name, sidecarName]),
    `${platform} input must contain exactly ${name} and ${sidecarName}`);
  const archive = readInput(path.join(directory, name), seen);
  const sidecar = readInput(path.join(directory, sidecarName), seen);
  const sha256 = digest(archive);
  requireCheck(sidecar.equals(Buffer.from(`${sha256}  ${name}\n`)), `${platform} SHA-256 sidecar mismatch`);
  const snapshot = path.join(temporary, name);
  fs.writeFileSync(snapshot, archive);
  fs.writeFileSync(`${snapshot}.sha256`, sidecar);
  let source;
  const manifest = await verifyInventory(snapshot, platform, (files, metadata) => {
    requireCheck(metadata.channel === expected.channel && metadata.version === expected.version,
      `${platform} package channel or version mismatch`);
    requireCheck(metadata.source, `${platform} missing package source`);
    source = checkSource(metadata.source, platform, expected);
    const windows = platform === "windows";
    const inspections = {};
    for (const binary of BINARIES) {
      const name = windows ? `${binary}.exe` : binary;
      const file = path.join(temporary, name);
      fs.writeFileSync(file, files.get(`bin/${name}`), { mode: 0o600 });
      // Select LLVM for PE inspection regardless of the original build mode.
      inspections[name] = inspectBinary(file, { platform, target: source.target, cross: windows, staticLinux: !windows });
    }
    if (source.cross) return { target: source.target, cross: true, inspections };
  });
  const record = {
    platform, arch: "x86_64", version: expected.version, path: name, bytes: archive.length, sha256,
    sidecar: { path: sidecarName, bytes: sidecar.length, sha256: digest(sidecar) }, ...source, rebuild: null,
  };
  return { archive, sidecar, record, git: manifest.source.git, inputs: manifest.source.inputs_sha256 };
}

async function summarize(options) {
  const { channel, version, commit, tree } = options;
  const out = path.resolve(options.out);
  requireCheck(version === cargoVersion(), "requested version differs from the workspace version");
  requireCheck(!fs.lstatSync(out, { throwIfNoEntry: false }), "output directory already exists");
  const lock = digest(readRootLock());
  const expected = {
    channel, version, commit, tree, lock, inputs: options["inputs-sha256"],
    outputParent: fs.realpathSync(path.dirname(out)),
  };
  const packages = await withTemporaryDirectory("nexcab-summary-", async (temporary) => {
    const seen = new Set();
    const results = [];
    for (const platform of Object.keys(PLATFORMS).sort()) {
      const original = await readPackage(platform, options[platform], temporary, expected, seen);
      if (options[`${platform}-rebuild`]) {
        const rebuild = await readPackage(platform, options[`${platform}-rebuild`], temporary, expected, seen);
        requireCheck(original.archive.equals(rebuild.archive), `${platform} rebuild bytes differ`);
        original.record.rebuild = { bytes: rebuild.record.bytes, sha256: rebuild.record.sha256, identical: true };
      } else if (options.workflowRebuilds) {
        const proof = options.workflowRebuilds[platform];
        requireCheck(proof.sha256 === original.record.sha256 && proof.bytes === original.record.bytes,
          platform + " workflow rebuild proof does not match original bytes");
        original.record.rebuild = proof;
      }
      results.push(original);
    }
    return results;
  });
  const [linux, windows] = packages;
  requireCheck(equal(linux.git, windows.git) && linux.inputs === windows.inputs, "mixed package sources");
  const summary = {
    channel, version, source_commit: commit, source_tree: tree, dirty: linux.git.dirty,
    inputs_sha256: linux.inputs, lock_sha256: lock, release_authorized: false,
    packages: packages.map(({ record }) => record),
  };
  const files = packages.flatMap(({ record, archive, sidecar }) => [[record.path, archive], [record.sidecar.path, sidecar]]);
  const sums = summary.packages.map(({ sha256, path: name }) => `${sha256}  ${name}\n`).join("");
  files.push(["SHA256SUMS", sums], ["summary.json", `${JSON.stringify(summary, null, 2)}\n`]);
  fs.mkdirSync(out, { mode: 0o700 });
  const written = [];
  try {
    for (const [name, data] of files) {
      const file = path.join(out, name);
      const fd = fs.openSync(file, "wx");
      written.push(file);
      try {
        fs.writeFileSync(fd, data);
      } finally {
        fs.closeSync(fd);
      }
    }
  } catch (error) {
    for (const file of written) fs.rmSync(file, { force: true });
    fs.rmdirSync(out);
    throw error;
  }
}

async function main() {
  let options;
  try {
    options = parseOptions(process.argv.slice(2));
    if (options.help) {
      console.log("Usage: node scripts/release/summary.js --channel dev|candidate|release --version VERSION"
        + " --commit COMMIT --tree TREE --linux DIR --windows DIR --out DIR"
        + "\nRebuild evidence: --linux-rebuild DIR --windows-rebuild DIR"
        + " or --linux-rebuild-proof SHA256:BYTES --windows-rebuild-proof SHA256:BYTES --rebuild-run ID:ATTEMPT --inputs-sha256 SHA256");
      return;
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }
  try {
    await summarize(options);
    console.log(`Wrote package summary to ${path.resolve(options.out)}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

if (require.main === module) main();
