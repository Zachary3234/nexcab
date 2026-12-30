"use strict";

// Check one Linux dev snapshot without claiming native acceptance.
const path = require("node:path");

const {
  cargoVersion, digest, inspect, parseCli, pinned, readRootLock, requireCheck,
  snapshot, withTemporaryDirectory,
} = require("./rehearse.js");

async function preflight(archive, sha256) {
  const version = cargoVersion();
  const lock = digest(readRootLock());
  const name = path.basename(archive);
  requireCheck(name === `nexcab-${version}-linux-x86_64.tar.gz`, "Linux package name");
  const pkg = await withTemporaryDirectory("nexcab-preflight-", (directory) => {
    const file = snapshot(directory, name, pinned(archive, sha256), sha256);
    return inspect(file, "linux", { channel: "dev", version }, sha256, lock, null);
  });
  return {
    linux_preflight: true, offline_checks: false, release_authorized: false,
    native_versions_checked: false, package: pkg,
  };
}

async function main() {
  let args;
  try {
    const parsed = parseCli(process.argv.slice(2), { positionals: 2 });
    if (parsed.values.help) {
      console.log("Usage: node scripts/release/preflight.js ARCHIVE SHA256");
      return;
    }
    ({ positionals: args } = parsed);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }
  try {
    console.log(JSON.stringify(await preflight(...args)));
  } catch (error) {
    console.log(JSON.stringify({
      linux_preflight: false, offline_checks: false, release_authorized: false, error: error.message,
    }));
    process.exitCode = 1;
  }
}

if (require.main === module) main();

module.exports = { preflight };
