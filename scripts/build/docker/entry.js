"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { parseArgs } = require("node:util");

function dropPrivileges(check, writableCache) {
  if (process.getuid() !== 0) return;
  const source = fs.statSync(".");
  const uid = Number(process.env.NEXCAB_UID || source.uid);
  const gid = Number(process.env.NEXCAB_GID || source.gid);
  if (![uid, gid].every(id => Number.isInteger(id) && id >= 0 && id < 0xffffffff)) {
    throw new Error("Invalid NEXCAB_UID or NEXCAB_GID");
  }
  // Docker may create missing bind sources as root. Never recurse into existing output.
  if (uid && !check) {
    for (const dir of ["target", "/dist", ...(writableCache ? [writableCache] : [])]) {
      const status = fs.lstatSync(dir);
      if (status.isDirectory() && !status.uid && !fs.readdirSync(dir).length) {
        fs.chownSync(dir, uid, gid);
      }
    }
  }
  process.setgroups([]);
  process.setgid(gid);
  process.setuid(uid);
}

function configureGit(env, common) {
  if (!fs.lstatSync(".git", { throwIfNoEntry: false })?.isFile()) return;
  if (env.NEXCAB_RELEASE_CHANNEL !== "dev") {
    throw new Error("Use a full standalone Git checkout for candidate or release builds");
  }
  const match = /^gitdir: .*[/\\]worktrees[/\\]([^/\\\r\n]+)$/.exec(fs.readFileSync(".git", "utf8").trim());
  const gitDir = match && path.join(common, "worktrees", match[1]);
  if (!gitDir || !fs.existsSync(path.join(gitDir, "commondir"))) {
    throw new Error("For a linked worktree set NEXCAB_GIT_COMMON_DIR to git rev-parse --path-format=absolute --git-common-dir");
  }
  env.GIT_DIR = gitDir;
  env.GIT_WORK_TREE = process.cwd();
}

function run(file, args, env, cwd = process.cwd()) {
  const result = spawnSync(file, args, { cwd, env, stdio: "inherit" });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

const ACCEPT = "accept-microsoft-license";
const SDK_HINT = "Set NEXCAB_XWIN_CACHE to an authorized x64 cache or, if licensed, run windows-xwin --accept-microsoft-license once. See the build guide for Microsoft terms.";

function checkSdk(cache) {
  dropPrivileges(true);
  return require(path.resolve("scripts/build/build.js")).hasXwinCache(cache);
}

function prepareSdk(cache, env, hasXwinCache) {
  const destination = path.join(cache, "xwin");
  const existing = () => {
    if (!fs.lstatSync(destination, { throwIfNoEntry: false })) return false;
    if (hasXwinCache(cache)) return true;
    throw new Error("Invalid managed SDK cache. Choose a fresh Compose project or supply NEXCAB_XWIN_CACHE.");
  };
  if (existing()) return 0;
  // Only a complete, checked tree becomes visible. A failed job owns just its staging directory.
  const stage = fs.mkdtempSync(path.join(cache, ".prepare-"));
  try {
    console.log("Preparing the Microsoft Windows SDK 10.0.26100 and VC 14.44 CRT for x86_64.");
    const status = run("cargo", [
      "xwin", "cache", "xwin", "--xwin-version", "17",
      "--xwin-sdk-version", "10.0.26100", "--xwin-crt-version", "14.44.17.14",
    ], { ...env, XWIN_CACHE_DIR: stage });
    if (status) return status;
    if (!hasXwinCache(stage)) throw new Error("The fetched Windows SDK or CRT is incomplete or has an unexpected version");
    if (existing()) return 0;
    fs.chmodSync(path.join(stage, "xwin"), 0o700);
    try {
      fs.renameSync(path.join(stage, "xwin"), destination);
    } catch (error) {
      if (!["EEXIST", "ENOTEMPTY"].includes(error.code) || !hasXwinCache(cache)) throw error;
    }
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
  return 0;
}

function main(service, args, common = "/git-common", sdk = "/sdk", tmp = "/tmp", managed = "/xwin-cache") {
  const xwin = service === "windows-xwin";
  const cross = xwin || service === "windows-gnu";
  const external = process.env.NEXCAB_XWIN_EXTERNAL === "1";
  let options;
  try {
    const flag = { type: "boolean" };
    ({ values: options } = parseArgs({ args, options: {
      crt: { type: "string" }, debug: flag, package: flag, offline: flag, check: flag, [ACCEPT]: flag,
      out: { type: "string" }, verify: { type: "string" },
    } }));
    if (options.debug && options.package) throw new Error("--debug conflicts with --package");
    if (options.out !== undefined && (!options.package || !options.out)) throw new Error("--out requires --package and a path");
    if (!cross && service !== "linux-musl") throw new Error("Unknown container build service");
    if (options.verify !== undefined && (cross || options.debug || options.package || options.check ||
        !["default", "rust", "full"].includes(options.verify))) {
      throw new Error("--verify default|rust|full requires the Linux verification service");
    }
    if (options.crt !== undefined && (!xwin || !["dynamic", "static"].includes(options.crt))) {
      throw new Error("--crt static|dynamic requires the windows-xwin service");
    }
    if (options[ACCEPT] && (!xwin || external || options.check || options.offline || process.env.NEXCAB_NETWORK_MODE === "none")) {
      throw new Error("--accept-microsoft-license requires an online windows-xwin build without NEXCAB_XWIN_CACHE");
    }
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  const target = xwin ? "x86_64-pc-windows-msvc" :
    cross ? "x86_64-pc-windows-gnu" : "x86_64-unknown-linux-musl";
  const output = path.resolve("target/container", service);
  const env = { ...process.env, HOME: tmp, CARGO_TARGET_DIR: output, CARGO_HOME: path.join(output, "cargo") };
  if (cross && env.NEXCAB_RELEASE_CHANNEL !== "dev") throw new Error("Windows cross-builds require the dev channel");
  if (options.verify && env.NEXCAB_RELEASE_CHANNEL !== "dev") throw new Error("Docker verification requires the dev channel");
  dropPrivileges(options.check, options[ACCEPT] && managed);
  configureGit(env, common);

  if (xwin) {
    const { hasXwinCache } = require(path.resolve("scripts/build/build.js"));
    const cache = external ? sdk : managed;
    // cargo-xwin defaults to both x64 and ARM64. A missing second architecture
    // would trigger an implicit fetch even when Cargo itself runs offline.
    env.XWIN_ARCH = "x86_64";
    env.XWIN_VARIANT = "desktop";
    if (!hasXwinCache(cache) && options[ACCEPT]) {
      const status = prepareSdk(cache, env, hasXwinCache);
      if (status) return status;
    }
    if (!hasXwinCache(cache)) {
      console.error(external ? "NEXCAB_XWIN_CACHE must contain the x64 SDK 10.0.26100 and VC 14.44 CRT, including xwin/DONE" : SDK_HINT);
      return 3;
    }
    env.XWIN_CACHE_DIR = options.check ? cache : path.join(tmp, "xwin-cache");
    if (!options.check) {
      // Wrappers at the cache root may refer to tools on a different host.
      fs.cpSync(path.join(cache, "xwin"), path.join(env.XWIN_CACHE_DIR, "xwin"), {
        recursive: true, verbatimSymlinks: true,
      });
      if (!hasXwinCache(env.XWIN_CACHE_DIR)) throw new Error("The private SDK copy is incomplete");
    }
  }

  if ((options.package && !options.check) || ["default", "full"].includes(options.verify)) {
    // Install the locked development dependencies in the disposable filesystem.
    for (const file of ["package.json", "package-lock.json"]) fs.copyFileSync(file, path.join(tmp, file));
    const install = ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", path.join(output, "npm")];
    if (options.offline) install.push("--offline");
    const status = run("npm", install, env, tmp);
    if (status) return status;
    env.NODE_PATH = path.join(tmp, "node_modules");
    env.NODE_OPTIONS = `--require=${JSON.stringify(path.join(__dirname, "dependencies.js"))}`;
  }
  if (options.verify) {
    const { verifyContainer } = require(path.resolve("scripts/checks/verify.js"));
    return verifyContainer(options.verify, options.offline, env);
  }
  const forward = args.filter(arg => arg !== "--" + ACCEPT);
  return run(process.execPath, ["scripts/build/build.js", "--target", target, ...forward], env);
}

module.exports = { main, checkSdk };

if (require.main === module) {
  try {
    process.exitCode = main(process.argv[2], process.argv.slice(3));
  } catch (error) {
    console.error(`container build: ${error.message}`);
    process.exitCode = error.status || 1;
  }
}
