"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { parseArgs } = require("node:util");

function dropPrivileges(check) {
  if (process.getuid() !== 0) return;
  const source = fs.statSync(".");
  const uid = Number(process.env.NEXCAB_UID || source.uid);
  const gid = Number(process.env.NEXCAB_GID || source.gid);
  if (![uid, gid].every(id => Number.isInteger(id) && id >= 0 && id < 0xffffffff)) {
    throw new Error("Invalid NEXCAB_UID or NEXCAB_GID");
  }
  // Docker may create missing bind sources as root. Never recurse into existing output.
  if (uid && !check) {
    for (const dir of ["target", "dist"]) {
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

function main(service, args, common = "/git-common", sdk = "/sdk", tmp = "/tmp") {
  let options;
  try {
    const flag = { type: "boolean" };
    ({ values: options } = parseArgs({ args, options: {
      debug: flag, package: flag, offline: flag, check: flag, out: { type: "string" },
    } }));
    if (options.debug && options.package) throw new Error("--debug conflicts with --package");
    if (options.out !== undefined && (!options.package || !options.out)) throw new Error("--out requires --package and a path");
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  const cross = service === "windows-cross";
  const target = cross ? "x86_64-pc-windows-msvc" : "x86_64-unknown-linux-musl";
  const output = path.resolve("target/container", service);
  const env = { ...process.env, HOME: tmp, CARGO_TARGET_DIR: output, CARGO_HOME: path.join(output, "cargo") };
  if (cross && env.NEXCAB_RELEASE_CHANNEL !== "dev") throw new Error("Windows cross-builds require the dev channel");
  dropPrivileges(options.check);
  configureGit(env, common);

  if (cross) {
    const { hasXwinCache } = require(path.resolve("scripts/build/build.js"));
    if (!hasXwinCache(sdk)) {
      console.error("Set NEXCAB_XWIN_CACHE to an authorized cargo-xwin x64 cache (SDK 10.0.26100 and VC 14.44, including xwin/DONE)");
      return 3;
    }
    env.XWIN_CACHE_DIR = options.check ? sdk : path.join(tmp, "xwin-cache");
    if (!options.check) {
      // Wrappers at the cache root may refer to tools on a different host.
      fs.cpSync(path.join(sdk, "xwin"), path.join(env.XWIN_CACHE_DIR, "xwin"), {
        recursive: true, verbatimSymlinks: true,
      });
    }
  }

  if (options.package && !options.check) {
    // Install only the locked packaging dependencies in the disposable filesystem.
    for (const file of ["package.json", "package-lock.json"]) fs.copyFileSync(file, path.join(tmp, file));
    const install = ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", path.join(output, "npm")];
    if (options.offline) install.push("--offline");
    const status = run("npm", install, env, tmp);
    if (status) return status;
    env.NODE_PATH = path.join(tmp, "node_modules");
    env.NODE_OPTIONS = `--require=${JSON.stringify(path.join(__dirname, "dependencies.js"))}`;
  }
  return run(process.execPath, ["scripts/build/build.js", "--target", target, ...args], env);
}

module.exports = { main };

if (require.main === module) {
  try {
    process.exitCode = main(process.argv[2], process.argv.slice(3));
  } catch (error) {
    console.error(`container build: ${error.message}`);
    process.exitCode = 1;
  }
}
