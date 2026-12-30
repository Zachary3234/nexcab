"use strict";

// Reproduce the distribution notices from existing, locked archives only.
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { readTarGz } = require("../lib/archive.js");
const { parseToml } = require("../lib/metadata.js");

const { ROOT, digest, parseCli, requireCheck } = require("./rehearse.js");

const PACKAGING = path.join(ROOT, "scripts", "build", "packaging");
const TARGETS = ["x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu"];
const NOTICE = /(?:^|\/)(?:licen[cs]e|copying|copyright|notice|patents|unlicense)(?:[-_.]|$)/i;
// Only these audited releases declare Apache-2.0 without shipping the text.
const APACHE = {
  "delegate-0.13.5": "MIT OR Apache-2.0",
  "pageant-0.2.5": "Apache-2.0",
  "russh-0.66.2": "Apache-2.0",
  "russh-cryptovec-0.66.2": "Apache-2.0",
  "russh-util-0.66.0": "Apache-2.0",
};
const RUSSH = "russh-0.66.2";
const RUSSH_SHA = "25af06e8bdcf60aef54e1aae1f26aa586eabdd7692c5167e15f7d5906c9963ec";
const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function normalizeText(raw) {
  // Preserve paragraphs, indentation, attribution and wording.
  return DECODER.decode(raw).split(/\r\n|[\x0a-\x0d\x1c-\x1e\x85\u2028\u2029]/u)
    .map((line) => line.replace(/[\x09-\x0d\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/u, ""))
    .join("\n").replace(/^\n+|\n+$/g, "");
}

function command(name, ...args) {
  return execFileSync(name, args, {
    cwd: ROOT, encoding: "utf8", env: { ...process.env, CARGO_NET_OFFLINE: "true", RUSTUP_AUTO_INSTALL: "0" },
  });
}

function inventory() {
  const metadata = JSON.parse(command("cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"));
  const local = new Set(metadata.packages.filter((entry) => metadata.workspace_members.includes(entry.id))
    .map((entry) => entry.name));
  const packages = new Map();
  for (const target of TARGETS) {
    const tree = command(
      "cargo", "tree", "--locked", "--offline", "-p", "nexcab-cli", "-p", "nexcab-daemon",
      "--target", target, "--edges", "normal", "--prefix", "none", "--format", "{p}",
    );
    for (const line of tree.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const [name, version] = line.trim().split(/\s+/);
      if (local.has(name)) continue;
      const normalized = version.replace(/^v/, "");
      const key = `${name} ${normalized}`;
      const entry = packages.get(key) ?? { name, version: normalized, targets: new Set() };
      entry.targets.add(target);
      packages.set(key, entry);
    }
  }
  return packages;
}

async function crate(name, version, checksum) {
  const label = `${name}-${version}`;
  const file = `${label}.crate`;
  const cache = path.join(process.env.CARGO_HOME ?? path.join(os.homedir(), ".cargo"), "registry/cache");
  let candidates;
  if (label === RUSSH) {
    candidates = [path.join(ROOT, "target/russh-patched", file)];
    checksum = RUSSH_SHA;
  } else {
    candidates = fs.readdirSync(cache).sort().map((registry) => path.join(cache, registry, file))
      .filter((candidate) => fs.existsSync(candidate));
  }
  let raw;
  for (const candidate of candidates) {
    const contents = fs.readFileSync(candidate);
    if (checksum && digest(contents) === checksum) {
      raw = contents;
      break;
    }
  }
  requireCheck(raw, `missing or mismatched locked archive: ${label}`);
  const archive = await readTarGz(raw);
  const metadata = archive.find((entry) => entry.name === `${label}/Cargo.toml` && entry.type === "file");
  const pkg = parseToml(DECODER.decode(metadata.data)).package;
  requireCheck(pkg.name === name && pkg.version === version, `crate identity mismatch: ${label}`);
  const files = new Map();
  for (const entry of archive) {
    const relative = entry.name.startsWith(`${label}/`) ? entry.name.slice(label.length + 1) : entry.name;
    if (entry.type === "file" && NOTICE.test(relative)) files.set(relative, normalizeText(entry.data));
  }
  return { license: pkg.license, files };
}

async function rust() {
  const lock = parseToml(fs.readFileSync(path.join(ROOT, "Cargo.lock"), "utf8"));
  const checksums = new Map(lock.package.map((pkg) => [`${pkg.name} ${pkg.version}`, pkg.checksum]));
  const sysroot = command("rustc", "--print", "sysroot").trim();
  const licenses = path.join(sysroot, "share/doc/rust/licenses");
  const texts = new Map();

  function register(data) {
    requireCheck(data && !data.includes("~~~~"), "empty or unsafe license text");
    const key = digest(data).slice(0, 12);
    requireCheck(!texts.has(key) || texts.get(key) === data, "duplicate text identifier");
    texts.set(key, data);
    return key;
  }

  const [apache, unicode, llvm] = ["Apache-2.0", "Unicode-3.0", "LLVM-exception"]
    .map((name) => register(normalizeText(fs.readFileSync(path.join(licenses, `${name}.txt`)))));
  const rows = [];
  const packages = inventory();
  for (const key of [...packages.keys()].sort()) {
    const { name, version, targets } = packages.get(key);
    const label = `${name}-${version}`;
    const { license, files } = await crate(name, version, checksums.get(key));
    let refs;
    if (!files.size && APACHE[label] === license && Object.hasOwn(APACHE, label)) {
      refs = `Apache-2.0=${apache}`;
    } else if (files.size) {
      refs = [...files.keys()].sort().map((file) => `${file}=${register(files.get(file))}`).join(", ");
    } else {
      throw new Error(`review missing notices for ${label}`);
    }
    const systems = targets.size === TARGETS.length ? "all" : TARGETS.filter((target) => targets.has(target)).join(", ");
    rows.push(`${name} ${version} | ${systems} | ${license} | ${refs}`);
  }

  const intro = `NexCab 第三方声明

本清单合并 CLI 和守护进程的 Cargo 普通依赖，包含过程宏。all 代表以下全部目标。
${TARGETS.join(", ")}
各目标按需使用其中的组件。下表保留上游许可表达式，文本编号为每份正文
经换行和行尾空白规范化后 SHA-256 的前 12 位。相同正文只列一次。

NexCab contributors 修改了 russh 0.66.2 的下列文件，补丁见 patches/${RUSSH}.patch。
src/channels/io/tx.rs 调整通道写入与关闭。src/session.rs、src/client/encrypted.rs
和 src/server/encrypted.rs 调整通道关闭处理。
上游归档 https://static.crates.io/crates/russh/${RUSSH}.crate
SHA-256 ${RUSSH_SHA}
russh 和 russh-cryptovec 的上游源码声明 Copyright 2016 Pierre-Étienne Meunier。
russh、russh-cryptovec、russh-util、pageant 使用 Apache-2.0。delegate 选用
其双许可中的 Apache-2.0。以上五个归档未附独立许可文本，共用 ${apache}。

libsqlite3-sys 的 MIT 文本适用于绑定代码。随附的 SQLite 引擎由其作者置于公有领域。
https://www.sqlite.org/copyright.html

Rust 标准库的通用许可选用 Apache-2.0 (${apache})。
Copyright The Rust Project Developers (https://thanks.rust-lang.org)
部分组件另有声明，包括 Unicode 数据 (${unicode}) 及 LLVM 例外 (${llvm})。
标准库逐文件与外部依赖的声明见构建工具链 share/doc/rust/COPYRIGHT-library.html。
此处的 Cargo 范围不包含工具链依赖、仅构建或测试依赖和系统库。

组件与版本 | 目标 | Cargo 许可声明 | 文本索引`;
  return [intro, ...rows, ...[...texts].map(([key, body]) => `\n=== ${key} ===\n${body}`)].join("\n") + "\n";
}

async function main() {
  let component;
  try {
    const parsed = parseCli(process.argv.slice(2), { options: { print: false } });
    if (parsed.values.help) {
      console.log("Usage: node scripts/release/notices.js [--print rust]");
      return;
    }
    component = parsed.values.print;
    requireCheck(component === undefined || component === "rust", "expected --print rust");
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }
  const expected = Buffer.from(await rust());
  if (component === "rust") {
    process.stdout.write(expected);
  } else {
    const file = path.join(PACKAGING, "THIRD-PARTY-NOTICES.txt");
    requireCheck(fs.readFileSync(file).equals(expected), `outdated third-party notices: ${file}`);
    console.log(`rust ${digest(expected)}`);
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
