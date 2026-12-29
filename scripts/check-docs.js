#!/usr/bin/env node
// Check repository references in the Git index, including partial commits.
"use strict";
const { execFileSync } = require("node:child_process");
const path = require("node:path");
const process = require("node:process");

let MarkdownIt;
try {
  MarkdownIt = require("markdown-it");
} catch (err) {
  console.error("Install documentation dependencies: npm ci --ignore-scripts --no-audit --no-fund");
  process.exit(1);
}

// Short hashes need context to avoid matching numeric limits and example values.
const REVISION = new RegExp(
  "(?<![a-z0-9])(?:[a-f0-9]{40}|[a-f0-9]{64})(?![a-z0-9])" +
    "|(?:commit|sha|提交|基线|HEAD)\\s*[:：]?\\s*`?[a-f0-9]{7,39}(?![a-f0-9])" +
    "|`(?=[a-f0-9]*[a-f])(?=[a-f0-9]*\\d)[a-f0-9]{7,39}`",
  "i",
);

const md = new MarkdownIt("commonmark").enable("table");
const problems = [];
const targets = [];
const capabilities = new Set();
const PLAN = "docs/development/2026-12-14-NexCab开发计划.md";
const PROCESS =
  /(?:CAB|MERC|ECO|HUD|BOT|TAB)-[0-9]+|(?<![A-Za-z0-9])(?:R[0-9]{2,}|P[0-9]+-[0-9]+)(?![A-Za-z0-9])/i;
const mentions = [];
const headings = new Map();
const files = new Map();
const dirs = new Set(["."]);

function git(...args) {
  return execFileSync("git", args, { maxBuffer: 256 * 1024 * 1024 });
}

function error(file, line, reason) {
  problems.push(`${file}:${line}: ${reason}`);
}

const strictDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeText(buffer, source) {
  let text;
  try {
    text = strictDecoder.decode(buffer);
  } catch (err) {
    console.error(`Invalid UTF-8: ${source}`);
    process.exit(1);
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return text;
}

function countBufferLines(buffer) {
  if (buffer.length === 0) return 0;
  let count = 0;
  for (let i = 0; i < buffer.length; i += 1) {
    if (buffer[i] === 0x0d) {
      count += 1;
      if (buffer[i + 1] === 0x0a) i += 1;
    } else if (buffer[i] === 0x0a) {
      count += 1;
    }
  }
  const last = buffer[buffer.length - 1];
  if (last !== 0x0a && last !== 0x0d) count += 1;
  return count;
}

function splitLines(text) {
  if (text === "") return [];
  const lines = text.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/);
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function normalizePosix(input) {
  if (input === "") return ".";
  const leadingMatch = /^\/+/.exec(input);
  const leading = leadingMatch
    ? leadingMatch[0].length === 2
      ? "//"
      : "/"
    : "";
  const components = [];
  for (const component of input.split("/")) {
    if (component === "" || component === ".") continue;
    if (component === "..") {
      if (
        components.length > 0 &&
        components[components.length - 1] !== ".."
      ) {
        components.pop();
      } else if (!leading) {
        components.push("..");
      }
    } else {
      components.push(component);
    }
  }
  const result = leading + components.join("/");
  return result === "" ? "." : result;
}

function joinPosix(base, name) {
  if (name.startsWith("/")) return name;
  if (base === "") return name;
  return base.endsWith("/") ? base + name : `${base}/${name}`;
}

function dirnamePosix(input) {
  const index = input.lastIndexOf("/");
  if (index < 0) return "";
  if (index === 0) return "/";
  return input.slice(0, index);
}

function basenamePosix(input) {
  const index = input.lastIndexOf("/");
  return index < 0 ? input : input.slice(index + 1);
}

function relpathPosix(target, start) {
  const absolute = (value) => {
    const normalized = normalizePosix(value);
    if (normalized === ".") return "/";
    return normalized.startsWith("/") ? normalized : `/${normalized}`;
  };
  const targetParts = absolute(target).split("/").filter(Boolean);
  const startParts = absolute(start).split("/").filter(Boolean);
  let common = 0;
  while (
    common < targetParts.length &&
    common < startParts.length &&
    targetParts[common] === startParts[common]
  ) {
    common += 1;
  }
  const parts = [];
  for (let i = common; i < startParts.length; i += 1) parts.push("..");
  parts.push(...targetParts.slice(common));
  return parts.length > 0 ? parts.join("/") : ".";
}

function unquote(value) {
  const bytes = [];
  let result = "";
  const flush = () => {
    if (bytes.length > 0) {
      result += new TextDecoder("utf-8").decode(Uint8Array.from(bytes));
      bytes.length = 0;
    }
  };
  for (let i = 0; i < value.length; i += 1) {
    const char = value[i];
    if (
      char === "%" &&
      i + 2 < value.length &&
      /^[0-9a-fA-F]{2}$/.test(value.slice(i + 1, i + 3))
    ) {
      bytes.push(parseInt(value.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      flush();
      result += char;
    }
  }
  flush();
  return result;
}

function urlsplit(value) {
  let url = value
    .replace(/^[\x00-\x20]+/, "")
    .replace(/[\x00-\x20]+$/, "")
    .replace(/[\t\r\n]/g, "");
  let scheme = "";
  let netloc = "";
  let query = "";
  let fragment = "";
  const hash = url.indexOf("#");
  if (hash >= 0) {
    fragment = url.slice(hash + 1);
    url = url.slice(0, hash);
  }
  const question = url.indexOf("?");
  if (question >= 0) {
    query = url.slice(question + 1);
    url = url.slice(0, question);
  }
  const colon = url.indexOf(":");
  if (colon > 0) {
    const candidate = url.slice(0, colon);
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*$/.test(candidate)) {
      scheme = candidate;
      url = url.slice(colon + 1);
    }
  }
  if (url.startsWith("//")) {
    const rest = url.slice(2);
    const slash = rest.indexOf("/");
    if (slash >= 0) {
      netloc = rest.slice(0, slash);
      url = rest.slice(slash);
    } else {
      netloc = rest;
      url = "";
    }
  }
  return { scheme, netloc, path: url, query, fragment };
}

function resolve(source, line, url) {
  let parts;
  try {
    parts = urlsplit(url);
  } catch (err) {
    error(source, line, `invalid URL: ${url}`);
    return;
  }
  const name = unquote(parts.path);
  if (
    parts.scheme ||
    parts.netloc ||
    name.startsWith("/") ||
    name.includes("\\")
  ) {
    error(source, line, `use a repository-relative source: ${url}`);
    return;
  }
  const dest = name
    ? normalizePosix(joinPosix(dirnamePosix(source), name))
    : source;
  if (!url || (!files.has(dest) && !dirs.has(dest))) {
    error(source, line, `missing staged target: ${url}`);
  } else if (parts.fragment) {
    const fragment = unquote(parts.fragment);
    let ok = false;
    if (headings.has(dest)) {
      ok = headings.get(dest).has(fragment);
    } else {
      const match = /^L([1-9]\d*)(?:-L([1-9]\d*))?$/.exec(fragment);
      if (files.has(dest) && match) {
        const start = Number(match[1]);
        const end = Number(match[2] || match[1]);
        const count = countBufferLines(
          git("cat-file", "blob", files.get(dest)),
        );
        ok = 1 <= start && start <= end && end <= count;
      }
    }
    if (!ok) error(source, line, `unknown anchor: ${url}`);
  }
}

function translateGlob(pattern) {
  let out = "^";
  for (let i = 0; i < pattern.length; i += 1) {
    const char = pattern[i];
    if (char === "*") out += ".*";
    else if (char === "?") out += ".";
    else if (char === "[") {
      let j = i + 1;
      if (j < pattern.length && pattern[j] === "!") j += 1;
      if (j < pattern.length && pattern[j] === "]") j += 1;
      while (j < pattern.length && pattern[j] !== "]") j += 1;
      if (j >= pattern.length) {
        out += "\\[";
      } else {
        let stuff = pattern.slice(i + 1, j);
        if (stuff.startsWith("!")) stuff = `^${stuff.slice(1)}`;
        out += `[${stuff.replace(/\\/g, "\\\\")}]`;
        i = j;
      }
    } else {
      out += char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`${out}$`);
}

function codePath(source, line, text) {
  if (text.startsWith("./target/")) return;
  if (text.endsWith(".hex") && !text.includes("/")) {
    text = `docs/protocols/samples/${text}`;
  }
  const prefixes = [
    "crates/",
    "docs/",
    "scripts/",
    "tests/",
    "src/",
    "win-stop/",
    ".agents/notes/",
    ".github/",
    ".githooks/",
    "../",
    "./",
  ];
  if (!prefixes.some((prefix) => text.startsWith(prefix)) && !text.endsWith(".md")) {
    return;
  }
  const group = /\{([^{}]+)\}/.exec(text);
  if (group) {
    for (const item of group[1].split(",")) {
      codePath(source, line, text.replaceAll(group[0], item));
    }
    return;
  }
  const name = text.replace(/\/+$/, "");
  let found = false;
  for (const root of ["", dirnamePosix(source)]) {
    const candidate = normalizePosix(joinPosix(root, name));
    if (files.has(candidate) || dirs.has(candidate)) {
      found = true;
      break;
    }
    if (name.includes("*")) {
      const matcher = translateGlob(candidate);
      for (const key of files.keys()) {
        if (matcher.test(key)) {
          found = true;
          break;
        }
      }
      if (found) break;
    }
  }
  if (!found) error(source, line, `unknown source path: ${name}`);
}

function inspect(source, text) {
  if (PROCESS.test(basenamePosix(source))) {
    error(source, 1, "process identifier in filename");
  }
  let cited = false;
  const ids = new Set();
  headings.set(source, ids);
  const planName = basenamePosix(PLAN);
  for (const [index, line] of splitLines(text).entries()) {
    const lineNumber = index + 1;
    if (source === PLAN && line.startsWith("| CAB-")) {
      capabilities.add(line.trim().split(/\s+/)[1]);
    }
    for (const number of line.match(
      /(?<![A-Za-z0-9])CAB-[0-9]+(?![0-9])/g,
    ) || []) {
      mentions.push([source, lineNumber, number]);
    }
    if (REVISION.test(line)) {
      error(source, lineNumber, "use a source link instead of a revision");
    }
    if (
      /^#{1,6}\s+(?:变更记录|更新日志|开发流水|changelog|release notes)\s*$/i.test(
        line,
      )
    ) {
      error(source, lineNumber, "keep change history in git log");
    }
  }
  const tokens = md.parse(text, {});
  let lastMap = null;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.map) lastMap = token.map;
    const map = token.map || lastMap;
    const line = map ? map[0] + 1 : 1;
    if (token.type === "heading_open") {
      const children = tokens[index + 1].children || [];
      const label = children
        .filter((child) => child.type === "text" || child.type === "code_inline")
        .map((child) => child.content)
        .join("");
      if (PROCESS.test(label)) {
        error(source, line, "process identifier in heading");
      }
      const base = label
        .toLowerCase()
        .replace(/[^\p{L}\p{N}_ -]/gu, "")
        .replace(/ /g, "-");
      let suffix = 0;
      let key = base;
      while (ids.has(key)) {
        suffix += 1;
        key = `${base}-${suffix}`;
      }
      ids.add(key);
    }
    if (
      token.type === "inline" &&
      index > 0 &&
      tokens[index - 1].type !== "heading_open"
    ) {
      const visible = (token.children || [])
        .filter((child) => child.type === "text" || child.type === "code_inline")
        .map((child) => child.content)
        .join("");
      if (visible.includes(`编号来自${planName}`)) {
        cited =
          cited ||
          (token.children || []).some(
            (child) =>
              child.type === "link_open" &&
              unquote(child.attrGet("href") || "") ===
                relpathPosix(PLAN, dirnamePosix(source) || "."),
          );
      }
    }
    for (const part of [token, ...(token.children || [])]) {
      if (part.type === "link_open" || part.type === "image") {
        targets.push([
          source,
          line,
          part.attrGet(part.type === "link_open" ? "href" : "src") || "",
        ]);
      } else if (part.type === "code_inline") {
        codePath(source, line, part.content);
      } else if (
        part.type.startsWith("html") &&
        /\b(?:src|href)\s*=/i.test(part.content)
      ) {
        error(source, line, "use Markdown links instead of HTML");
      } else if (
        part.type === "text" &&
        /\[[^\]]+\]\[[^\]]*\]/.test(part.content)
      ) {
        error(source, line, "unresolved reference link");
      }
    }
  }
  if (
    source !== PLAN &&
    !cited &&
    mentions.some(([mentionSource]) => mentionSource === source)
  ) {
    error(source, 1, "cite the development plan in the body");
  }
}

const records = decodeText(
  git("ls-files", "--stage", "-z"),
  "Git index paths",
).split("\0");
for (const record of records) {
  if (!record) continue;
  const tab = record.indexOf("\t");
  const meta = record.slice(0, tab);
  const filePath = record.slice(tab + 1);
  const [mode, oid, stage] = meta.split(" ");
  if (stage !== "0") {
    console.error(`Unmerged index: ${filePath}`);
    process.exit(1);
  }
  if (mode.startsWith("100")) {
    files.set(filePath, oid);
    let parent = filePath;
    for (;;) {
      parent = dirnamePosix(parent);
      if (parent === "" || parent === "/") {
        dirs.add(parent === "/" ? "/" : ".");
        break;
      }
      dirs.add(parent);
      if (parent === ".") break;
    }
  }
}

for (const [filePath, oid] of files) {
  if (
    [".rs", ".sh", ".ps1", ".js", ".cjs", ".mjs", ".toml", ".yml"].some((ext) =>
      filePath.endsWith(ext),
    )
  ) {
    const lines = splitLines(
      decodeText(git("cat-file", "blob", oid), filePath),
    );
    for (const [index, line] of lines.entries()) {
      if (
        /^(?:\/\/|# |\/\*|\* )/.test(line.trimStart()) &&
        REVISION.test(line)
      ) {
        error(filePath, index + 1, "keep revision metadata out of comments");
      }
    }
  }
  if (/\.(?:md|markdown)$/i.test(filePath)) {
    inspect(filePath, decodeText(git("cat-file", "blob", oid), filePath));
  }
}

for (const [source, line, number] of mentions) {
  if (!capabilities.has(number)) {
    error(source, line, `undefined capability: ${number}`);
  }
}
for (const target of targets) resolve(...target);

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(
  `Checked ${headings.size} staged documents and ${targets.length} links.`,
);
