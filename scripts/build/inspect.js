"use strict";

// Inspect binaries without starting them. In particular, a cross-built PE
// must never be passed to the host's executable loader (including binfmt).
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const MUSL = "x86_64-unknown-linux-musl";
const GNU = "x86_64-unknown-linux-gnu";
const MINGW = "x86_64-pc-windows-gnu";
const MSVC = "x86_64-pc-windows-msvc";

function report(command, args) {
  const result = spawnSync(command, args, {
    encoding: "utf8", timeout: 60_000, maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, LC_ALL: "C", VSLANG: "1033" },
  });
  if (result.error || result.status !== 0 || result.stderr.trim()) {
    throw new Error(`${command} inspection failed: ${result.error?.message || result.stderr.trim() || result.status}`);
  }
  return result.stdout.replace(/\r/g, "");
}

function checkElf(binary, output, staticLinux) {
  if (!/^ *Class:\s+ELF64 *$/m.test(output) ||
      !/^ *Data:\s+2's complement, little endian *$/m.test(output) ||
      !/^ *Machine:\s+Advanced Micro Devices X86-64 *$/m.test(output) ||
      !/^ *Type:\s+(DYN|EXEC)\b/m.test(output) ||
      !/^ *Entry point address:\s+0x0*[1-9a-f][0-9a-f]* *$/im.test(output) ||
      !/^Program Headers:/m.test(output) || !/^ +LOAD +.*\bR E\b/m.test(output)) {
    throw new Error(`expected an x86_64 ELF executable: ${binary}`);
  }
  // This is the exact static PIE shape produced by the pinned Alpine recipe.
  // Absence of NEEDED alone is insufficient if the tool output was truncated.
  const dynamic = /^ +INTERP\b|\(NEEDED\)|Requesting program interpreter:/m.test(output);
  if (staticLinux && (dynamic || !/^ *Type:\s+DYN\b/m.test(output) ||
      !/^ +DYNAMIC +/m.test(output) || !/^Dynamic section at offset /m.test(output) ||
      !/\(FLAGS_1\).*\bPIE\b/.test(output) || !/\(NULL\)\s+0x0\b/.test(output))) {
    throw new Error(`expected a static Linux PIE without INTERP or NEEDED: ${binary}`);
  }
  return { format: "ELF64", arch: "x86_64", dynamic };
}

function checkImports(binary, directImports, delayedImports, tool, crt) {
  const imports = [...directImports, ...delayedImports];
  if (!directImports.length || !imports.every((dll) => /^[A-Za-z0-9_.+-]+\.dll$/i.test(dll))) {
    throw new Error(`could not read DLL dependencies from ${tool} for ${binary}`);
  }
  const runtime = imports.filter((dll) =>
    /^(?:api-ms-win-crt-|ext-ms-win-crt-|ucrtbase|vcruntime|msvc[prm]|concrt|vcomp|vccorlib|lib(?:gcc|stdc\+\+|winpthread|ssp|gomp|quadmath|atomic|gfortran|mingw|unwind))/i.test(dll));
  if (crt === "static" && runtime.length) {
    throw new Error(`${binary} imports dynamic C runtime DLLs: ${runtime.join(", ")}`);
  }
  return { format: "PE32+", arch: "x86_64", imports, directImports, delayedImports };
}

function checkWindowsRuntime(binary, output, crt = "static") {
  const match = /^[ \t]*Image has the following dependencies:\r?\n([\s\S]*?)\r?\n[ \t]*Summary[ \t]*(?:\r?\n|$)/m.exec(output);
  const executable = /^[ \t]*File Type: EXECUTABLE IMAGE[ \t]*\r?$/m.test(output);
  const parts = executable && match ? match[1].split(/^[ \t]*Image has the following delay load dependencies:[ \t]*\r?$/m) : [];
  const [directImports = [], delayedImports = []] = parts.map((part) => part.split(/\r?\n/).map(
    (line) => line.trim(),
  ).filter(Boolean));
  const complete = parts.length <= 2 && (parts.length !== 2 || delayedImports.length > 0);
  return checkImports(binary, complete ? directImports : [], delayedImports, "dumpbin", crt);
}

function checkHeaders(binary, output) {
  if (!/^ *8664 machine \(x64\) *$/im.test(output) ||
      !/^ *20B magic # \(PE32\+\) *$/im.test(output) ||
      !/^ *0*[1-9a-f][0-9a-f]* entry point\b/im.test(output) ||
      !/^ *File Type: EXECUTABLE IMAGE *$/m.test(output)) {
    throw new Error(`expected an x64 PE executable from dumpbin: ${binary}`);
  }
}

function checkCoff(binary, output, crt = "static") {
  if (!/^Format: COFF-x86-64$/m.test(output) || !/^Arch: x86_64$/m.test(output) ||
      !/^ +Machine: IMAGE_FILE_MACHINE_AMD64 \(0x8664\)$/m.test(output) ||
      !/^ +Magic: 0x20B$/im.test(output) || !/^ +AddressOfEntryPoint: 0x0*[1-9a-f][0-9a-f]*$/im.test(output) ||
      !/^\s+IMAGE_FILE_EXECUTABLE_IMAGE\b/m.test(output) || /\bIMAGE_FILE_DLL\b/.test(output)) {
    throw new Error(`expected an x64 PE executable from llvm-readobj: ${binary}`);
  }
  const blocks = [...output.matchAll(/^(Import|DelayImport) \{\n([\s\S]*?)^\}$/gm)];
  const directImports = [];
  const delayedImports = [];
  for (const [, kind, body] of blocks) {
    const imports = kind === "Import" ? directImports : delayedImports;
    imports.push(/^  Name: (\S+)$/m.exec(body)?.[1]);
  }
  const count = output.match(/^(?:Delay)?Import\b/gm)?.length;
  if (count !== blocks.length || blocks.length !== (output.match(/^  Name:/gm) || []).length) {
    throw new Error(`incomplete import table from llvm-readobj: ${binary}`);
  }
  return checkImports(binary, directImports, delayedImports, "llvm-readobj", crt);
}

function inspectBinary(file, { platform, target, cross, staticLinux, crt }) {
  const binary = path.resolve(file);
  if (!fs.lstatSync(binary).isFile()) throw new Error(`expected a regular binary: ${binary}`);
  if (platform === "linux" && !cross && [MUSL, GNU].includes(target)) {
    return checkElf(binary, report("readelf", ["-W", "-h", "-l", "-d", binary]), staticLinux || target === MUSL);
  }
  if (platform !== "windows" || (target !== MSVC && (target !== MINGW || !cross))) {
    throw new Error(`unsupported binary target: ${target}`);
  }
  if (target === MSVC && crt !== undefined && !["static", "dynamic"].includes(crt)) {
    throw new Error(`unsupported MSVC CRT mode: ${crt}`);
  }
  if (cross) {
    return checkCoff(binary, report("llvm-readobj", ["--file-headers", "--coff-imports", binary]), target === MINGW ? "dynamic" : crt);
  }
  checkHeaders(binary, report("dumpbin.exe", ["/nologo", "/headers", binary]));
  return checkWindowsRuntime(binary, report("dumpbin.exe", ["/nologo", "/dependents", binary]), crt);
}

module.exports = { inspectBinary, checkElf, checkCoff, checkHeaders, checkWindowsRuntime };
