"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { checkElf, checkHeaders, checkCoff, inspectBinary } = require("../../scripts/build/inspect.js");

const elf = `ELF Header:
  Class: ELF64
  Data: 2's complement, little endian
  Type: DYN (Position-Independent Executable file)
  Machine: Advanced Micro Devices X86-64
  Entry point address: 0x2001e
Program Headers:
  LOAD 0x008000 R E 0x1000
  DYNAMIC 0x1151f0
Dynamic section at offset 0x1151f0 contains 2 entries:
 0x000000006ffffffb (FLAGS_1) Flags: NOW PIE
 0x0000000000000000 (NULL) 0x0
`;

const coff = `Format: COFF-x86-64
Arch: x86_64
ImageFileHeader {
  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)
  Characteristics [
    IMAGE_FILE_EXECUTABLE_IMAGE (0x2)
  ]
}
ImageOptionalHeader {
  Magic: 0x20B
  AddressOfEntryPoint: 0x2000
}
Import {
  Name: KERNEL32.dll
}
DelayImport {
  Name: WS2_32.dll
}
`;

test("Linux packaging requires the complete x86_64 static PIE report", () => {
  assert.equal(checkElf("nexcab", elf, true).dynamic, false);
  for (const fixture of [
    elf.replace("X86-64", "AArch64"), elf.replace("ELF64", "ELF32"), elf.replace("0x2001e", "0x0"),
    elf.replace("DYN (", "REL ("), elf.replace("little endian", "big endian"),
    elf.replace("LOAD", "NOTE"), elf.replace("PIE", "NOW"), elf.replace("(NULL)", "(NEEDED)"),
    elf + " INTERP 0x001\n", elf + " 0x00000001 (NEEDED) Shared library: [libc.so.6]\n",
  ]) {
    assert.throws(() => checkElf("nexcab", fixture, true), /ELF|PIE/);
  }
  assert.equal(checkElf("nexcab", elf + " INTERP 0x001\n", false).dynamic, true);
});

test("LLVM checks architecture, executable type, ordinary imports and delayed imports", () => {
  assert.deepEqual(checkCoff("nexcab.exe", coff).imports, ["KERNEL32.dll", "WS2_32.dll"]);
  for (const fixture of [
    coff.replace("0x2000", "0x0"), coff.replace("AMD64", "ARM64"), coff.replace("0x20B", "0x10B"), coff.replace("x86_64", "x86"),
    coff.replace("IMAGE_FILE_EXECUTABLE_IMAGE", "IMAGE_FILE_DLL"), coff.replace("KERNEL32", "msvcrt"),
    coff.replace("WS2_32", "VCRUNTIME140_1"), coff.replace("WS2_32", "api-ms-win-crt-runtime-l1-1-0"),
    coff.replace("WS2_32.dll", "unknown"), coff.slice(0, -2), coff.split("\nImport {")[0],
  ]) {
    assert.throws(() => checkCoff("nexcab.exe", fixture), /PE|import|dependencies/);
  }
});

test("dynamic PE imports retain their ordinary and delayed categories", () => {
  for (const [direct, delayed] of [
    ["VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll"],
    ["msvcrt.dll", "libwinpthread-1.dll"],
    ["libgcc_s_seh-1.dll", "libstdc++-6.dll"],
  ]) {
    const fixture = coff.replace("KERNEL32.dll", direct).replace("WS2_32.dll", delayed);
    assert.throws(() => checkCoff("nexcab.exe", fixture), /dynamic C runtime/);
    const result = checkCoff("nexcab.exe", fixture, "dynamic");
    assert.deepEqual(result.directImports, [direct]);
    assert.deepEqual(result.delayedImports, [delayed]);
    assert.throws(() => checkCoff("nexcab.exe", fixture.slice(0, -2), "dynamic"), /incomplete import/);
  }
});

test("dumpbin headers must identify a PE32+ x64 executable", () => {
  const report = "File Type: EXECUTABLE IMAGE\n  8664 machine (x64)\n  20B magic # (PE32+)\n  1000 entry point (0000000140001000)\n";
  checkHeaders("nexcab.exe", report);
  for (const field of ["EXECUTABLE IMAGE", "8664", "20B", "1000 entry point"]) {
    assert.throws(() => checkHeaders("nexcab.exe", report.replace(field, "?")), /x64 PE/);
  }
});

test("the inspector refuses unknown targets and an actual non-binary input", () => {
  assert.throws(() => inspectBinary(__filename, { platform: "linux", target: "unknown" }), /unsupported/);
  assert.throws(() => inspectBinary(__filename, {
    platform: "windows", target: "x86_64-pc-windows-gnu", cross: false,
  }), /unsupported/);
  assert.throws(() => inspectBinary(__filename, {
    platform: "windows", target: "x86_64-pc-windows-msvc", cross: true, crt: "unknown",
  }), /unsupported MSVC CRT mode/);
  if (process.platform === "linux") {
    assert.throws(() => inspectBinary(__filename, { platform: "linux", target: "x86_64-unknown-linux-musl" }), /readelf/);
  }
});
