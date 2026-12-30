"use strict";

// Only the summary CLI under test preloads this module. The archive checker
// and the production parsers run normally on the synthetic tool reports.
const assert = require("node:assert/strict");
const child = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const ELF = `ELF Header:
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  Entry point address:               0x1040
Program Headers:
  LOAD           0x001000 0x0000000000001000 0x0000000000001000 0x108 0x108 R E 0x1000
  DYNAMIC        0x002ff0 0x0000000000003ff0 0x0000000000003ff0 0x010 0x010 RW  0x8
Dynamic section at offset 0x2ff0 contains 2 entries:
 0x000000006ffffffb (FLAGS_1)            Flags: PIE
 0x0000000000000000 (NULL)               0x0
`;

const PE = `Format: COFF-x86-64
Arch: x86_64
ImageFileHeader {
  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)
  Characteristics [ (0x22)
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
`;

const original = child.spawnSync;
child.spawnSync = (command, args, options) => {
  if (command === process.execPath) {
    assert.equal(path.basename(args[0]), "package.js");
    assert.equal(args[1], "--verify");
    return original(command, args, options);
  }
  assert.ok(command === "readelf" || command === "llvm-readobj", `unexpected child process: ${command}`);
  const linux = command === "readelf";
  assert.deepEqual(args.slice(0, -1), linux ? ["-W", "-h", "-l", "-d"] : ["--file-headers", "--coff-imports"]);
  const file = args.at(-1);
  assert.match(path.basename(path.dirname(file)), /^nexcab-summary-/);
  assert.match(path.basename(file), linux ? /^nexcabd?$/ : /^nexcabd?\.exe$/);
  const marker = `nexcab-summary-fixture:${linux ? "linux" : "windows"}:`;
  const data = fs.readFileSync(file, "utf8");
  let stdout = linux ? ELF : PE;
  switch (data) {
    case `${marker}valid`:
      break;
    case `${marker}wrong-arch`:
      stdout = linux ? ELF.replace("Advanced Micro Devices X86-64", "AArch64")
        : PE.replace("IMAGE_FILE_MACHINE_AMD64 (0x8664)", "IMAGE_FILE_MACHINE_ARM64 (0xAA64)");
      break;
    case `${marker}dynamic`:
      stdout = linux ? `${ELF} 0x0000000000000001 (NEEDED)             Shared library: [libc.musl-x86_64.so.1]\n`
        : `${PE}DelayImport {\n  Name: VCRUNTIME140.dll\n}\n`;
      break;
    default:
      return { status: 1, stderr: "invalid binary for inspection", stdout: "" };
  }
  return { status: 0, stderr: "", stdout };
};
