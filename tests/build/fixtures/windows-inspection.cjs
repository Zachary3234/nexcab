"use strict";

// The archive-layout tests run on Linux without a Windows toolchain. Supply
// only llvm-readobj's output for their exact sentinel bytes. The real parser,
// the archive writer and the independent package verifier still run.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const child = require("node:child_process");
const original = child.spawnSync;
child.spawnSync = (command, args, options) => {
  if (command !== "llvm-readobj") return original(command, args, options);
  assert.deepEqual(args.slice(0, -1), ["--file-headers", "--coff-imports"]);
  assert.equal(fs.readFileSync(args.at(-1), "utf8"), "placeholder");
  return {
    status: 0, stderr: "",
    stdout: `Format: COFF-x86-64
Arch: x86_64
ImageFileHeader {
  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)
  Characteristics [ (0x22)
    IMAGE_FILE_EXECUTABLE_IMAGE (0x2)
  ]
}
ImageOptionalHeader {
  Magic: 0x20B
}
Import {
  Name: KERNEL32.dll
}
`,
  };
};
