"use strict";

// The archive-layout tests run on Linux without a Windows toolchain. Supply
// only llvm-readobj's output for their exact sentinel bytes. The real parser,
// the archive writer and the independent package verifier still run.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const child = require("node:child_process");
const fixture = process.env.NEXCAB_PACKAGE_TEST_BIN_DIR;
const windowsGnu = process.argv.includes("x86_64-pc-windows-gnu");
if (fixture) {
  // Exercise the package CLI and staging independently of cross-compilation.
  const builder = require("../../../scripts/build/build.js");
  if (process.env.NEXCAB_RELEASE_CHANNEL !== "dev") {
    builder.getSource = () => ({ channel: process.env.NEXCAB_RELEASE_CHANNEL });
  }
  builder.build = async ({ target, package: packaging, crt, offline }) => {
    assert.equal(packaging, true);
    assert.equal(offline, true);
    assert.ok(["x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu"].includes(target));
    assert.equal(crt, windowsGnu ? undefined : "dynamic");
    const { channel, git } = builder.getSource();
    assert.equal(channel, "dev");
    return {
      platform: "windows", channel, git, target, cross: true, crt: windowsGnu ? null : crt,
      binaries: { nexcab: path.join(fixture, "nexcab.exe"), nexcabd: path.join(fixture, "nexcabd.exe") },
      versions: { nexcab: null, nexcabd: null },
      metadata: { version: "0.1.0", members: ["nexcab-cli"] },
      buildArgs: `cargo ${windowsGnu ? "" : "xwin "}build --locked --bins --target ${target} --release`,
      toolchain: { rustc: "rustc 1.100.0", cargo: "cargo 1.100.0" },
    };
  };
  if (windowsGnu) {
    const notice = path.resolve(__dirname, "../../../scripts/build/packaging/MINGW-NOTICES.txt");
    const lstat = fs.lstatSync;
    const read = fs.readFileSync;
    fs.lstatSync = (file, ...args) => file === notice ? { isFile: () => true } : lstat(file, ...args);
    fs.readFileSync = (file, ...args) => file === notice ? Buffer.from("Fixture MinGW notice\n") : read(file, ...args);
  }
}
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
  AddressOfEntryPoint: 0x2000
}
Import {
${fixture ? `  Name: ${windowsGnu ? "msvcrt.dll" : "VCRUNTIME140.dll"}` : "  Name: KERNEL32.dll"}
}
${fixture ? `DelayImport {\n  Name: ${windowsGnu ? "libwinpthread-1.dll" : "WS2_32.dll"}\n}\n` : ""}
`,
  };
};
