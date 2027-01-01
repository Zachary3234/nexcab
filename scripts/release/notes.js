"use strict";

const { execFileSync } = require("node:child_process");

// Read the blob at the authorized commit, never a mutable checkout or a symlink.
function releaseNotes(root, commit) {
  const git = (...args) => execFileSync("git", args, {
    cwd: root, stdio: "pipe", timeout: 30_000,
    env: { ...process.env, RELEASE_TOKEN: undefined, GIT_NO_LAZY_FETCH: "1", GIT_NO_REPLACE_OBJECTS: "1" },
  });
  const entry = git("ls-tree", "-z", commit, "--", ".github/RELEASE.md").toString();
  const match = /^100(?:644|755) blob ([a-f0-9]{40})\t\.github\/RELEASE\.md\0$/.exec(entry);
  if (!match) throw new Error("missing or non-regular .github/RELEASE.md");
  const bytes = git("cat-file", "blob", match[1]);
  const body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (!body.trim() || body.includes("\0")) throw new Error("invalid release notes");
  return body;
}

module.exports = { releaseNotes };
