// Integration checks with a real pre-commit hook in a disposable repository.
"use strict";
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const ROOT = path.resolve(__dirname, "../..");
const SCRIPT = path.join("scripts", "checks", "docs.js");
const ENV = Object.fromEntries(
  Object.entries(process.env).filter(([key]) => !key.startsWith("GIT_")),
);

function createRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-docs-"));
  const checker = path.join(root, SCRIPT);
  fs.mkdirSync(path.dirname(checker), { recursive: true });
  fs.copyFileSync(path.join(ROOT, SCRIPT), checker);
  const modules = path.join(ROOT, "node_modules");
  const link = path.join(root, "node_modules");
  if (process.platform === "win32") {
    fs.symlinkSync(modules, link, "junction");
  } else {
    fs.symlinkSync(modules, link, "dir");
  }
  const git = (args, fail = false) => {
    const result = spawnSync("git", args, {
      cwd: root,
      env: ENV,
      encoding: "utf8",
    });
    assert.equal(
      result.status !== 0,
      fail,
      `${args.join(" ")}: ${result.stderr || result.stdout}`,
    );
    return result.stderr;
  };
  git(["init", "-q"]);
  git(["config", "core.hooksPath", path.join(ROOT, ".githooks")]);
  git(["config", "user.name", "Doc Test"]);
  git(["config", "user.email", "docs@example.invalid"]);
  return {
    root,
    git,
    stage(name, content) {
      const target = path.join(root, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
      git(["add", name]);
    },
    commit(problem) {
      const output = git(
        ["commit", "-qm", "docs: describe usage"],
        Boolean(problem),
      );
      if (problem) assert.ok(output.includes(problem), output);
    },
  };
}

function withRepo(callback) {
  const repo = createRepo();
  try {
    return callback(repo);
  } finally {
    fs.rmSync(repo.root, { recursive: true, force: true });
  }
}

async function withRepoAsync(callback) {
  const repo = createRepo();
  try {
    return await callback(repo);
  } finally {
    fs.rmSync(repo.root, { recursive: true, force: true });
  }
}

test("partial commit and target deletion", () => {
  withRepo((repo) => {
    repo.stage("README.md", "[usage][id]\n\n[id]: guide.md#入门\n");
    repo.stage("guide.md", "# 入门");
    fs.writeFileSync(path.join(repo.root, "guide.md"), "unstaged", "utf8");
    repo.commit();
    repo.git(["rm", "--cached", "guide.md"]);
    repo.commit("missing staged target");
  });
});

test("process identifiers in document names and headings are rejected", () => {
  withRepo((repo) => {
    const badName = "docs/guides/2026-12-24-CAB-42安装.md";
    repo.stage(badName, "# 安装");
    repo.commit(`${badName}:1: process identifier in filename`);
    repo.git(["rm", "-f", badName]);
    repo.stage("scripts/build/README.md", "# **CAB-42**");
    repo.commit("scripts/build/README.md:1: process identifier in heading");
  });
});

test("checks guides and tool readmes without a development plan", () => {
  withRepo((repo) => {
    const guide = "docs/guides/2026-12-24-安装指南.md";
    const readme = "scripts/build/README.md";
    repo.stage(guide, "# 安装\n\n参见 [构建](../../scripts/build/README.md#构建)。");
    repo.stage(readme, `# 构建\n\n参见 [安装](../../${guide}#安装)。\n\n提交消息可引用 CAB-42。`);
    repo.commit();

    repo.stage(guide, "# 安装\n\n参见 [构建](../../scripts/build/README.md#未知)。");
    repo.commit(`${guide}:3: unknown anchor:`);

    repo.stage(guide, "# 安装");
    repo.stage(readme, "# 构建\n\n参见 [安装](../../docs/guides/缺失.md)。");
    repo.commit(`${readme}:3: missing staged target:`);

    repo.stage(readme, `# 构建\n\n参见 [安装](../../${guide}#安装)。`);
    repo.commit();
  });
});

test("rejections", async (t) => {
  await withRepoAsync(async (repo) => {
    const cases = [
      ["![missing](local.png)", "missing staged target"],
      ["[escape](../README.md)", "missing staged target"],
      ["[external](https://example.org)", "repository-relative"],
      ["[missing](#unknown)", "unknown anchor"],
      ["[missing][id]", "unresolved reference"],
      ["`crates/ghost/src/lib.rs`", "unknown source path"],
      ["commit abc1234", "revision"],
      ["a".repeat(40), "revision"],
      ["## Changelog", "change history"],
    ];
    for (const [body, reason] of cases) {
      await t.test(body, () => {
        repo.stage("README.md", body);
        fs.writeFileSync(
          path.join(repo.root, "README.md"),
          "clean working copy",
          "utf8",
        );
        repo.commit(reason);
      });
    }
  });
});

test("source comments", () => {
  withRepo((repo) => {
    repo.stage("src/main.rs", "// commit abc1234");
    repo.commit("revision metadata");
  });
});

test("code and files", () => {
  withRepo((repo) => {
    repo.stage("a b.rs", "fn main() {}");
    repo.stage("README.md", "[source](a%20b.rs#L1)\n\n```\n[x](example)\n```");
    repo.commit();
  });
});

test("rejects invalid utf-8 document", () => {
  withRepo((repo) => {
    repo.stage("invalid.md", Buffer.from([0xff, 0x0a]));
    const output = repo.git(
      ["commit", "-qm", "docs: invalid utf8 document"],
      true,
    );
    assert.ok(output.includes("Invalid UTF-8: invalid.md"), output);
  });
});

test("rejects invalid utf-8 source", () => {
  withRepo((repo) => {
    repo.stage("src/bad.rs", Buffer.from([0xff, 0x0a]));
    const output = repo.git(["commit", "-qm", "docs: invalid utf8 source"], true);
    assert.ok(output.includes("Invalid UTF-8: src/bad.rs"), output);
  });
});

test("accepts valid utf-8 bom", () => {
  withRepo((repo) => {
    const bom = Buffer.from([0xef, 0xbb, 0xbf]);
    repo.stage(
      "README.md",
      Buffer.concat([bom, Buffer.from("[api](api.md)\n", "utf8")]),
    );
    repo.stage(
      "api.md",
      Buffer.concat([bom, Buffer.from("# api\n", "utf8")]),
    );
    repo.stage(
      "src/main.rs",
      Buffer.concat([bom, Buffer.from("// note\nfn main() {}\n", "utf8")]),
    );
    repo.commit();
  });
});
