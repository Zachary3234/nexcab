"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { parse } = require("yaml");

const root = path.resolve(__dirname, "../..");
const workflow = parse(fs.readFileSync(path.join(root, ".github/workflows/release.yml"), "utf8"));
const writePermissions = { actions: "read", contents: "write" };
const token = { RELEASE_TOKEN: "${{ github.token }}" };

test("only the approved protected first-release tag can start the gated release graph", () => {
  assert.deepEqual(workflow.on, { push: { tags: ["v0.1.0"] } });
  assert.deepEqual(workflow.permissions, { contents: "read" });
  assert.deepEqual(workflow.concurrency, { group: "nexcab-first-release", "cancel-in-progress": false });
  assert.deepEqual(Object.keys(workflow.jobs), ["gate", "linux", "windows", "publish"]);
  const { gate, linux, windows, publish } = workflow.jobs;
  for (const term of [
    "github.event_name == 'push'", "github.ref == 'refs/tags/v0.1.0'", "github.ref_protected",
    "github.event.created", "!github.event.deleted", "!github.event.forced",
    "github.event.repository.fork == false", "github.event.repository.private == false",
    "github.repository == vars.NEXCAB_RELEASE_REPOSITORY",
    "github.repository_id == vars.NEXCAB_RELEASE_REPOSITORY_ID",
    "github.actor_id == vars.NEXCAB_RELEASE_OWNER_ID", "github.sha == vars.NEXCAB_RELEASE_WORKFLOW_COMMIT",
  ]) assert.ok(gate.if.includes(term), term);
  assert.deepEqual(gate.outputs, {
    draft: "${{ steps.gate.outputs.draft }}", tree: "${{ steps.gate.outputs.tree }}",
    attempt: "${{ steps.gate.outputs.attempt }}",
  });
  for (const [platform, job] of [["linux", linux], ["windows", windows]]) {
    assert.deepEqual(job, {
      needs: "gate", permissions: writePermissions, uses: "./.github/workflows/package.yml",
      with: { platform, draft: "${{ needs.gate.outputs.draft }}", tree: "${{ needs.gate.outputs.tree }}",
        attempt: "${{ needs.gate.outputs.attempt }}" },
    });
    assert.ok(fs.statSync(path.join(root, job.uses)).isFile());
  }
  assert.deepEqual(publish.needs, ["gate", "linux", "windows"]);
  assert.deepEqual(publish.env, {
    RELEASE_DRAFT: "${{ needs.gate.outputs.draft }}", RELEASE_TREE: "${{ needs.gate.outputs.tree }}",
    RELEASE_ATTEMPT: "${{ needs.gate.outputs.attempt }}",
    LINUX_SHA256: "${{ needs.linux.outputs.digest }}", LINUX_BYTES: "${{ needs.linux.outputs.bytes }}",
    LINUX_ATTEMPT: "${{ needs.linux.outputs.attempt }}",
    WINDOWS_SHA256: "${{ needs.windows.outputs.digest }}", WINDOWS_BYTES: "${{ needs.windows.outputs.bytes }}",
    WINDOWS_ATTEMPT: "${{ needs.windows.outputs.attempt }}",
  });
  assert.deepEqual(workflow.env, {
    GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.autocrlf", GIT_CONFIG_VALUE_0: "false", GIT_TERMINAL_PROMPT: "0",
    TRUSTED_REPOSITORY: "${{ vars.NEXCAB_RELEASE_REPOSITORY }}",
    TRUSTED_REPOSITORY_ID: "${{ vars.NEXCAB_RELEASE_REPOSITORY_ID }}",
    TRUSTED_OWNER_ID: "${{ vars.NEXCAB_RELEASE_OWNER_ID }}",
    TRUSTED_TAG_RULES: "${{ vars.NEXCAB_RELEASE_TAG_RULES }}",
    FROZEN_COMMIT: "${{ vars.NEXCAB_RELEASE_WORKFLOW_COMMIT }}",
  });
});

test("the documented push selects only the exact tag and one trusted push address", () => {
  const guide = fs.readFileSync(path.join(root, "scripts/release/README.md"), "utf8");
  const push = guide.split(/\r?\n/).map((line) => line.trim()).filter((line) => /^git push\b/.test(line));
  assert.deepEqual(push, ["git push --no-follow-tags origin refs/tags/v0.1.0:refs/tags/v0.1.0"]);
  assert.ok(guide.includes("git remote get-url --all origin"));
  assert.ok(guide.includes('test "$(git remote get-url --push --all origin | wc -l)" -eq 1'));
});

test("write-capable token goes only to controller steps on the verified public source", () => {
  const { gate, publish } = workflow.jobs;
  const [gateCheckout, gateNode, version, open] = gate.steps;
  const [rounds, publishCheckout, publishNode, checkTree, fetch, prepare, verify, complete] = publish.steps;
  assert.deepEqual(gateCheckout, publishCheckout);
  assert.deepEqual(gateNode, publishNode);
  assert.deepEqual(gateNode.with, { "node-version": "24.21.0", "package-manager-cache": false, token: "" });
  assert.match(gateNode.uses, /^actions\/setup-node@[a-f0-9]{40}$/);
  assert.match(gateCheckout.run, /git .*fetch --no-tags/);
  assert.match(gateCheckout.run, /git cat-file -t refs\/tags\/v0\.1\.0/);
  assert.match(gateCheckout.run, /git checkout --quiet --detach "\$GITHUB_SHA"/);
  assert.match(version.run, /node scripts\/checks\/versions\.js --mode tag --tag v0\.1\.0/);
  assert.match(checkTree.run, /git rev-parse 'HEAD\^\{tree\}'/);
  assert.equal(open.id, "gate");
  assert.deepEqual(open.env, token);
  assert.deepEqual(fetch.env, { ...token, BUNDLE_DIR: "${{ runner.temp }}/originals" });
  assert.deepEqual(complete.env, { ...token, BUNDLE_DIR: "${{ runner.temp }}/verified/bundle" });
  for (const [step, command] of [[open, "gate"], [fetch, "fetch"], [complete, "publish"]]) {
    assert.equal(step.run, "env -u NODE_OPTIONS -u NODE_PATH node scripts/release/github.js " + command);
    assert.equal(step.if, undefined);
  }

  for (const job of [gate, publish]) {
    assert.equal(job["runs-on"], "ubuntu-24.04");
    assert.deepEqual(job.permissions, writePermissions);
    assert.equal(job.environment, undefined);
    assert.equal(job["continue-on-error"], undefined);
    for (const step of job.steps) {
      assert.equal(step["continue-on-error"], undefined);
      if (!step.run) continue;
      assert.doesNotMatch(step.run, /\$\{\{|\bgit\s+push\b|\bgh\s+release\b/);
      execFileSync("bash", ["--noprofile", "--norc", "-n"], { input: step.run });
    }
  }
  for (const step of [gateCheckout, gateNode, version, rounds, publishCheckout, publishNode, checkTree, prepare, verify]) {
    assert.doesNotMatch(JSON.stringify(step), /RELEASE_TOKEN|github\.token|\bsecrets\b/);
  }
  assert.doesNotMatch(JSON.stringify(workflow), /upload-artifact|download-artifact|actions\/cache|\bsecrets\b/);
});

test("publication requires offline inventory verification of original packages and both rebuild results", () => {
  const { publish } = workflow.jobs;
  const [, , , , fetch, prepare, verify, complete] = publish.steps;
  assert.match(fetch.run, /github\.js fetch$/);
  assert.ok(prepare.run.includes("docker compose -f scripts/build/compose.yaml build verify"));
  assert.ok(verify.run.includes("nexcab-verify:1 scripts/release/summary.js"));
  assert.match(verify.run, /scripts\/build\/package\.js"\)\.inputDigest\(true\)/);
  for (const option of ["--pull=never", "--network none", "--read-only", "--cap-drop ALL",
    "--security-opt no-new-privileges", '"$PWD:/src:ro"', '"$RUNNER_TEMP/originals:/in:ro"',
    '"$RUNNER_TEMP/verified:/out"']) {
    assert.ok(verify.run.includes(option), option);
  }
  for (const input of [
    '--channel release', '--version 0.1.0', '--commit "$GITHUB_SHA"', '--tree "$RELEASE_TREE"',
    '--linux /in/linux', '--windows /in/windows', '--linux-rebuild-proof "$LINUX_SHA256:$LINUX_BYTES"',
    '--windows-rebuild-proof "$WINDOWS_SHA256:$WINDOWS_BYTES"', '--rebuild-run "$GITHUB_RUN_ID:$GITHUB_RUN_ATTEMPT"',
    '--inputs-sha256 "$inputs"', '--out /out/bundle',
  ]) assert.ok(verify.run.includes(input), input);
  assert.match(complete.run, /github\.js publish$/);
});

test("a complete retry requires fresh authorization and both platforms to finish in the same attempt", () => {
  const packageWorkflow = parse(fs.readFileSync(path.join(root, ".github/workflows/package.yml"), "utf8"));
  const compare = packageWorkflow.jobs.compare.steps[0].run;
  const publish = workflow.jobs.publish.steps[0].run;
  function result(run, env) {
    const shell = spawnSync("bash", ["--noprofile", "--norc", "-e", "-c", run], {
      env: { PATH: process.env.PATH, GITHUB_RUN_ATTEMPT: "2", ...env },
    });
    assert.ifError(shell.error);
    return shell.status;
  }
  assert.equal(result(compare, { FIRST_ROUND_ATTEMPT: "2" }), 0);
  assert.equal(result(compare, { FIRST_ROUND_ATTEMPT: "1" }), 1);
  const current = { RELEASE_ATTEMPT: "2", LINUX_ATTEMPT: "2", WINDOWS_ATTEMPT: "2" };
  assert.equal(result(publish, current), 0);
  for (const key of Object.keys(current)) {
    assert.equal(result(publish, { ...current, [key]: "1" }), 1, key);
    assert.equal(result(publish, { ...current, [key]: "" }), 1, key);
  }
});
