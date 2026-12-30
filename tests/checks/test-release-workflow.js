"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { parse } = require("yaml");

const root = path.resolve(__dirname, "../..");
const workflow = parse(fs.readFileSync(path.join(root, ".github/workflows/release.yml"), "utf8"));

test("release requires a specific protected dispatch and explicit, serial phase", () => {
  assert.deepEqual(Object.keys(workflow.on), ["workflow_dispatch"]);
  const inputs = workflow.on.workflow_dispatch.inputs;
  assert.deepEqual(Object.keys(inputs).sort(), ["manifest_sha256", "phase", "run_id"]);
  assert.deepEqual(inputs.phase.options, ["tag", "stage", "activate"]);
  assert.ok(Object.values(inputs).every((value) => value.required && !value.default));
  assert.deepEqual(workflow.permissions, { contents: "read", actions: "read" });
  assert.deepEqual(workflow.concurrency, { group: "nexcab-first-release", "cancel-in-progress": false });
  const { verify, publish } = workflow.jobs;
  assert.deepEqual(Object.keys(workflow.jobs), ["verify", "publish"]);
  for (const term of ["github.event.repository.fork == false", "github.ref_protected", "refs/heads/main",
    "github.workflow_sha == github.sha", "vars.NEXCAB_RELEASE_REPOSITORY_ID", "vars.NEXCAB_RELEASE_WORKFLOW_COMMIT"]) {
    assert.ok(verify.if.includes(term), term);
  }
  assert.equal(verify.environment, "nexcab-release-review");
  assert.equal(publish.needs, "verify");
  assert.equal(workflow.env.REPOSITORY_VISIBILITY, "${{ github.event.repository.visibility }}");
  assert.equal(publish.if,
    "needs.verify.result == 'success' && (inputs.phase != 'activate' || github.event.repository.visibility == 'public')");
  assert.equal(publish.environment, "nexcab-release-${{ inputs.phase }}");
  assert.equal(publish.steps.at(-1).env.PRECHECK_PIN, "${{ needs.verify.outputs.pin }}");
  assert.equal(verify.outputs.pin, "${{ steps.select.outputs.pin }}");
  assert.doesNotMatch(JSON.stringify(verify), /PUBLISH_TOKEN|secrets\.NEXCAB_RELEASE_TOKEN/);
  assert.doesNotMatch(JSON.stringify(publish.steps.slice(0, -1)), /PUBLISH_TOKEN|secrets\.NEXCAB_RELEASE_TOKEN/);
  assert.equal(publish.steps.at(-1).env.PUBLISH_TOKEN, "${{ secrets.NEXCAB_RELEASE_TOKEN }}");
});

test("both jobs verify pinned controller bytes and obtain the same approved artifact without a checkout", () => {
  for (const [id, job] of Object.entries(workflow.jobs)) {
    assert.equal(job["runs-on"], "ubuntu-24.04");
    assert.equal(job.permissions, undefined);
    assert.equal(job.steps.length, 5);
    const [node, tools, select, download, run] = job.steps;
    assert.equal(node.uses, "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce");
    assert.deepEqual(node.with, { "node-version": "24.21.0", "package-manager-cache": false });
    assert.equal(download.uses, "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333");
    assert.equal(download.if, "inputs.phase != 'activate'");
    assert.equal(run.env.DRAFT_READER, "${{ inputs.phase == 'activate' && secrets.NEXCAB_RELEASE_READER || '' }}");
    assert.doesNotMatch(JSON.stringify(job.steps.slice(0, -1)), /NEXCAB_RELEASE_READER/);
    assert.deepEqual(download.with, {
      "github-token": "${{ github.token }}", "run-id": "${{ inputs.run_id }}",
      "artifact-ids": "${{ steps.select.outputs.artifact }}", path: "${{ runner.temp }}/bundle",
      "merge-multiple": true, "digest-mismatch": "error",
    });
    assert.match(tools.run, /github\.js custody\.js/);
    assert.match(tools.run, /ref=\$CONTROL_COMMIT/);
    assert.match(tools.run, /sha256sum --strict --check -/);
    for (const script of ["github.js", "custody.js"]) {
      assert.ok(fs.statSync(path.join(root, "scripts/release", script)).isFile());
    }
    for (const step of [tools, select, run]) {
      assert.equal(step["continue-on-error"], undefined);
      assert.doesNotMatch(step.run, /\$\{\{|checkout|npm|cargo|bundle\/|tar |zip /);
      execFileSync("bash", ["-n"], { input: step.run });
    }
    for (const step of [select, run]) {
      assert.equal(step.env.CUSTODY, "${{ secrets.NEXCAB_RELEASE_PACKET }}");
      assert.equal(step.env.CUSTODY_SHA256, "${{ vars.NEXCAB_RELEASE_PACKET_SHA256 }}");
      assert.match(step.run, /node "\$RUNNER_TEMP\/control\/github\.js"/);
    }
    assert.equal(select.id, "select");
    assert.ok(run.run.endsWith(id === "verify" ? " verify" : " write"));
  }
});
