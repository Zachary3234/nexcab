"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { context, client, draftBundle, perform, main } = require("../../scripts/release/github.js");
const { verifyCustody } = require("../../scripts/release/custody.js");
const { fixture, sha } = require("./custody-fixture.js");

const tag = "v0.1.0";
const ref = `refs/tags/${tag}`;
const head = "e".repeat(40);
const packagePath = ".github/workflows/package.yml";
const workflowRoute = "/actions/workflows/package.yml";
const runsRoute = "/actions/workflows/2/runs?per_page=100";
const runRoute = "/actions/runs/456";
const attemptRoute = `${runRoute}/attempts/1`;

function example(t, phase, resume = false) {
  const { packet, request, assets, binding } = fixture(phase);
  const { source_commit: commit, source_tree: tree } = binding;
  if (resume) {
    packet.draft_release_id = "999";
    packet.ledger = JSON.stringify({ ...JSON.parse(packet.ledger), state: "partial" });
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "release-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const folder = path.join(dir, "bundle");
  fs.mkdirSync(folder);
  for (const [name, bytes] of assets) fs.writeFileSync(path.join(folder, name), bytes);
  const raw = JSON.stringify(packet);
  const checked = verifyCustody(raw, sha(raw), request, folder);
  const env = {
    GITHUB_ACTIONS: "true", GITHUB_SERVER_URL: "https://github.com", GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_REF: "refs/heads/main", GITHUB_REF_PROTECTED: "true", GITHUB_WORKFLOW_SHA: head, GITHUB_SHA: head,
    GITHUB_WORKFLOW_REF: "owner/name/.github/workflows/release.yml@refs/heads/main",
    TRUSTED_WORKFLOW_COMMIT: head, GITHUB_REPOSITORY: "owner/name", GITHUB_REPOSITORY_ID: "123",
    TRUSTED_REPOSITORY: "owner/name", TRUSTED_REPOSITORY_ID: "123", CONTROL_COMMIT: packet.control_commit,
    REPOSITORY_VISIBILITY: phase === "activate" ? "public" : "private",
    PHASE: phase, PACKAGE_RUN: "456", MANIFEST_SHA256: request.manifest_sha256, CUSTODY: raw, CUSTODY_SHA256: sha(raw),
    RUNNER_TEMP: dir, GITHUB_OUTPUT: path.join(dir, "out"),
  };
  const tagged = { ref, object: { type: "commit", sha: commit } };
  const active = phase === "activate";
  const draft = { id: 999, tag_name: tag, target_commitish: commit, name: tag, body: "", draft: true, prerelease: false };
  const fileList = [];
  const rules = (id, ...types) => ({ id, updated_at: "2026-12-20T00:00:00Z", target: "tag", enforcement: "active",
    conditions: { ref_name: { include: ["refs/tags/v*"], exclude: [] } }, rules: types.map((type) => ({ type })) });
  const accepted = { id: 456, run_attempt: 1, workflow_id: 2, path: `${packagePath}@main`,
    event: "workflow_dispatch", status: "completed", conclusion: "success", repository: { id: 123 },
    head_repository: { id: 123 }, head_branch: "main", head_sha: commit };
  const latest = { ...accepted, run_attempt: 2, conclusion: "failure" };
  const data = {
    "": { id: 123, full_name: "owner/name", fork: false, default_branch: "main", private: !active,
      visibility: active ? "public" : "private" },
    "/branches/main": { commit: { sha: head }, protected: true },
    "/rules/branches/main?per_page=100": [{ type: "deletion" }, { type: "non_fast_forward" }],
    "/rulesets/11": rules(11, "creation"), "/rulesets/12": rules(12, "update", "deletion"),
    [attemptRoute]: accepted,
    [runRoute]: latest,
    [workflowRoute]: { id: 2, path: packagePath, state: active ? "disabled_manually" : "active" },
    [runsRoute]: { total_count: 2, workflow_runs: [
      latest, { ...accepted, id: 123, conclusion: "cancelled" },
    ] },
    [`/git/commits/${commit}`]: { sha: commit, tree: { sha: tree } },
    [`/compare/${commit}...${head}`]: { status: "ahead", merge_base_commit: { sha: commit } },
    [`/contents/Cargo.lock?ref=${commit}`]: {
      type: "file", path: "Cargo.lock", encoding: "base64", content: Buffer.from("synthetic Cargo.lock").toString("base64"),
      size: Buffer.byteLength("synthetic Cargo.lock"),
    },
    "/actions/artifacts?per_page=100": { total_count: 0, artifacts: [] },
    "/actions/runs/456/artifacts?per_page=100": { total_count: 2, artifacts: [
      { id: 789, name: "nexcab-release-456-1", expired: false, digest: packet.artifact_digest },
      { id: 790, name: "nexcab-release-456-2", expired: false, digest: "sha256:" + sha("other attempt") },
    ] },
    [`/git/matching-refs/tags/${tag}`]: phase === "tag" ? [] : [tagged],
    "/releases?per_page=100": active || resume ? [draft] : [],
    "/releases/999": draft, "/releases/999/assets?per_page=100": fileList,
    [`/releases/tags/${tag}`]: draft,
  };
  function add(name, bytes) {
    const id = fileList.length + 1;
    fileList.push({ name, id, state: "uploaded", size: bytes.length, digest: "sha256:" + sha(bytes) });
    data[`/releases/assets/${id}`] = Buffer.from(bytes);
  }
  if (active) for (const [name, bytes] of assets) add(name, bytes);
  if (resume) add(...assets.entries().next().value);
  const changes = [], reads = [];
  async function api(route, options = {}) {
    const { method = "GET", json, privileged, upload } = options;
    if (method === "GET") {
      reads.push({ route, ...options });
      assert.ok(Object.hasOwn(data, route), route);
      return data[route];
    }
    assert.equal(privileged, true);
    changes.push([method, route]);
    if (route === "/git/refs") {
      assert.deepEqual(json, { ref, sha: commit });
      data[`/git/matching-refs/tags/${tag}`].push(tagged);
    } else if (route === "/releases") {
      assert.equal(json.draft, true);
      assert.equal(json.target_commitish, commit);
      return draft;
    } else if (route.startsWith("/releases/999/assets?name=")) {
      const name = route.split("=")[1];
      assert.deepEqual(upload, assets.get(name));
      assert.ok(!fileList.some((item) => item.name === name));
      add(name, upload);
    } else {
      assert.deepEqual([method, route, json], ["PATCH", "/releases/999", { draft: false }]);
      draft.draft = false;
      return draft;
    }
  }
  const run = (write = true, service = api) => perform(service, checked, head, write, () => {}, env.REPOSITORY_VISIBILITY);
  return { run, data, fileList, draft, changes, reads, env, api, checked };
}

test("read-only precheck never uses draft privileges or publishes", async (t) => {
  for (const phase of ["tag", "stage", "activate"]) {
    const { run, changes, reads } = example(t, phase);
    await run(false);
    assert.deepEqual(changes, []);
    assert.ok(reads.every(({ privileged }) => !privileged));
  }
});

test("each phase accepts the approved attempt and protected main path after a later attempt", async (t) => {
  for (const phase of ["tag", "stage", "activate"]) {
    const { data, run, reads, changes } = example(t, phase);
    assert.equal(data[runRoute].run_attempt, 2);
    for (const ref of [packagePath, `${packagePath}@main`, `${packagePath}@refs/heads/main`]) {
      data[attemptRoute].path = ref;
      await run(false);
    }
    assert.equal(reads.filter(({ route }) => route === attemptRoute).length, 3);
    assert.ok(reads.every(({ route }) => route !== runRoute));
    assert.deepEqual(changes, []);
  }
});

test("one protected tag, no overwrite on retry or after a competing writer", async (t) => {
  const { run, changes } = example(t, "tag");
  await run();
  await assert.rejects(run(), /tag state/);
  assert.deepEqual(changes, [["POST", "/git/refs"]]);
  const other = example(t, "tag");
  let queries = 0;
  await assert.rejects(other.run(true, (route, opts) =>
    route.includes("matching-refs") && ++queries > 1 ? [{ ref }] : other.api(route, opts)), /tag state/);
  assert.deepEqual(other.changes, []);
});

test("stage creates a private draft or resumes only the absent, verified files", async (t) => {
  for (const resume of [false, true]) {
    const { run, draft, changes, fileList } = example(t, "stage", resume);
    await run();
    assert.equal(changes.length, resume ? 5 : 7);
    assert.equal(fileList.length, 6);
    assert.equal(draft.draft, true);
    assert.ok(changes.every(([method]) => method === "POST"));
  }
});

test("a lost response preserves partial state without replay", async (t) => {
  const { api, changes, run, fileList } = example(t, "stage");
  await assert.rejects(run(true, async (route, options) => {
    const result = await api(route, options);
    if (options?.upload) throw new Error("lost");
    return result;
  }), /lost/);
  assert.equal(changes.length, 2);
  assert.equal(fileList.length, 1);
});

test("activation verifies the draft, patches once, then reads all files anonymously", async (t) => {
  const { run, changes, reads } = example(t, "activate");
  await run();
  await run();
  assert.deepEqual(changes, [["PATCH", "/releases/999"]]);
  assert.equal(reads.filter(({ asset, publicRead, privileged }) => asset && publicRead && !privileged).length, 12);
});

test("remote protection, identity, provenance, version, ledger and byte conflicts stop before mutation", async (t) => {
  for (const mutate of [
    (d) => { d[""].id++; }, (d) => { d[""].fork = true; }, (d) => { d[""].private = true; },
    (d) => { d["/branches/main"].commit.sha = "f".repeat(40); },
    (d) => { d["/rules/branches/main?per_page=100"].pop(); },
    (d) => { d["/rulesets/11"].conditions.ref_name.exclude.push(ref); },
    (d) => { d["/rulesets/12"].enforcement = "evaluate"; }, (d) => { d["/rulesets/12"].bypass_actors = [{}]; },
    (d) => { d["/rulesets/12"].rules.pop(); }, (d) => { d["/rulesets/12"].rules.push({ type: "creation" }); },
    (d) => { d[attemptRoute].head_repository.id++; }, (d) => { d[attemptRoute].run_attempt++; },
    (d) => { d[attemptRoute].workflow_id++; }, (d) => { d[attemptRoute].status = "in_progress"; },
    (d) => { d[attemptRoute].event = "push"; }, (d) => { d[attemptRoute].conclusion = "failure"; },
    (d) => { d[attemptRoute].path = `${packagePath}@topic`; },
    (d) => { d[attemptRoute].path = ".github/workflows/other.yml@main"; },
    (d) => { d[attemptRoute].head_branch = "topic"; }, (d) => { d[attemptRoute].head_sha = head; },
    (d) => { d[workflowRoute].path = ".github/workflows/other.yml"; },
    (d) => { d[`/git/commits/${"c".repeat(40)}`].tree.sha = head; },
    (d) => { d[`/compare/${"c".repeat(40)}...${head}`].status = "diverged"; },
    (d) => { d["/actions/artifacts?per_page=100"].total_count++; },
    (d) => { d["/rulesets/11"].updated_at = "2026-12-22T00:00:00Z"; },
    (d) => { d["/rulesets/11"].bypass_actors = []; },
    (d) => { d["/rulesets/11"].rules.push({ type: "update" }); },
    (d) => { d[`/contents/Cargo.lock?ref=${"c".repeat(40)}`].size++; },
    (d) => { d[`/contents/Cargo.lock?ref=${"c".repeat(40)}`].content = "Zm9v"; },
    (d) => { d[`/git/matching-refs/tags/${tag}`][0].object.sha = head; },
    (d) => { d["/releases?per_page=100"].pop(); }, (d) => { d["/releases/999"].body = "unapproved"; },
    (d) => { d["/releases/999/assets?per_page=100"].pop(); },
    (d) => { d["/releases/999/assets?per_page=100"][0].name = "extra"; },
    (d) => { d["/releases/999/assets?per_page=100"].push(d["/releases/999/assets?per_page=100"][0]); },
    (d) => { d["/releases/assets/1"][0] ^= 1; },
  ]) {
    const { data, run, changes } = example(t, "activate");
    mutate(data);
    await assert.rejects(run(), undefined, String(mutate));
    assert.deepEqual(changes, []);
  }
  const partial = example(t, "stage", true);
  partial.fileList[0].size++;
  await assert.rejects(partial.run(), /conflicting/);
  assert.deepEqual(partial.changes, []);
  const unknown = example(t, "tag");
  await assert.rejects(unknown.run(true, (route, opts) =>
    route.includes("matching-refs") ? Promise.reject(new Error("not authorized")) : unknown.api(route, opts)));
  assert.deepEqual(unknown.changes, []);
});

test("tag and stage still require the accepted private artifact", async (t) => {
  for (const phase of ["tag", "stage"]) {
    for (const mutate of [
      (group) => { group.artifacts[0].expired = true; },
      (group) => { group.artifacts[0].digest = sha("other"); },
      (group) => { group.total_count++; },
    ]) {
      const { data, run, changes } = example(t, phase);
      mutate(data["/actions/runs/456/artifacts?per_page=100"]);
      await assert.rejects(run(), /release artifact/);
      assert.deepEqual(changes, []);
    }
  }
});

test("private activation verifies the exact draft without an Actions bundle or a writer", async (t) => {
  const { env, data, checked, api, run, reads, changes } = example(t, "activate");
  env.REPOSITORY_VISIBILITY = "private";
  Object.assign(data[""], { visibility: "private", private: true });
  delete data["/actions/runs/456/artifacts?per_page=100"];
  await main("select", env);
  assert.equal(fs.readFileSync(env.GITHUB_OUTPUT, "utf8"), `pin=${env.CUSTODY_SHA256}\n`);
  const folder = path.join(env.RUNNER_TEMP, "draft");
  await draftBundle(api, checked, folder, "private");
  const copied = verifyCustody(env.CUSTODY, env.CUSTODY_SHA256, context(env), folder);
  assert.deepEqual(copied.assets, checked.assets);
  await run(false);
  await assert.rejects(run(), /read-only/);
  assert.deepEqual(changes, []);
  assert.equal(reads.filter(({ asset }) => asset).length, 6);
  assert.ok(reads.every(({ privileged }) => !privileged));
});

test("activation refuses remaining controlled rounds, unknown artifacts and unbound draft assets", async (t) => {
  for (const name of ["nexcab-release-456-1", "nexcab-candidate-111-1-windows-1",
    "nexcab-release-987-2-linux-2", "unknown"]) {
    const { data, run, changes } = example(t, "activate");
    data["/actions/artifacts?per_page=100"] = { total_count: 1, artifacts: [{ expired: false, name }] };
    await assert.rejects(run(), /artifact visibility/);
    assert.deepEqual(changes, []);
  }
  for (const mutate of [
    (scene) => { scene.fileList[0].name = "../untrusted"; },
    (scene) => { scene.fileList[1].id = scene.fileList[0].id; },
    (scene) => { scene.fileList.pop(); },
    (scene) => { scene.draft.id++; },
    (scene) => { scene.data["/releases/assets/1"][0] ^= 1; },
  ]) {
    const scene = example(t, "activate");
    mutate(scene);
    await assert.rejects(draftBundle(scene.api, scene.checked, path.join(scene.env.RUNNER_TEMP, "draft"), "public"));
    assert.deepEqual(scene.changes, []);
    assert.equal(fs.existsSync(path.join(scene.env.RUNNER_TEMP, "untrusted")), false);
  }
});

test("private precheck stops before reading draft assets until package runs and historical reruns finish", async (t) => {
  for (const status of ["queued", "in_progress", "waiting", "unknown"]) {
    const { data, api, checked, env, changes, reads } = example(t, "activate");
    Object.assign(data[""], { visibility: "private", private: true });
    const run = data[runsRoute].workflow_runs[1];
    Object.assign(run, { status, run_attempt: 2, conclusion: null });
    await assert.rejects(draftBundle(api, checked, path.join(env.RUNNER_TEMP, "draft"), "private"), /not drained/);
    assert.ok(reads.every(({ route }) => !route.startsWith("/releases/")));
    assert.deepEqual(changes, []);
  }
});

test("public activation requires the manually disabled workflow and a complete run inventory", async (t) => {
  for (const mutate of [
    (d) => { d[workflowRoute].state = "active"; },
    (d) => { delete d[workflowRoute].state; },
    (d) => { d[runsRoute].total_count++; },
    (d) => { d[runsRoute].workflow_runs[1].id = 456; },
    (d) => { d[runsRoute] = { total_count: 0, workflow_runs: [] }; },
    (d) => { d[runsRoute].workflow_runs[0].conclusion = null; },
  ]) {
    const { data, run, changes, reads } = example(t, "activate");
    mutate(data);
    await assert.rejects(run(), /disabled|not drained/);
    assert.ok(reads.every(({ route }) => route !== "/actions/artifacts?per_page=100"));
    assert.deepEqual(changes, []);
  }
});

test("public activation stops if packaging resumes after the first inventory check", async (t) => {
  const scene = example(t, "activate");
  await assert.rejects(scene.run(true, (route, options) => {
    if (route === "/releases/999" && options?.privileged) {
      scene.data[workflowRoute].state = "active";
    }
    return scene.api(route, options);
  }), /must remain disabled/);
  assert.deepEqual(scene.changes, []);
});

test("activation rechecks the global artifact boundary immediately before exposure", async (t) => {
  const scene = example(t, "activate");
  let calls = 0;
  await assert.rejects(scene.run(true, (route, options) => {
    if (route === "/actions/artifacts?per_page=100" && ++calls === 2) {
      return { total_count: 1, artifacts: [{ name: "nexcab-release-123-1", expired: false }] };
    }
    return scene.api(route, options);
  }), /artifact visibility/);
  assert.deepEqual(scene.changes, []);
});

test("a scoped dispatch selects the exact artifact and requires an identical second approval", async (t) => {
  const { env } = example(t, "tag");
  await main("select", env);
  assert.equal(fs.readFileSync(env.GITHUB_OUTPUT, "utf8"), `artifact=789\npin=${env.CUSTODY_SHA256}\n`);
  for (const change of [
    { GITHUB_ACTIONS: "false" }, { GITHUB_EVENT_NAME: "push" }, { GITHUB_REF_PROTECTED: "false" },
    { GITHUB_WORKFLOW_REF: "" }, { GITHUB_REPOSITORY_ID: "12" }, { TRUSTED_WORKFLOW_COMMIT: "" },
    { PHASE: "latest" }, { PACKAGE_RUN: "1\nother=x" }, { PACKAGE_RUN: "0" }, { MANIFEST_SHA256: "" },
    { CONTROL_COMMIT: "main" }, { CUSTODY_SHA256: sha("different") }, { CUSTODY: env.CUSTODY + "\n" },
  ]) assert.throws(() => context({ ...env, ...change }));
  await assert.rejects(main("write", { ...env, PRECHECK_PIN: sha("old") }), /verification/);
  await assert.rejects(main("write", { ...env, PRECHECK_PIN: env.CUSTODY_SHA256 }), /permission/);
  await assert.rejects(main("verify", { ...env, PUBLISH_TOKEN: "unexpected" }), /permission/);
});

test("API client separates read, upload and anonymous credentials and drops auth on redirects", async () => {
  const calls = [];
  const send = client("owner/name", "read", "write", async (url, options) => {
    calls.push({ url, ...options });
    if (url.includes("assets/1")) return new Response(null, { status: 302, headers: {
      location: "https://release-assets.githubusercontent.com/temporary",
    } });
    return new Response("{}", { status: options.method === "POST" ? 201 : 200 });
  });
  await send("/git/commits/1");
  await send("/releases/999/assets?name=a", { privileged: true, upload: Buffer.from("x"), method: "POST" });
  await send("/releases/assets/1", { privileged: true, asset: "a" });
  await send("", { publicRead: true, asset: "a" });
  assert.deepEqual(calls.map(({ headers }) => headers?.Authorization),
    ["Bearer read", "Bearer write", "Bearer write", undefined, undefined]);
  assert.equal(calls[1].url, "https://uploads.github.com/repos/owner/name/releases/999/assets?name=a");
  assert.equal(calls[4].url, "https://github.com/owner/name/releases/download/v0.1.0/a");
  await assert.rejects(send("/git/refs", { method: "POST" }), /permission/);
  for (const response of [new Response(null, { status: 403 }),
    new Response(null, { status: 302, headers: { location: "http://example.invalid" } }),
    new Response(null, { headers: { link: '<more>; rel="next"' } })]) {
    const reject = client("owner/name", "read", "", async () => response);
    await assert.rejects(reject("/example", { asset: "a" }), /failed|redirect|incomplete/);
  }
});
