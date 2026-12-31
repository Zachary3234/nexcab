"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { test } = require("node:test");
const { context, client, main } = require("../../scripts/release/github.js");
const { ArchiveFixture } = require("./fixtures.js");

const tag = "v0.1.0";
const ref = `refs/tags/${tag}`;
const head = "c".repeat(40);
const tree = "a".repeat(40);
const repo = "owner/name";
const prefix = `/repos/${repo}`;
const now = Date.parse("2026-12-31T08:00:00.000Z");
const tagRoute = `/git/matching-refs/tags/${tag}`;
const runRoute = "/actions/runs/456/attempts/1";
const ciRoute = `/actions/workflows/2/runs?branch=main&event=push&head_sha=${head}&per_page=100`;
const rulesRoute = "/rules/branches/main?per_page=100";
const releaseRoute = "/releases/999";
const assetsRoute = `${releaseRoute}/assets?per_page=100`;
const releaseList = "/releases?per_page=100";
const publicRoute = `/releases/tags/${tag}`;
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const stamp = "2026-12-29T07:00:00Z";

function scenario(t, hasDraft = false) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-release-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = (name) => path.join(directory, name);
  const repository = { id: 123, full_name: repo, private: false, fork: false, visibility: "public", default_branch: "main" };
  const event = { repository, ref, before: "0".repeat(40), after: head, created: true, deleted: false, forced: false,
    sender: { id: 42 } };
  const rules = [
    { id: "11", updated_at: stamp, types: ["creation"] },
    { id: "12", updated_at: stamp, types: ["deletion", "update"] },
  ];
  const env = {
    GITHUB_ACTIONS: "true", GITHUB_SERVER_URL: "https://github.com", GITHUB_EVENT_NAME: "push", GITHUB_REF: ref,
    GITHUB_REF_PROTECTED: "true", GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/release.yml@${ref}`,
    GITHUB_WORKFLOW_SHA: head, GITHUB_SHA: head, FROZEN_COMMIT: head,
    GITHUB_REPOSITORY: repo, TRUSTED_REPOSITORY: repo, GITHUB_REPOSITORY_ID: "123", TRUSTED_REPOSITORY_ID: "123",
    GITHUB_ACTOR_ID: "42", TRUSTED_OWNER_ID: "42", GITHUB_ACTOR: "owner", GITHUB_TRIGGERING_ACTOR: "owner",
    GITHUB_RUN_ID: "456", GITHUB_RUN_ATTEMPT: "1", TRUSTED_TAG_RULES: JSON.stringify(rules),
    GITHUB_EVENT_PATH: file("event.json"), GITHUB_OUTPUT: file("out"), RELEASE_TOKEN: "workflow-token",
    RELEASE_DRAFT: "999", RELEASE_TREE: tree, RELEASE_ATTEMPT: "1", BUNDLE_DIR: file("bundle"),
  };
  fs.writeFileSync(env.GITHUB_EVENT_PATH, JSON.stringify(event));
  const exact = (rule) => ({
    id: Number(rule.id), updated_at: rule.updated_at, target: "tag", enforcement: "active",
    conditions: { ref_name: { include: ["refs/tags/v*"], exclude: [] } },
    rules: rule.types.map((type) => ({ type })),
  });
  const release = { id: 999, tag_name: tag, name: tag, target_commitish: "main", draft: true, prerelease: false,
    body: `NexCab draft 123/456/${head}/${tree}` };
  const ci = { id: 777, workflow_id: 2, event: "push", head_branch: "main", head_sha: head,
    status: "completed", conclusion: "success", repository, head_repository: repository };
  const run = { id: 456, run_attempt: 1, workflow_id: 1, event: "push", head_sha: head, status: "in_progress",
    actor: { id: 42 }, triggering_actor: { id: 42 }, repository, head_repository: repository,
    run_started_at: "2026-12-31T07:50:00Z" };
  const data = {
    "": repository, "/branches/main": { protected: true, commit: { sha: head } },
    [rulesRoute]: [{ type: "deletion" }, { type: "non_fast_forward" }],
    "/rulesets/11": exact(rules[0]), "/rulesets/12": exact(rules[1]),
    [tagRoute]: [{ ref, object: { type: "commit", sha: head } }],
    [`/git/commits/${head}`]: { sha: head, tree: { sha: tree } },
    "/actions/workflows/release.yml": { id: 1, path: ".github/workflows/release.yml" },
    "/actions/workflows/ci.yml": { id: 2, path: ".github/workflows/ci.yml" },
    [runRoute]: run, [ciRoute]: { total_count: 1, workflow_runs: [ci] },
    [releaseList]: hasDraft ? [release] : [], [releaseRoute]: release, [publicRoute]: release,
    [assetsRoute]: [],
  };
  const parts = new Map();
  const all = new Map();
  const manifest = {
    channel: "release", version: "0.1.0", source_commit: head, source_tree: tree, release_authorized: false,
    dirty: false, packages: [],
  };
  for (const [platform, extension] of [["linux", "tar.gz"], ["windows", "zip"]]) {
    const name = `nexcab-0.1.0-${platform}-x86_64.${extension}`;
    const bytes = Buffer.from(`completely synthetic ${platform} archive\0`);
    const digest = hash(bytes);
    const sidecar = Buffer.from(`${digest}  ${name}\n`);
    const files = new Map([[name, bytes], [name + ".sha256", sidecar]]);
    const dir = file(platform);
    const rebuild = file(platform + "-rebuild");
    for (const folder of [dir, rebuild]) {
      fs.mkdirSync(folder);
      for (const [filename, content] of files) fs.writeFileSync(path.join(folder, filename), content);
    }
    parts.set(platform, { dir, rebuild, files, name });
    for (const [filename, content] of files) all.set(filename, content);
    env[`${platform.toUpperCase()}_SHA256`] = digest;
    env[`${platform.toUpperCase()}_BYTES`] = String(bytes.length);
    manifest.packages.push({
      version: "0.1.0", arch: "x86_64", path: name, platform, sha256: digest, bytes: bytes.length,
      sidecar: { path: name + ".sha256", bytes: sidecar.length, sha256: hash(sidecar) },
      rebuild: { bytes: bytes.length, sha256: digest, identical: true, workflow_run_id: "456", workflow_run_attempt: "1" },
    });
  }
  fs.mkdirSync(env.BUNDLE_DIR);
  all.set("SHA256SUMS", Buffer.concat(manifest.packages.map(({ path: name }) => all.get(name + ".sha256"))));
  all.set("summary.json", Buffer.from(JSON.stringify(manifest)));
  for (const [name, bytes] of all) fs.writeFileSync(path.join(env.BUNDLE_DIR, name), bytes);

  const writes = [], reads = [];
  function add(name, bytes) {
    const id = data[assetsRoute].length + 1;
    data[assetsRoute].push({ name, id, state: "uploaded", size: bytes.length, digest: "sha256:" + hash(bytes) });
    data[`/releases/assets/${id}`] = Buffer.from(bytes);
  }
  function addPackages() {
    for (const { files } of parts.values()) {
      for (const [name, bytes] of files) add(name, bytes);
    }
  }
  async function fetchImpl(url, options) {
    const { pathname, search, hostname } = new URL(url);
    const authenticated = options.headers.Authorization !== undefined;
    const direct = pathname.startsWith(`/${repo}/releases/download/`);
    const route = pathname.slice(prefix.length) + search;
    if (options.method === "GET") {
      reads.push({ route, authenticated, hostname });
      if (direct) {
        assert.equal(hostname, "github.com");
        assert.equal(authenticated, false);
        const name = route.split("/").at(-1);
        const asset = data[assetsRoute].find((entry) => entry.name === name);
        return asset ? new Response(data[`/releases/assets/${asset.id}`]) : new Response(null, { status: 404 });
      }
      assert.ok(Object.hasOwn(data, route), route);
      const value = data[route];
      return Buffer.isBuffer(value) ? new Response(value) : Response.json(value);
    }
    assert.equal(options.headers.Authorization, "Bearer workflow-token");
    writes.push([options.method, route]);
    if (route === "/releases") {
      const json = JSON.parse(options.body);
      assert.equal(json.body, release.body);
      assert.equal(json.target_commitish, head);
      assert.equal(json.draft, true);
      data[releaseList].push(release);
      return Response.json(release, { status: 201 });
    }
    if (route.startsWith(releaseRoute + "/assets?name=")) {
      assert.equal(hostname, "uploads.github.com");
      const name = new URL(url).searchParams.get("name");
      assert.ok(!data[assetsRoute].some((asset) => asset.name === name));
      add(name, options.body);
      return Response.json({}, { status: 201 });
    }
    assert.deepEqual([options.method, route, JSON.parse(options.body)], ["PATCH", releaseRoute, { draft: false, body: "" }]);
    assert.equal(data[assetsRoute].length, 6);
    release.draft = false;
    release.body = "";
    return Response.json(release);
  }
  const exec = (mode, patch = {}, fetcher = fetchImpl, clock = () => now) =>
    main(mode, { ...env, ...patch }, fetcher, clock);
  return { data, release, exec, env, event, file, parts, all, manifest, writes, reads, add, addPackages, fetchImpl };
}

test("tag gate admits only the new protected lightweight release tag and obtains one bound draft", async (t) => {
  const s = scenario(t);
  await s.exec("gate");
  await s.exec("gate");
  assert.deepEqual(s.writes, [["POST", "/releases"]]);
  assert.equal(fs.readFileSync(s.env.GITHUB_OUTPUT, "utf8"),
    `draft=999\ntree=${tree}\nattempt=1\ndraft=999\ntree=${tree}\nattempt=1\n`);
  for (const patch of [
    { GITHUB_EVENT_NAME: "workflow_dispatch" }, { GITHUB_REF: "refs/heads/main" },
    { GITHUB_REF_PROTECTED: "false" }, { GITHUB_ACTOR_ID: "43" }, { GITHUB_TRIGGERING_ACTOR: "other" },
    { GITHUB_REPOSITORY_ID: "124" }, { GITHUB_WORKFLOW_SHA: tree }, { FROZEN_COMMIT: tree },
    { GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/package.yml@${ref}` }, { TRUSTED_TAG_RULES: "[]" },
  ]) assert.throws(() => context({ ...s.env, ...patch }, s.event), /untrusted|tag rules/);
  for (const patch of [
    { sender: { id: 43 } }, { created: false }, { deleted: true }, { forced: true },
    { before: head }, { after: tree }, { ref: "refs/tags/v0.1.1" },
  ]) assert.throws(() => context(s.env, { ...s.event, ...patch }), /untrusted tag push/);
});

test("gate rejects mutable tags, stale protection, changing sources and a newer unsuccessful CI run", async (t) => {
  for (const mutate of [
    (d) => { d[""].private = true; }, (d) => { d[""].fork = true; }, (d) => { d[""].id = 124; },
    (d) => { d[""].visibility = "internal"; }, (d) => { d["/branches/main"].commit.sha = tree; },
    (d) => { d[rulesRoute].pop(); }, (d) => { d["/rulesets/12"].updated_at = "2026-12-28T07:00:00Z"; },
    (d) => { d["/rulesets/12"].bypass_actors = [{ actor_id: 42 }]; },
    (d) => { d["/rulesets/12"].conditions.ref_name.exclude.push(ref); },
    (d) => { d["/rulesets/12"].rules.pop(); }, (d) => { d["/rulesets/12"].enforcement = "evaluate"; },
    (d) => { d[tagRoute][0].object.type = "tag"; }, (d) => { d[tagRoute][0].object.sha = tree; },
    (d) => { d[runRoute].triggering_actor.id++; }, (d) => { delete d[runRoute].triggering_actor; },
    (d) => { d[runRoute].run_attempt++; }, (d) => { d[runRoute].run_started_at = "2026-12-29T07:00:00Z"; },
    (d) => { d[ciRoute].workflow_runs[0].head_sha = tree; },
    (d) => { d[ciRoute].workflow_runs.unshift({ ...d[ciRoute].workflow_runs[0], status: "in_progress" }); d[ciRoute].total_count++; },
  ]) {
    const s = scenario(t);
    mutate(s.data);
    await assert.rejects(s.exec("gate"), undefined, String(mutate));
    assert.deepEqual(s.writes, []);
  }
});

test("rule pins contain only public revision metadata and visible immutability rules deny bypasses", async (t) => {
  const s = scenario(t);
  const [creation, immutable] = JSON.parse(s.env.TRUSTED_TAG_RULES);
  for (const invalid of [
    [{ ...creation, bypass_actors: [] }, immutable],
    [creation, { ...immutable, description: "extra" }],
    [{ ...creation, types: ["creation", "update"] }, immutable],
  ]) {
    await assert.rejects(s.exec("gate", { TRUSTED_TAG_RULES: JSON.stringify(invalid) }), /incomplete trusted tag rules/);
  }
  for (const bypasses of [[{ actor_id: 1234 }], null]) {
    s.data["/rulesets/12"].bypass_actors = bypasses;
    await assert.rejects(s.exec("gate"), /tag ruleset changed/);
  }
  assert.deepEqual(s.writes, []);
  s.data["/rulesets/11"].bypass_actors = [{ actor_id: 1234, actor_type: "User", bypass_mode: "always" }];
  s.data["/rulesets/12"].bypass_actors = [];
  await s.exec("gate");
  assert.equal(fs.readFileSync(s.env.GITHUB_OUTPUT, "utf8"), `draft=999\ntree=${tree}\nattempt=1\n`);
});

test("gate refuses drafts belonging to another source or run and already-public releases", async (t) => {
  for (const patch of [
    { body: `NexCab draft 123/456/${tree}/${tree}` },
    { body: `NexCab draft 123/457/${head}/${tree}` },
    { draft: false, body: "" }, { target_commitish: "unprotected" },
  ]) {
    const s = scenario(t, true);
    Object.assign(s.release, patch);
    await assert.rejects(s.exec("gate"), /release identity/);
    assert.deepEqual(s.writes, []);
  }
});

test("a full rerun rechecks the same run's partial draft and rejects outputs from an earlier attempt", async (t) => {
  const s = scenario(t, true);
  const linux = s.parts.get("linux");
  const attempt = { GITHUB_RUN_ATTEMPT: "2" };
  s.data["/actions/runs/456/attempts/2"] = { ...s.data[runRoute], run_attempt: 2 };
  s.add(linux.name, linux.files.get(linux.name));
  await s.exec("gate", attempt);
  assert.equal(fs.readFileSync(s.env.GITHUB_OUTPUT, "utf8"), `draft=999\ntree=${tree}\nattempt=2\n`);
  const restore = { ...attempt, PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.dir };
  await assert.rejects(s.exec("stage", restore), /gate result/);
  assert.deepEqual(s.writes, []);
  await s.exec("stage", { ...restore, RELEASE_ATTEMPT: "2" });
  await s.exec("compare", { ...restore, RELEASE_ATTEMPT: "2", PACKAGE_DIR: linux.rebuild });
  assert.equal(s.writes.length, 1);
  assert.match(s.writes[0][1], /\.sha256$/);

  s.data[assetsRoute][0].state = "starter";
  await assert.rejects(s.exec("gate", attempt), /incomplete release asset/);
  s.data[assetsRoute][0].state = "uploaded";
  s.add("SHA256SUMS", s.all.get("SHA256SUMS"));
  await assert.rejects(s.exec("gate", attempt), /summary files; reconcile manually/);
  assert.equal(s.writes.length, 1);
});

test("staging, independent byte comparison, fetch and publication use only the six original files", async (t) => {
  const s = scenario(t);
  await s.exec("gate");
  for (const [platform, { dir, rebuild }] of s.parts) {
    await s.exec("stage", { PACKAGE_PLATFORM: platform, PACKAGE_DIR: dir });
    const before = s.writes.length;
    await s.exec("compare", { PACKAGE_PLATFORM: platform, PACKAGE_DIR: rebuild });
    assert.equal(s.writes.length, before);
    assert.match(fs.readFileSync(s.env.GITHUB_OUTPUT, "utf8"),
      new RegExp(`digest=${s.env[platform.toUpperCase() + "_SHA256"]}\\nbytes=${s.env[platform.toUpperCase() + "_BYTES"]}\\n`));
  }
  const fetched = s.file("fetched");
  await s.exec("fetch", { BUNDLE_DIR: fetched });
  for (const [platform, { files }] of s.parts) {
    for (const [name, bytes] of files) assert.deepEqual(fs.readFileSync(path.join(fetched, platform, name)), bytes);
  }
  await s.exec("publish");
  assert.deepEqual(s.writes.map(([method]) => method), [...Array(7).fill("POST"), "PATCH"]);
  assert.equal(s.reads.filter(({ hostname, authenticated }) => hostname === "github.com" && !authenticated).length, 6);
  await assert.rejects(s.exec("publish"), /release identity/);
  assert.equal(s.writes.length, 8);
});

test("an uncertain upload keeps the original bytes and a same-attempt retry only fills the missing file", async (t) => {
  const s = scenario(t, true);
  const options = { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: s.parts.get("linux").dir };
  await assert.rejects(s.exec("stage", options, async (url, args) => {
    const response = await s.fetchImpl(url, args);
    if (args.method === "POST") throw new Error("lost");
    return response;
  }), /lost/);
  assert.equal(s.data[assetsRoute].length, 1);
  await s.exec("stage", options);
  await s.exec("stage", options);
  assert.equal(s.data[assetsRoute].length, 2);
  assert.equal(s.writes.length, 2);
});

test("parallel platform uploads may see only the other platform's expected files in progress", async (t) => {
  const s = scenario(t, true);
  const linux = s.parts.get("linux");
  const windows = s.parts.get("windows");
  const starter = { id: 99, name: windows.name, state: "starter", size: 0 };
  s.data[assetsRoute].push(starter);
  await s.exec("stage", { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.dir });
  await s.exec("compare", { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.rebuild });
  await assert.rejects(s.exec("stage", { PACKAGE_PLATFORM: "windows", PACKAGE_DIR: windows.dir }), /incomplete release asset/);
  await assert.rejects(s.exec("fetch", { BUNDLE_DIR: s.file("fetched") }), /incomplete release asset/);
  await assert.rejects(s.exec("publish"), /incomplete release asset/);
  starter.name = "unexpected";
  await assert.rejects(s.exec("compare", { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.rebuild }), /extra, duplicate/);
  assert.equal(s.writes.length, 2);
});

test("comparison and staging reject changed originals, wrong gate state and extra files without writing", async (t) => {
  const s = scenario(t, true);
  s.addPackages();
  const { rebuild, name } = s.parts.get("linux");
  const opts = { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: rebuild };
  await assert.rejects(s.exec("compare", { ...opts, RELEASE_TREE: head }), /gate result/);
  const changed = Buffer.from("other supposed build");
  fs.writeFileSync(path.join(rebuild, name), changed);
  fs.writeFileSync(path.join(rebuild, name + ".sha256"), `${hash(changed)}  ${name}\n`);
  await assert.rejects(s.exec("compare", opts), /rebuild or staged bytes differ/);
  await assert.rejects(s.exec("stage", opts), /existing asset differs/);
  fs.writeFileSync(path.join(rebuild, "extra"), "unapproved");
  await assert.rejects(s.exec("stage", opts), /directory contents/);
  assert.deepEqual(s.writes, []);
});

test("publication refuses missing, extra or changed assets and forged summary evidence", async (t) => {
  for (const mutate of [
    (s) => s.data[assetsRoute].pop(),
    (s) => s.add("unknown", Buffer.from("extra")),
    (s) => { s.data["/releases/assets/1"][0] ^= 1; },
    (s) => { s.env.LINUX_BYTES = "1"; },
    (s) => {
      s.manifest.packages[0].rebuild.workflow_run_attempt = "3";
      fs.writeFileSync(path.join(s.env.BUNDLE_DIR, "summary.json"), JSON.stringify(s.manifest));
    },
    (s) => {
      fs.writeFileSync(path.join(s.env.BUNDLE_DIR, "SHA256SUMS"), "unexpected checksums");
    },
  ]) {
    const s = scenario(t, true);
    s.addPackages();
    mutate(s);
    await assert.rejects(s.exec("publish"));
    assert.deepEqual(s.writes, []);
  }
});

test("fresh state checks stop a draft from publishing after its assets or frozen source drift", async (t) => {
  for (const mutate of [
    (s) => s.data[assetsRoute].pop(),
    (s) => { s.data["/branches/main"].commit.sha = tree; },
    (s) => { s.data[ciRoute].workflow_runs[0].conclusion = "failure"; },
  ]) {
    const s = scenario(t, true);
    s.addPackages();
    await assert.rejects(s.exec("publish", {}, async (url, args) => {
      const response = await s.fetchImpl(url, args);
      if (args.method === "POST" && url.endsWith("?name=summary.json")) mutate(s);
      return response;
    }));
    assert.ok(s.writes.every(([method]) => method === "POST"));
  }
});

test("a run that expires during the final gate check leaves no draft", async (t) => {
  const s = scenario(t);
  let searches = 0;
  let time = now;
  await assert.rejects(s.exec("gate", {}, async (url, args) => {
    if (url.endsWith(releaseList) && ++searches === 2) time = Date.parse("2026-12-31T13:50:00Z");
    return s.fetchImpl(url, args);
  }, () => time), /expired before mutation/);
  assert.deepEqual(s.writes, []);
});

test("an uncertain publication or failed public verification never triggers another write", async (t) => {
  for (const outcome of ["lost", "unreadable"]) {
    const s = scenario(t, true);
    s.addPackages();
    await assert.rejects(s.exec("publish", {}, async (url, args) => {
      if (outcome === "unreadable" && url.startsWith("https://github.com/")) {
        return new Response(null, { status: 404 });
      }
      const response = await s.fetchImpl(url, args);
      if (outcome === "lost" && args.method === "PATCH") throw new Error("lost response");
      return response;
    }), outcome === "lost" ? /outcome is uncertain.*Inspect the actual Release/ : /acknowledged but public verification failed/);
    assert.equal(s.release.draft, false);
    assert.deepEqual(s.writes.map(([method]) => method), ["POST", "POST", "PATCH"]);
    await assert.rejects(s.exec("publish"), /release identity/);
    assert.deepEqual(s.writes.map(([method]) => method), ["POST", "POST", "PATCH"]);
  }
});

test("anonymous downloads and storage redirects never carry a credential", async () => {
  const calls = [];
  const api = client(repo, "token", async (url, options) => {
    calls.push({ url, ...options });
    if (url.includes("assets/1")) return new Response(null, { status: 302, headers: {
      location: "https://release-assets.githubusercontent.com/redacted",
    } });
    return new Response("ok");
  });
  await api("/releases/assets/1", { asset: "a" });
  await api("", { asset: "a", anonymous: true });
  assert.deepEqual(calls.map(({ headers }) => headers?.Authorization), ["Bearer token", undefined, undefined]);
  assert.equal(calls[2].url, `https://github.com/${repo}/releases/download/${tag}/a`);
});

test("a full retry publishes both original archives through the offline summary CLI", async (t) => {
  const s = scenario(t);
  const inputs = hash("frozen build input fixture");
  async function buildPackage(platform) {
    const fixture = new ArchiveFixture(t);
    fixture.release.channel = "release";
    fixture.release.source_commit = head;
    const binary = Buffer.from("nexcab-summary-fixture:" + platform + ":valid");
    await fixture.package(platform, { binary, daemonBinary: binary, editProvenance(source) {
      source.inputs_sha256 = inputs;
    } });
    const [pkg] = fixture.release.packages;
    fs.writeFileSync(path.join(fixture.root, pkg.path + ".sha256"), pkg.sha256 + "  " + pkg.path + "\n");
    return { directory: fixture.root, name: pkg.path };
  }

  async function outputs(mode, options, keys) {
    const output = s.file(mode + "-output");
    fs.writeFileSync(output, "");
    await s.exec(mode, { ...options, GITHUB_OUTPUT: output });
    const lines = fs.readFileSync(output, "utf8").trim().split("\n");
    assert.equal(lines.length, keys.length);
    const values = Object.fromEntries(lines.map(line => line.split("=")));
    assert.deepEqual(Object.keys(values).sort(), keys);
    return values;
  }

  const initial = await outputs("gate", {}, ["attempt", "draft", "tree"]);
  const linux = await buildPackage("linux");
  await assert.rejects(s.exec("stage", {
    RELEASE_DRAFT: initial.draft, RELEASE_TREE: initial.tree, RELEASE_ATTEMPT: initial.attempt,
    PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.directory,
  }, async (url, options) => {
    const response = await s.fetchImpl(url, options);
    if (options.method === "POST") throw new Error("simulated lost upload response");
    return response;
  }), /simulated lost upload response/);
  assert.deepEqual(s.data[assetsRoute].map(({ name }) => name), [linux.name]);
  const firstAsset = { ...s.data[assetsRoute][0] };

  const GITHUB_RUN_ATTEMPT = "2";
  s.data["/actions/runs/456/attempts/2"] = { ...s.data[runRoute], run_attempt: 2 };
  const gate = await outputs("gate", { GITHUB_RUN_ATTEMPT }, ["attempt", "draft", "tree"]);
  assert.deepEqual(gate, { ...initial, attempt: GITHUB_RUN_ATTEMPT });
  const attempt = {
    GITHUB_RUN_ATTEMPT, RELEASE_ATTEMPT: gate.attempt, RELEASE_DRAFT: gate.draft, RELEASE_TREE: gate.tree,
  };

  const proofs = {};
  for (const platform of ["linux", "windows"]) {
    const original = await buildPackage(platform);
    const rebuilt = await buildPackage(platform);
    const platformOptions = { ...attempt, PACKAGE_PLATFORM: platform };
    await s.exec("stage", { ...platformOptions, PACKAGE_DIR: original.directory });
    const writeCount = s.writes.length;
    const comparison = await outputs("compare", { ...platformOptions, PACKAGE_DIR: rebuilt.directory }, ["bytes", "digest"]);
    assert.equal(s.writes.length, writeCount);
    proofs[platform.toUpperCase() + "_SHA256"] = comparison.digest;
    proofs[platform.toUpperCase() + "_BYTES"] = comparison.bytes;
  }
  assert.deepEqual(s.data[assetsRoute][0], firstAsset);
  assert.equal(s.writes.length, 5, "create the draft and upload four platform files exactly once");

  const fetched = s.file("fetched");
  await s.exec("fetch", { ...attempt, ...proofs, BUNDLE_DIR: fetched });
  const bundle = s.file("verified");
  const result = spawnSync(process.execPath, [
    "--require", path.join(__dirname, "fixtures/summary-inspection.cjs"),
    path.join(__dirname, "../../scripts/release/summary.js"),
    "--channel", "release", "--version", tag.slice(1), "--commit", head, "--tree", gate.tree,
    "--linux", path.join(fetched, "linux"), "--windows", path.join(fetched, "windows"),
    "--linux-rebuild-proof", proofs.LINUX_SHA256 + ":" + proofs.LINUX_BYTES,
    "--windows-rebuild-proof", proofs.WINDOWS_SHA256 + ":" + proofs.WINDOWS_BYTES,
    "--rebuild-run", s.env.GITHUB_RUN_ID + ":" + gate.attempt, "--inputs-sha256", inputs, "--out", bundle,
  ], { encoding: "utf8", timeout: 15_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);

  await s.exec("publish", { ...attempt, ...proofs, BUNDLE_DIR: bundle });
  assert.equal(s.release.draft, false);
  const published = s.data[assetsRoute];
  assert.equal(published.length, 6);
  assert.equal(s.writes.length, 8, "upload two summaries and publish once after the original uploads");
  for (const asset of published) {
    assert.deepEqual(s.data["/releases/assets/" + asset.id], fs.readFileSync(path.join(bundle, asset.name)));
  }
  assert.equal(s.reads.filter(({ hostname, authenticated }) => hostname === "github.com" && !authenticated).length, 6);
});
