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
const { cargoVersion } = require("../../scripts/release/rehearse.js");
const { releaseUpgrade } = require("../../scripts/lib/upgrade.js");

const version = cargoVersion();
const OTHER_VERSION = `${Number(version.split(".")[0]) + 1}.0.0`;
const OTHER_TAG = `v${OTHER_VERSION}`;
const NEXT_VERSION = `${Number(version.split(".")[0]) + 1}.4.6`;
const NEXT_TAG = `v${NEXT_VERSION}`;
const tag = `v${version}`;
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
const notes = "## 新增功能\n\n- A line  \n  continuing in English.\n";

function scenario(t, hasDraft = false, releaseVersion = version) {
  const releaseTag = `v${releaseVersion}`;
  const releaseRef = `refs/tags/${releaseTag}`;
  const scenarioTagRoute = `/git/matching-refs/tags/${releaseTag}`;
  const scenarioPublicRoute = `/releases/tags/${releaseTag}`;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nexcab-release-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = (name) => path.join(directory, name);
  const repository = { id: 123, full_name: repo, private: false, fork: false, visibility: "public", default_branch: "main" };
  const event = { repository, ref: releaseRef, before: "0".repeat(40), after: head, created: true, deleted: false, forced: false,
    sender: { id: 42 } };
  const rules = [
    { id: "11", updated_at: stamp, types: ["creation"] },
    { id: "12", updated_at: stamp, types: ["deletion", "update"] },
  ];
  const env = {
    GITHUB_ACTIONS: "true", GITHUB_SERVER_URL: "https://github.com", GITHUB_EVENT_NAME: "push", GITHUB_REF: releaseRef,
    GITHUB_REF_PROTECTED: "true", GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/release.yml@${releaseRef}`,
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
  const release = { id: 999, tag_name: releaseTag, name: releaseTag, target_commitish: "main", draft: true, prerelease: false,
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
    [scenarioTagRoute]: [{ ref: releaseRef, object: { type: "commit", sha: head } }],
    [`/git/commits/${head}`]: { sha: head, tree: { sha: tree } },
    "/actions/workflows/release.yml": { id: 1, path: ".github/workflows/release.yml" },
    "/actions/workflows/ci.yml": { id: 2, path: ".github/workflows/ci.yml" },
    [runRoute]: run, [ciRoute]: { total_count: 1, workflow_runs: [ci] },
    [releaseList]: hasDraft ? [release] : [], [releaseRoute]: release, [scenarioPublicRoute]: release,
    [assetsRoute]: [],
  };
  const parts = new Map();
  const all = new Map();
  const manifest = {
    channel: "release", version: releaseVersion, source_commit: head, source_tree: tree, release_authorized: false,
    dirty: false, packages: [],
  };
  for (const [platform, extension] of [["linux", "tar.gz"], ["windows", "zip"]]) {
    const name = `nexcab-${releaseVersion}-${platform}-x86_64.${extension}`;
    const bytes = Buffer.from(`completely synthetic ${platform} archive\0`);
    const digest = hash(bytes);
    const sidecar = Buffer.from(`${digest}  ${name}\n`);
    const files = new Map([[name, bytes], [name + ".sha256", sidecar]]);
    const dir = file(platform);
    fs.mkdirSync(dir);
    for (const [filename, content] of files) fs.writeFileSync(path.join(dir, filename), content);
    parts.set(platform, { dir, files, name });
    for (const [filename, content] of files) all.set(filename, content);
    env[`${platform.toUpperCase()}_SHA256`] = digest;
    env[`${platform.toUpperCase()}_BYTES`] = String(bytes.length);
    manifest.packages.push({
      version: releaseVersion, arch: "x86_64", path: name, platform, sha256: digest, bytes: bytes.length,
      sidecar: { path: name + ".sha256", bytes: sidecar.length, sha256: hash(sidecar) },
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
      assert.equal(json.generate_release_notes, false);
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
    assert.deepEqual([options.method, route, JSON.parse(options.body)], ["PATCH", releaseRoute, { draft: false, body: notes }]);
    assert.equal(data[assetsRoute].length, 6);
    release.draft = false;
    release.body = notes;
    return Response.json(release);
  }
  const exec = (mode, patch = {}, fetcher = fetchImpl, clock = () => now) =>
    main(mode, { ...env, ...patch }, fetcher, clock, (root, commit) => {
      assert.equal(root, path.resolve(__dirname, "../.."));
      assert.equal(commit, head);
      return notes;
    });
  return {
    data, release, exec, env, event, file, parts, all, manifest, writes, reads, add, addPackages, fetchImpl,
    releaseTag, releaseVersion, routes: { tagRoute: scenarioTagRoute, publicRoute: scenarioPublicRoute },
  };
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
  ]) assert.throws(() => context({ ...s.env, ...patch }, s.event), /untrusted|tag rules|invalid release tag/);
  for (const patch of [
    { sender: { id: 43 } }, { created: false }, { deleted: true }, { forced: true },
    { before: head }, { after: tree }, { ref: `refs/tags/${OTHER_TAG}` },
  ]) assert.throws(() => context(s.env, { ...s.event, ...patch }), /untrusted tag push/);
});

test("release context accepts any stable version tag and rejects non-stable tags", async (t) => {
  const s = scenario(t);
  const generic = {
    GITHUB_REF: "refs/tags/v2.4.6",
    GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/release.yml@refs/tags/v2.4.6`,
  };
  const parsed = context({ ...s.env, ...generic }, { ...s.event, ref: "refs/tags/v2.4.6" });
  assert.equal(parsed.tag, "v2.4.6");
  assert.equal(parsed.version, "2.4.6");
  assert.equal(parsed.ref, "refs/tags/v2.4.6");
  for (const ref of ["refs/tags/v1.2", "refs/tags/v01.2.3", "refs/tags/v1.2.3-rc.1", "refs/heads/main"]) {
    const patched = { ...s.env, GITHUB_REF: ref, GITHUB_WORKFLOW_REF: `${repo}/.github/workflows/release.yml@${ref}` };
    assert.throws(() => context(patched, { ...s.event, ref }), /invalid release tag/);
  }
});

test("release listing follows pagination and never creates a draft from an incomplete read", async (t) => {
  const other = Array.from({ length: 100 }, (_value, index) => ({ id: 1000 + index, tag_name: `v0.0.${index}` }));
  const initial = `${prefix}/releases`;
  const page = (s, { fail = false, numeric = false, wrong = false } = {}) => async (url, options) => {
    const parsed = new URL(url);
    if (options.method === "GET" && parsed.pathname === initial && parsed.search === "?per_page=100") {
      const next = wrong ? "https://api.github.com/repositories/999/releases?per_page=100" :
        numeric ? "https://api.github.com/repositories/123/releases?per_page=100" :
          `https://api.github.com${prefix}${releaseList}&page=2`;
      return new Response(JSON.stringify(other), { status: 200, headers: { link: `<${next}>; rel="next"` } });
    }
    if (options.method === "GET" && numeric && parsed.pathname === "/repositories/123/releases" &&
      parsed.search === "?per_page=100") {
      return fail ? new Response(null, { status: 500 }) : Response.json(s.data[releaseList]);
    }
    if (options.method === "GET" && !numeric && parsed.pathname === initial &&
      parsed.search === "?per_page=100&page=2") {
      return fail ? new Response(null, { status: 500 }) : Response.json(s.data[releaseList]);
    }
    return s.fetchImpl(url, options);
  };
  const absent = scenario(t);
  await absent.exec("gate", {}, page(absent));
  assert.deepEqual(absent.writes, [["POST", "/releases"]]);
  assert.equal(absent.release.draft, true);

  const later = scenario(t, true);
  await later.exec("gate", {}, page(later));
  assert.deepEqual(later.writes, []);
  assert.equal(fs.readFileSync(later.env.GITHUB_OUTPUT, "utf8"), `draft=999\ntree=${tree}\nattempt=1\n`);

  const numeric = scenario(t, true);
  await numeric.exec("gate", {}, page(numeric, { numeric: true }));
  assert.deepEqual(numeric.writes, []);
  assert.equal(fs.readFileSync(numeric.env.GITHUB_OUTPUT, "utf8"), `draft=999\ntree=${tree}\nattempt=1\n`);

  const failed = scenario(t);
  await assert.rejects(failed.exec("gate", {}, page(failed, { fail: true })), /GitHub request failed/);
  assert.deepEqual(failed.writes, []);

  const wrong = scenario(t);
  await assert.rejects(wrong.exec("gate", {}, page(wrong, { wrong: true })), /unexpected pagination target/);
  assert.deepEqual(wrong.writes, []);
});

test("a non-first stable version flows through gate, assets, fetch and public readback", async (t) => {
  const s = scenario(t, false, NEXT_VERSION);
  await s.exec("gate");
  for (const [platform, { dir }] of s.parts) {
    await s.exec("stage", { PACKAGE_PLATFORM: platform, PACKAGE_DIR: dir });
  }
  const names = s.data[assetsRoute].map(({ name }) => name).sort();
  assert.deepEqual(names, [
    `nexcab-${NEXT_VERSION}-linux-x86_64.tar.gz`, `nexcab-${NEXT_VERSION}-linux-x86_64.tar.gz.sha256`,
    `nexcab-${NEXT_VERSION}-windows-x86_64.zip`, `nexcab-${NEXT_VERSION}-windows-x86_64.zip.sha256`,
  ]);
  const fetched = s.file("fetched");
  await s.exec("fetch", { BUNDLE_DIR: fetched });
  assert.deepEqual(fs.readdirSync(path.join(fetched, "linux")).sort(), [
    `nexcab-${NEXT_VERSION}-linux-x86_64.tar.gz`, `nexcab-${NEXT_VERSION}-linux-x86_64.tar.gz.sha256`,
  ]);
  await s.exec("publish");
  assert.equal(s.release.tag_name, NEXT_TAG);
  assert.equal(s.release.draft, false);
  const anonymous = s.reads.filter(({ hostname, authenticated }) => hostname === "github.com" && !authenticated);
  assert.equal(anonymous.length, 6);
  assert.ok(anonymous.every(({ route }) => route.includes(`/${NEXT_TAG}/`)));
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
  assert.equal(s.writes.length, 1);
  assert.match(s.writes[0][1], /\.sha256$/);

  s.data[assetsRoute][0].state = "starter";
  await assert.rejects(s.exec("gate", attempt), /incomplete release asset/);
  s.data[assetsRoute][0].state = "uploaded";
  s.add("SHA256SUMS", s.all.get("SHA256SUMS"));
  await assert.rejects(s.exec("gate", attempt), /summary files; reconcile manually/);
  assert.equal(s.writes.length, 1);
});

test("staging, fetch and publication use only the six original files", async (t) => {
  const s = scenario(t);
  await s.exec("gate");
  for (const [platform, { dir }] of s.parts) {
    await s.exec("stage", { PACKAGE_PLATFORM: platform, PACKAGE_DIR: dir });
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
  await assert.rejects(s.exec("stage", { PACKAGE_PLATFORM: "windows", PACKAGE_DIR: windows.dir }), /incomplete release asset/);
  await assert.rejects(s.exec("fetch", { BUNDLE_DIR: s.file("fetched") }), /incomplete release asset/);
  await assert.rejects(s.exec("publish"), /incomplete release asset/);
  starter.name = "unexpected";
  await assert.rejects(s.exec("stage", { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: linux.dir }), /extra, duplicate/);
  assert.equal(s.writes.length, 2);
});

test("staging rejects changed originals, wrong gate state and extra files without writing", async (t) => {
  const s = scenario(t, true);
  s.addPackages();
  const { dir, name } = s.parts.get("linux");
  const opts = { PACKAGE_PLATFORM: "linux", PACKAGE_DIR: dir };
  await assert.rejects(s.exec("stage", { ...opts, RELEASE_TREE: head }), /gate result/);
  const changed = Buffer.from("other supposed build");
  fs.writeFileSync(path.join(dir, name), changed);
  fs.writeFileSync(path.join(dir, name + ".sha256"), `${hash(changed)}  ${name}\n`);
  await assert.rejects(s.exec("stage", opts), /existing asset differs/);
  fs.writeFileSync(path.join(dir, "extra"), "unapproved");
  await assert.rejects(s.exec("stage", opts), /directory contents/);
  assert.deepEqual(s.writes, []);
});

test("publication refuses missing, extra or changed assets and forged summary evidence", async (t) => {
  for (const mutate of [
    (s) => s.data[assetsRoute].pop(),
    (s) => s.add("unknown", Buffer.from("extra")),
    (s) => { s.data["/releases/assets/1"][0] ^= 1; },
    (s) => {
      s.manifest.packages[0].version = OTHER_VERSION;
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

test("publication rejects a paired draft replacement after builds were verified", async (t) => {
  const s = scenario(t, true);
  s.addPackages();
  const { name } = s.parts.get("linux");
  const replacement = Buffer.from("another valid package pair");
  const digest = hash(replacement);
  for (const [fileName, bytes] of new Map([
    [name, replacement], [name + ".sha256", Buffer.from(`${digest}  ${name}\n`)],
  ])) {
    const asset = s.data[assetsRoute].find((entry) => entry.name === fileName);
    asset.size = bytes.length;
    asset.digest = "sha256:" + hash(bytes);
    s.data[`/releases/assets/${asset.id}`] = bytes;
  }
  await assert.rejects(s.exec("publish"), /draft package differs from build verification/);
  assert.deepEqual(s.writes, []);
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

test("unreadable frozen notes block draft creation and summary uploads", async (t) => {
  for (const mode of ["gate", "publish"]) {
    const s = scenario(t, mode === "publish");
    if (mode === "publish") s.addPackages();
    await assert.rejects(main(mode, s.env, s.fetchImpl, () => now, () => {
      throw new Error("missing blob");
    }), /invalid \.github\/RELEASE\.md/);
    assert.deepEqual(s.writes, []);
  }
});

test("publication verifies notes on the PATCH response and the anonymous release", async (t) => {
  for (const outcome of ["newlines", "patch mismatch", "public mismatch"]) {
    const s = scenario(t, true);
    s.addPackages();
    const publication = s.exec("publish", {}, async (url, args) => {
      const response = await s.fetchImpl(url, args);
      if (args.method === "PATCH") {
        const body = outcome === "patch mismatch" ? "" : notes.replaceAll("\n", "\r\n");
        return Response.json({ ...s.release, body });
      }
      if (url.endsWith(publicRoute)) {
        assert.equal(args.headers.Authorization, undefined);
        const body = outcome === "public mismatch" ? notes.replace("  \n", "\n") : notes.slice(0, -1);
        return Response.json({ ...s.release, body });
      }
      return response;
    });
    if (outcome === "newlines") await publication;
    else await assert.rejects(publication, /public verification failed/);
    assert.deepEqual(s.writes.map(([method]) => method), ["POST", "POST", "PATCH"]);
    assert.equal(s.release.body, notes);
  }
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
  }, tag);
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
    await fixture.package(platform, {
      binary, daemonBinary: binary, upgrade: releaseUpgrade("release", version),
      editProvenance(source) { source.inputs_sha256 = inputs; },
    });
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
    const platformOptions = { ...attempt, PACKAGE_PLATFORM: platform };
    const output = s.file(`stage-${platform}`);
    fs.writeFileSync(output, "");
    await s.exec("stage", { ...platformOptions, PACKAGE_DIR: original.directory, GITHUB_OUTPUT: output });
    const values = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n")
      .map((line) => line.split("=")));
    proofs[platform.toUpperCase() + "_SHA256"] = values.digest;
    proofs[platform.toUpperCase() + "_BYTES"] = values.bytes;
  }
  assert.deepEqual(s.data[assetsRoute][0], firstAsset);
  assert.equal(s.writes.length, 5, "create the draft and upload four platform files exactly once");

  const fetched = s.file("fetched");
  await s.exec("fetch", { ...attempt, ...proofs, BUNDLE_DIR: fetched });
  const bundle = s.file("verified");
  const result = spawnSync(process.execPath, [
    "--require", path.join(__dirname, "fixtures/summary-inspection.cjs"),
    path.join(__dirname, "../../scripts/release/summary.js"),
    "--channel", "release", "--version", version, "--commit", head, "--tree", gate.tree,
    "--linux", path.join(fetched, "linux"), "--windows", path.join(fetched, "windows"),
    "--inputs-sha256", inputs, "--out", bundle,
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
