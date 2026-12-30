"use strict";

// Standalone controller for the first release. Only a separately pinned
// custody.js is loaded. Never import anything from the downloaded artifact.
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { isDeepStrictEqual: equal } = require("node:util");
const { verifyPacket, verifyCustody } = require("./custody.js");

const TAG = "v0.1.0";
const REF = `refs/tags/${TAG}`;
const PACKAGE_PATH = ".github/workflows/package.yml";
const SHA = /^[0-9a-f]{40}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const ID = /^[1-9][0-9]*$/;
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const identifier = (value) => Number.isSafeInteger(value) && value > 0;

class Rejected extends Error {}

function check(ok, label) {
  if (!ok) throw new Rejected(label);
}

// Keep request parameters and credentials out of error messages and action logs.
function client(repository, readToken, writeToken, fetchImpl = fetch) {
  const url = (host, route) => `https://${host}/repos/${repository}${route}`;
  return async (route, { method = "GET", json, upload, asset, publicRead = false, privileged = false } = {}) => {
    check(method === "GET" || (privileged && !publicRead), "invalid permission");
    const headers = { Accept: asset ? "application/octet-stream" : "application/vnd.github+json" };
    if (!publicRead) {
      const token = privileged ? writeToken : readToken;
      check(token, "missing action credential");
      headers.Authorization = `Bearer ${token}`;
    }
    if (json || upload) headers["Content-Type"] = upload ? "application/octet-stream" : "application/json";
    const target = publicRead && asset ? `https://github.com/${repository}/releases/download/${TAG}/${asset}` :
      url(upload ? "uploads.github.com" : "api.github.com", route);
    const signal = AbortSignal.timeout(90_000);
    let response = await fetchImpl(target, {
      method, headers, body: json ? JSON.stringify(json) : upload, redirect: "manual", signal,
    });
    if (asset && response.status === 302) {
      // GitHub can return a signed URL. Never forward the API token to storage.
      const signed = new URL(response.headers.get("location"));
      check(signed.protocol === "https:" && !signed.username && !signed.password && !signed.port &&
        [".githubusercontent.com", ".blob.core.windows.net"].some((suffix) => signed.hostname.endsWith(suffix)),
      "unexpected asset redirect");
      response = await fetchImpl(signed.href, { redirect: "error", signal });
    }
    check(response.status === (method === "POST" ? 201 : 200), `GitHub request failed (HTTP ${response.status})`);
    check(!response.headers.get("link")?.includes('rel="next"'), "incomplete remote inventory");
    return asset ? Buffer.from(await response.arrayBuffer()) : response.json();
  };
}

function context(env) {
  const repository = env.GITHUB_REPOSITORY;
  const repository_id = env.GITHUB_REPOSITORY_ID;
  check(env.GITHUB_ACTIONS === "true" && env.GITHUB_SERVER_URL === "https://github.com" &&
    env.GITHUB_EVENT_NAME === "workflow_dispatch" && env.GITHUB_REF === "refs/heads/main" &&
    env.GITHUB_REF_PROTECTED === "true" && env.GITHUB_WORKFLOW_SHA === env.GITHUB_SHA &&
    env.GITHUB_WORKFLOW_REF === `${repository}/.github/workflows/release.yml@refs/heads/main` &&
    SHA.test(env.GITHUB_SHA) && env.GITHUB_SHA === env.TRUSTED_WORKFLOW_COMMIT &&
    /^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/.test(repository) && repository === env.TRUSTED_REPOSITORY &&
    ID.test(repository_id) && repository_id === env.TRUSTED_REPOSITORY_ID, "untrusted dispatch");
  const { PHASE: phase, PACKAGE_RUN: run_id, MANIFEST_SHA256: manifest_sha256, CONTROL_COMMIT: control_commit } = env;
  check(["tag", "stage", "activate"].includes(phase) && ID.test(run_id) && DIGEST.test(manifest_sha256)
    && SHA.test(control_commit), "invalid release request");
  check(typeof env.CUSTODY === "string" && DIGEST.test(env.CUSTODY_SHA256) &&
    hash(env.CUSTODY) === env.CUSTODY_SHA256, "missing or mismatched independent custody pin");
  return { phase, repository, repository_id, run_id, manifest_sha256, control_commit, now: Date.now() };
}

async function protection(api, packet, head, visibility) {
  const repo = await api("");
  check(visibility === "private" || (packet.phase === "activate" && visibility === "public"),
    "unexpected release visibility");
  const visible = visibility === "public";
  check(repo.full_name === packet.repository && String(repo.id) === packet.repository_id && repo.fork === false &&
    repo.default_branch === "main" && repo.private === !visible && repo.visibility === (visible ? "public" : "private"),
  "repository identity or visibility changed");
  const main = await api("/branches/main");
  check(main.protected === true && main.commit.sha === head, "protected main moved");
  const rules = await api("/rules/branches/main?per_page=100");
  check(["deletion", "non_fast_forward"].every((type) => rules.some((r) => r.type === type)),
    "missing active main rules");
  const enforced = new Set();
  for (const id of packet.tag_ruleset_ids) {
    const item = await api(`/rulesets/${id}`);
    const scope = item.conditions?.ref_name;
    check(String(item.id) === id && item.target === "tag" && item.enforcement === "active" &&
      scope?.exclude?.length === 0 && scope.include.some((pattern) =>
        [REF, "refs/tags/v*", "refs/tags/*", "~ALL"].includes(pattern)), "inactive or unrelated tag ruleset");
    const types = item.rules.map(({ type }) => type);
    // Read-only credentials may not see bypass_actors. The independent
    // control packet must bind a privileged inspection of this exact revision.
    const audit = packet.tag_rule_audit.find((rule) => rule.id === id);
    check(audit && item.updated_at === audit.updated_at &&
      (!Object.hasOwn(item, "bypass_actors") || equal(item.bypass_actors, audit.bypass_actors)),
    "tag rule audit is missing or stale");
    if (audit.bypass_actors.length) {
      check(types.length === 1 && types[0] === "creation", "only isolated creation can have a bypass");
    }
    if (types.includes("update") || types.includes("deletion")) {
      check(!types.includes("creation") && !audit.bypass_actors.length,
        "tag immutability requires a separate ruleset without bypasses");
    }
    for (const type of types) enforced.add(type);
  }
  check(["creation", "deletion", "update"].every((type) => enforced.has(type)), "incomplete active tag protection");
}

async function packageWorkflow(api) {
  const workflow = await api("/actions/workflows/package.yml");
  check(identifier(workflow?.id) && workflow.path === PACKAGE_PATH, "unaccepted package workflow");
  return workflow;
}

async function packageBoundary(api, packet) {
  check(packet.controlled_artifacts_cleared === true, "artifact visibility was not approved");
  const workflow = await packageWorkflow(api);
  check(workflow.state === "disabled_manually", "package workflow must remain disabled");
  const { total_count, workflow_runs } = await api(`/actions/workflows/${workflow.id}/runs?per_page=100`);
  // Check current attempts for outstanding dispatches and historical reruns.
  check(Array.isArray(workflow_runs) && total_count === workflow_runs.length &&
    workflow_runs.every((run) => identifier(run?.id) && run.workflow_id === workflow.id &&
      run.status === "completed" && typeof run.conclusion === "string" && run.conclusion) &&
    new Set(workflow_runs.map(({ id }) => id)).size === total_count &&
    workflow_runs.some(({ id }) => String(id) === packet.run_id),
  "package workflow is not drained or run inventory is incomplete");
  const group = await api("/actions/artifacts?per_page=100");
  // Staging and both rebuild rounds have to be archived outside Actions
  // before the owner authorizes public visibility. Unknown inventory blocks.
  check(Array.isArray(group.artifacts) && group.total_count === group.artifacts.length &&
    group.artifacts.every(({ expired, name }) => expired === true ||
      (expired === false && typeof name === "string" &&
        /^nexcab-dev-[1-9][0-9]*-[1-9][0-9]*(?:-(?:linux|windows)-1)?$/.test(name))),
  "unresolved Actions artifact visibility");
}

async function source(api, packet, binding, head, lockDigest) {
  const { source_commit: commit, source_tree: tree } = binding;
  const { run_id: run, run_attempt: attempt, repository_id: id } = packet;
  const workflow = await packageWorkflow(api);
  const job = await api(`/actions/runs/${run}/attempts/${attempt}`);
  check(String(job.id) === run && String(job.run_attempt) === attempt && job.workflow_id === workflow.id &&
    [PACKAGE_PATH, `${PACKAGE_PATH}@main`, `${PACKAGE_PATH}@refs/heads/main`].includes(job.path) &&
    job.event === "workflow_dispatch" && job.status === "completed" && job.conclusion === "success" &&
    String(job.repository.id) === id && String(job.head_repository.id) === id &&
    job.head_branch === "main" && job.head_sha === commit, "unaccepted package run");
  const git = await api(`/git/commits/${commit}`);
  check(git.sha === commit && git.tree.sha === tree, "source tree changed");
  if (commit !== head) {
    const compare = await api(`/compare/${commit}...${head}`);
    check(compare.status === "ahead" && compare.merge_base_commit.sha === commit, "source is not on protected main");
  }
  const lock = await api(`/contents/Cargo.lock?ref=${commit}`);
  check(lock.type === "file" && lock.path === "Cargo.lock" && lock.encoding === "base64" &&
    typeof lock.content === "string" && identifier(lock.size), "missing source Cargo.lock");
  const bytes = Buffer.from(lock.content, "base64");
  check(bytes.toString("base64") === lock.content.replace(/\n/g, "") && bytes.length === lock.size &&
    hash(bytes) === lockDigest, "source Cargo.lock changed");
  if (packet.phase === "activate") return packageBoundary(api, packet);
  const group = await api(`/actions/runs/${run}/artifacts?per_page=100`);
  const name = `nexcab-release-${run}-${attempt}`;
  const artifacts = group.artifacts.filter((item) => item.name === name);
  check(group.total_count === group.artifacts.length && artifacts.length === 1 && artifacts[0].expired === false &&
    String(artifacts[0].id) === packet.artifact_id && artifacts[0].digest === packet.artifact_digest,
  "unavailable or mismatched release artifact");
}

async function tagState(api, binding, absent) {
  const refs = await api(`/git/matching-refs/tags/${TAG}`);
  const found = refs.filter(({ ref }) => ref === REF);
  check(absent ? !found.length : found.length === 1 && found[0].object.type === "commit" &&
    found[0].object.sha === binding.source_commit, "tag state conflict");
}

function checkRelease(release, binding, id, draft) {
  check(identifier(release.id) && (!id || String(release.id) === id) &&
    release.tag_name === TAG && release.name === TAG && [null, ""].includes(release.body) &&
    release.target_commitish === binding.source_commit && release.prerelease === false &&
    release.draft === draft, "release identity or publication state changed");
}

async function readAssets(api, release, assets, publicRead = false) {
  const options = { privileged: !publicRead, publicRead };
  const list = await api(`/releases/${release.id}/assets?per_page=100`, options);
  const missing = new Map(assets);
  for (const item of list) {
    const bytes = missing.get(item.name);
    check(bytes && identifier(item.id) && item.state === "uploaded" && item.size === bytes.length &&
      item.digest === `sha256:${hash(bytes)}`, "unexpected, incomplete or conflicting asset");
    const received = await api(`/releases/assets/${item.id}`, { ...options, asset: item.name });
    check(bytes.equals(received), "downloaded bytes differ");
    missing.delete(item.name);
  }
  return missing;
}

// Re-read the approved draft after its Actions artifact has been retired.
// The read-only credential must see the draft. Never borrow a writer here.
async function draftBundle(api, authorization, directory, visibility) {
  const { packet, binding } = authorization;
  const id = packet.draft_release_id;
  check(packet.phase === "activate" && ID.test(id), "expected a staged release");
  await packageBoundary(api, packet);
  const release = await api(`/releases/${id}`);
  checkRelease(release, binding, id, visibility === "private" ? true : release.draft);
  check(typeof release.draft === "boolean", "unknown draft state");
  const expected = new Map([["SHA256SUMS", 48 * 1024], ["summary.json", 48 * 1024]]);
  const manifest = JSON.parse(packet.manifest);
  for (const [platform, extension] of [["linux", "tar.gz"], ["windows", "zip"]]) {
    const name = `nexcab-0.1.0-${platform}-x86_64.${extension}`;
    const pkg = manifest.packages.find((item) => item.platform === platform);
    check(pkg?.path === name && identifier(pkg.size), "unexpected package identity");
    expected.set(name, pkg.size);
    expected.set(name + ".sha256", 48 * 1024);
  }
  const assets = await api(`/releases/${id}/assets?per_page=100`);
  check(Array.isArray(assets) && assets.length === expected.size, "wrong release inventory");
  const ids = new Set();
  for (const item of assets) {
    const limit = expected.get(item.name);
    check(limit && !ids.has(item.id) && identifier(item.id) && item.state === "uploaded" &&
      identifier(item.size) && item.size <= limit, "unknown or duplicate draft asset");
    expected.delete(item.name);
    ids.add(item.id);
  }
  fs.mkdirSync(directory, { mode: 0o700 });
  for (const item of assets) {
    const bytes = await api(`/releases/assets/${item.id}`, { asset: item.name });
    check(bytes.length === item.size && item.digest === "sha256:" + hash(bytes), "changed draft asset");
    fs.writeFileSync(path.join(directory, item.name), bytes, { flag: "wx", mode: 0o600 });
  }
}

// The caller supplies a protected, separately authorized token only in the writer.
// In particular the read-only job cannot assume that a listing includes drafts.
async function perform(api, evidence, head, write, note = console.log, visibility) {
  const { packet, binding, assets } = evidence;
  const { phase, draft_release_id: draft } = packet;
  const current = () => check(Date.now() < Date.parse(packet.expires_at), "phase authorization expired");
  check(!write || phase !== "activate" || visibility === "public", "private activation is read-only");
  await protection(api, packet, head, visibility);
  await source(api, packet, binding, head, evidence.lock_sha256);
  await tagState(api, binding, phase === "tag");
  current();
  if (!write) return note("Verified original package bytes, source, protections and external custody.");
  const privileged = { privileged: true };
  const releases = (await api("/releases?per_page=100", privileged)).filter((r) => r.tag_name === TAG);
  check(draft ? releases.length === 1 && String(releases[0].id) === draft : releases.length === 0,
    "missing, duplicate or unexpected release");
  let release = releases[0];
  async function change(method, route, options, label) {
    await protection(api, packet, head, visibility);
    if (phase === "activate") await packageBoundary(api, packet);
    await tagState(api, binding, phase === "tag");
    current();
    note(`Requesting ${label}. If interrupted, reconcile remotely before any further action.`);
    return api(route, { ...privileged, method, ...options });
  }
  if (phase === "tag") {
    await change("POST", "/git/refs", { json: { ref: REF, sha: binding.source_commit } }, "tag creation");
    await tagState(api, binding, false);
    return note("Tag target confirmed. Record tag-created externally before release-verify.");
  }

  if (!draft) {
    const json = { tag_name: TAG, target_commitish: binding.source_commit, name: TAG, body: "",
      draft: true, prerelease: false, generate_release_notes: false };
    release = await change("POST", "/releases", { json }, "private draft");
    checkRelease(release, binding, null, true);
    note(`Created draft id ${release.id}.`);
  }
  const id = String(release.id);
  const staged = phase === "stage";
  checkRelease(release, binding, id, staged || release.draft);
  if (release.draft) {
    const missing = await readAssets(api, release, assets);
    if (staged) {
      for (const [name, upload] of missing) {
        checkRelease(await api(`/releases/${id}`, privileged), binding, id, true);
        await change("POST", `/releases/${id}/assets?name=${encodeURIComponent(name)}`, { upload }, `upload of ${name}`);
        note(`Upload acknowledged for ${name}.`);
      }
      checkRelease(await api(`/releases/${id}`, privileged), binding, id, true);
      check(!(await readAssets(api, release, assets)).size, "incomplete draft");
      await tagState(api, binding, false);
      return note(`Draft ${id} verified. Custodian must atomically record published and reset-consumed.`);
    }
    check(!missing.size, "activation requires all verified assets");
    checkRelease(await api(`/releases/${id}`, privileged), binding, id, true);
    const activated = await change("PATCH", `/releases/${id}`, { json: { draft: false } }, "public activation");
    checkRelease(activated, binding, id, false);
  }
  // Repeat activation after an uncertain response is read-only if already public.
  const visible = await api(`/releases/tags/${TAG}`, { publicRead: true });
  checkRelease(visible, binding, id, false);
  check(!(await readAssets(api, visible, assets, true)).size, "incomplete public assets");
  await tagState(api, binding, false);
  note(`Public release ${id} and all six anonymous downloads confirmed.`);
}

async function main(mode, env) {
  const request = context(env);
  const { CUSTODY: raw, CUSTODY_SHA256: pin } = env;
  const { REPOSITORY_VISIBILITY: visibility } = env;
  check(visibility === "private" || (request.phase === "activate" && visibility === "public"),
    "unexpected release visibility");
  const authorization = verifyPacket(raw, pin, request);
  if (mode === "select") {
    const artifact = request.phase === "activate" ? "" : `artifact=${authorization.packet.artifact_id}\n`;
    fs.appendFileSync(env.GITHUB_OUTPUT, `${artifact}pin=${pin}\n`);
    return;
  }
  const write = mode === "write";
  check((write || mode === "verify") && (write ? env.PRECHECK_PIN === pin && env.PUBLISH_TOKEN : !env.PUBLISH_TOKEN),
    "missing independent verification or permission mismatch");
  const directory = path.join(env.RUNNER_TEMP, "bundle");
  if (request.phase === "activate") {
    check(!write || visibility === "public", "private activation is read-only");
    check(env.DRAFT_READER && env.DRAFT_READER !== env.PUBLISH_TOKEN, "independent draft reader required");
    // Source checks need actions:read. Asset reads use a separate reader.
    const owner = client(request.repository, env.READ_TOKEN);
    const reader = client(request.repository, env.DRAFT_READER);
    const read = (route, options) => route.startsWith("/actions/") ? owner(route, options) : reader(route, options);
    await draftBundle(read, authorization, directory, visibility);
  }
  const evidence = verifyCustody(raw, pin, request, directory);
  await perform(client(request.repository, env.READ_TOKEN, env.PUBLISH_TOKEN), evidence, env.GITHUB_SHA,
    write, console.log, visibility);
}

if (require.main === module) {
  main(process.argv[2], process.env).catch((error) => {
    console.error(error instanceof Rejected ? error.message : "Release input, evidence or transport check failed.");
    console.error("Stop. Preserve partial results and reconcile the tag, draft, assets and external ledger.");
    process.exitCode = 1;
  });
}

module.exports = { context, client, draftBundle, perform, main };
