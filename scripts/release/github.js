"use strict";

// Standalone release controller. Never execute anything from a release asset.
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { isDeepStrictEqual: equal } = require("node:util");
const { releaseNotes } = require("./notes.js");

const WORKFLOW = ".github/workflows/release.yml";
const CI = ".github/workflows/ci.yml";
const SHA = /^[0-9a-f]{40}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const PLATFORMS = ["linux", "windows"];
const SUMMARY = ["SHA256SUMS", "summary.json"];
const RULE_TYPES = ["creation", "deletion", "update"];
const ZERO = "0".repeat(40);
const MAX_RUN_AGE = 6 * 60 * 60 * 1000;
const STABLE_VERSION = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
const RELEASE_REF = /^refs\/tags\/(v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)))$/;

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const number = (value) => Number.isSafeInteger(value) && value > 0;
const id = (value) => typeof value === "string" && number(Number(value)) && String(Number(value)) === value;
const archive = (version, platform) =>
  `nexcab-${version}-${platform}-x86_64.${platform === "linux" ? "tar.gz" : "zip"}`;
const names = (version, platform) => {
  const name = archive(version, platform);
  return [name, name + ".sha256"];
};
const packages = (version) => PLATFORMS.flatMap((platform) => names(version, platform));
const allowed = (version) => new Set([...packages(version), ...SUMMARY]);

class Rejected extends Error {}
function check(ok, label) {
  if (!ok) throw new Rejected(label);
}

function context(env, event) {
  const match = typeof env.GITHUB_REF === "string" ? RELEASE_REF.exec(env.GITHUB_REF) : null;
  check(match && match[0] === env.GITHUB_REF, "invalid release tag");
  const [, tag, version] = match;
  const ref = env.GITHUB_REF;
  const repository = env.GITHUB_REPOSITORY;
  const repoId = env.GITHUB_REPOSITORY_ID;
  const commit = env.GITHUB_SHA;
  const owner = env.TRUSTED_OWNER_ID;
  const run = env.GITHUB_RUN_ID;
  const attempt = env.GITHUB_RUN_ATTEMPT;
  check(env.GITHUB_ACTIONS === "true" && env.GITHUB_SERVER_URL === "https://github.com" &&
    env.GITHUB_EVENT_NAME === "push" && env.GITHUB_REF_PROTECTED === "true" &&
    env.GITHUB_WORKFLOW_REF === `${repository}/${WORKFLOW}@${ref}` && env.GITHUB_WORKFLOW_SHA === commit &&
    typeof commit === "string" && commit.length === 40 && SHA.test(commit) && commit === env.FROZEN_COMMIT &&
    typeof repository === "string" && repository.trim() === repository &&
    /^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/.test(repository) && repository === env.TRUSTED_REPOSITORY &&
    id(repoId) && repoId === env.TRUSTED_REPOSITORY_ID && id(owner) && env.GITHUB_ACTOR_ID === owner &&
    typeof env.GITHUB_ACTOR === "string" && env.GITHUB_ACTOR === env.GITHUB_TRIGGERING_ACTOR &&
    id(run) && id(attempt), "untrusted release context");
  check(event?.ref === ref && event.created === true && event.deleted === false && event.forced === false &&
    event.before === ZERO && event.after === commit && number(event.sender?.id) && String(event.sender.id) === owner &&
    event.repository?.full_name === repository && number(event.repository.id) &&
    String(event.repository.id) === repoId && event.repository.fork === false &&
    event.repository.private === false, "untrusted tag push");

  let rules;
  try {
    rules = JSON.parse(env.TRUSTED_TAG_RULES);
  } catch {
    throw new Rejected("invalid trusted tag rules");
  }
  check(Array.isArray(rules) && rules.length > 0 && rules.every((rule) => rule &&
    equal(Object.keys(rule).sort(), ["id", "types", "updated_at"]) && id(rule.id) &&
    typeof rule.updated_at === "string" && Number.isFinite(Date.parse(rule.updated_at)) &&
    Array.isArray(rule.types) && rule.types.length > 0 && new Set(rule.types).size === rule.types.length &&
    rule.types.every((type) => RULE_TYPES.includes(type)) &&
    (!rule.types.includes("creation") || rule.types.length === 1)) &&
    new Set(rules.map((rule) => rule.id)).size === rules.length &&
    RULE_TYPES.every((type) => rules.some((rule) => rule.types.includes(type))), "incomplete trusted tag rules");
  return { repository, repoId, commit, owner, run, attempt, rules, ref, tag, version };
}

function client(repository, token, fetchImpl, tag, repoId) {
  check(typeof tag === "string" && tag.startsWith("v") && STABLE_VERSION.test(tag.slice(1)), "invalid release tag");
  check(typeof token === "string" && token.length > 0, "missing release credential");
  check(repoId === undefined || id(repoId), "invalid repository identity");
  const repoBase = `/repos/${repository}`;
  const idBase = repoId === undefined ? null : `/repositories/${repoId}`;
  return async (route, { method = "GET", json, upload, asset, anonymous = false, paginate = false } = {}) => {
    check(!anonymous || method === "GET", "invalid anonymous request");
    check(!paginate || (method === "GET" && !asset && !json && !upload), "invalid paginated request");
    const headers = {
      Accept: asset ? "application/octet-stream" : "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    };
    if (!anonymous) headers.Authorization = `Bearer ${token}`;
    if (json || upload) headers["Content-Type"] = upload ? "application/octet-stream" : "application/json";
    const signal = AbortSignal.timeout(90_000);
    async function request(path, { redirect = "manual" } = {}) {
      const apiPath = path.startsWith(`${repoBase}/`) || (idBase && path.startsWith(`${idBase}/`))
        ? path : `${repoBase}${path}`;
      const target = anonymous && asset ? `https://github.com/${repository}/releases/download/${tag}/${asset}` :
        `https://${upload ? "uploads.github.com" : "api.github.com"}${apiPath}`;
      let response = await fetchImpl(target, {
        method, headers, body: json ? JSON.stringify(json) : upload, redirect, signal,
      });
      if (asset && [302, 303, 307].includes(response.status)) {
        const signed = new URL(response.headers.get("location"));
        check(signed.protocol === "https:" && !signed.username && !signed.password && !signed.port &&
          [".githubusercontent.com", ".blob.core.windows.net"].some((suffix) => signed.hostname.endsWith(suffix)),
        "unexpected asset redirect");
        response = await fetchImpl(signed.href, { redirect: "error", signal });
      }
      check(response.status === (method === "POST" ? 201 : 200), `GitHub request failed (HTTP ${response.status})`);
      if (!paginate) check(!response.headers.get("link")?.includes('rel="next"'), "incomplete remote inventory");
      return response;
    }
    if (!paginate) {
      const response = await request(route);
      return asset ? Buffer.from(await response.arrayBuffer()) : response.json();
    }
    const items = [];
    let path = route;
    for (let pages = 0; pages < 100; pages += 1) {
      const response = await request(path);
      const page = await response.json();
      check(Array.isArray(page), "unknown paginated response");
      items.push(...page);
      const link = response.headers.get("link") || "";
      const next = /<([^>]+)>;\s*rel="next"/.exec(link)?.[1];
      if (!next) return items;
      const url = new URL(next);
      const bases = [repoBase, ...(idBase ? [idBase] : [])];
      const base = bases.find((candidate) => url.pathname === `${candidate}/releases`);
      check(url.protocol === "https:" && !url.username && !url.password && !url.port &&
        url.hostname === "api.github.com" && base, "unexpected pagination target");
      path = url.pathname + url.search;
    }
    throw new Rejected("release pagination did not terminate");
  };
}

async function protection(api, request) {
  const repo = await api("");
  check(repo?.full_name === request.repository && number(repo.id) && String(repo.id) === request.repoId &&
    repo.fork === false && repo.private === false && repo.visibility === "public" && repo.default_branch === "main",
  "repository identity or visibility changed");
  const main = await api("/branches/main");
  check(main.protected === true && main.commit?.sha === request.commit, "frozen protected main moved");
  const branchRules = await api("/rules/branches/main?per_page=100");
  check(Array.isArray(branchRules) && ["deletion", "non_fast_forward"].every((type) =>
    branchRules.some((rule) => rule.type === type)), "missing active main rules");
  for (const pin of request.rules) {
    const rule = await api(`/rulesets/${pin.id}`);
    const scope = rule.conditions?.ref_name;
    // GitHub can hide bypass actors. Pin the administrator-reviewed revision and
    // reject any visible bypass on rules that prevent changing or deleting the tag.
    const visibleBypasses = Object.hasOwn(rule, "bypass_actors");
    check(number(rule.id) && String(rule.id) === pin.id && rule.updated_at === pin.updated_at &&
      rule.target === "tag" && rule.enforcement === "active" && Array.isArray(scope?.exclude) &&
      scope.exclude.length === 0 && Array.isArray(scope.include) && scope.include.some((pattern) =>
        [request.ref, "refs/tags/v*", "refs/tags/*", "~ALL"].includes(pattern)) &&
      Array.isArray(rule.rules) && equal(rule.rules.map(({ type }) => type).sort(), [...pin.types].sort()) &&
      (pin.types.includes("creation") || !visibleBypasses ||
        (Array.isArray(rule.bypass_actors) && rule.bypass_actors.length === 0)),
    "tag ruleset changed or does not protect the release");
  }
}

async function liveSource(api, request, now) {
  await protection(api, request);
  const workflow = await api("/actions/workflows/release.yml");
  const run = await api(`/actions/runs/${request.run}/attempts/${request.attempt}`);
  const started = Date.parse(run.run_started_at);
  const age = now() - started;
  check(number(workflow?.id) && workflow.path === WORKFLOW && run.workflow_id === workflow.id &&
    number(run.id) && String(run.id) === request.run && number(run.run_attempt) &&
    String(run.run_attempt) === request.attempt && run.event === "push" && run.status === "in_progress" &&
    run.head_sha === request.commit && number(run.repository?.id) &&
    String(run.repository.id) === request.repoId && number(run.head_repository?.id) &&
    String(run.head_repository.id) === request.repoId && number(run.actor?.id) &&
    String(run.actor.id) === request.owner && number(run.triggering_actor?.id) &&
    String(run.triggering_actor.id) === request.owner && age >= -60_000 && age < MAX_RUN_AGE,
  "untrusted, completed or expired release run");
  const refs = await api(`/git/matching-refs/tags/${request.tag}`);
  const exact = refs.filter((ref) => ref.ref === request.ref);
  check(exact.length === 1 && exact[0].object?.type === "commit" && exact[0].object.sha === request.commit,
    "missing or mismatched lightweight release tag");
  const source = await api(`/git/commits/${request.commit}`);
  check(source.sha === request.commit && typeof source.tree?.sha === "string" &&
    source.tree.sha.length === 40 && SHA.test(source.tree.sha),
    "unknown release source tree");
  return { tree: source.tree.sha, expires: started + MAX_RUN_AGE };
}

async function latestCI(api, request) {
  const workflow = await api("/actions/workflows/ci.yml");
  check(number(workflow?.id) && workflow.path === CI, "untrusted CI workflow");
  const result = await api(`/actions/workflows/${workflow.id}/runs?branch=main&event=push&head_sha=${request.commit}&per_page=100`);
  check(Array.isArray(result.workflow_runs) && result.workflow_runs.length > 0 &&
    result.total_count === result.workflow_runs.length, "incomplete or missing CI result");
  const latest = result.workflow_runs[0];
  check(latest.workflow_id === workflow.id && latest.event === "push" && latest.head_branch === "main" &&
    latest.head_sha === request.commit && latest.status === "completed" && latest.conclusion === "success" &&
    number(latest.repository?.id) && String(latest.repository.id) === request.repoId &&
    number(latest.head_repository?.id) && String(latest.head_repository.id) === request.repoId,
  "latest CI for frozen main must pass");
}

function draftMarker(request, tree) {
  return `NexCab draft ${request.repoId}/${request.run}/${request.commit}/${tree}`;
}

// Accept transport line endings and an optional final newline, preserving Markdown spaces.
function publicBody(body) {
  return body.replaceAll("\r\n", "\n").replace(/\n$/, "");
}

function checkRelease(release, request, { draft, body, id: expectedId }) {
  check(number(release?.id) && (!expectedId || String(release.id) === expectedId) &&
    release.tag_name === request.tag && release.name === request.tag &&
    [request.commit, "main"].includes(release.target_commitish) &&
    release.prerelease === false && release.draft === draft && typeof release.body === "string" &&
    (draft ? release.body === body : publicBody(release.body) === publicBody(body)), "release identity or state conflict");
  return String(release.id);
}

async function findRelease(api, tag) {
  const releases = (await api("/releases?per_page=100", { paginate: true }))
    .filter((release) => release.tag_name === tag);
  check(releases.length <= 1, "duplicate release for the protected tag");
  return releases[0];
}

async function inventory(api, draft, version, { anonymous = false, inProgress = [], originalsOnly = false } = {}) {
  const list = await api(`/releases/${draft}/assets?per_page=100`, { anonymous });
  check(Array.isArray(list), "unknown release inventory");
  const expected = allowed(version);
  const found = new Map();
  const ids = new Set();
  for (const asset of list) {
    const uploaded = asset.state === "uploaded" && number(asset.size) && typeof asset.digest === "string" &&
      asset.digest.length === 71 && /^sha256:[0-9a-f]{64}$/.test(asset.digest);
    check(!originalsOnly || !SUMMARY.includes(asset.name), "draft already contains summary files; reconcile manually");
    check(expected.has(asset.name) && !found.has(asset.name) && number(asset.id) && !ids.has(asset.id) &&
      (uploaded || (asset.state === "starter" && inProgress.includes(asset.name))),
    "extra, duplicate or incomplete release asset");
    found.set(asset.name, asset);
    ids.add(asset.id);
  }
  return found;
}

function checkMetadata(asset, expected) {
  check(asset && asset.size === expected.length && asset.digest === `sha256:${hash(expected)}`,
    "release asset metadata differs from approved bytes");
}

async function readAsset(api, list, name, anonymous = false) {
  const entry = list.get(name);
  check(entry, "missing release asset");
  const bytes = await api(`/releases/assets/${entry.id}`, { asset: name, anonymous });
  checkMetadata(entry, bytes);
  return bytes;
}

function local(dir, required) {
  check(typeof dir === "string" && fs.lstatSync(dir).isDirectory(), "invalid local package directory");
  check(equal(fs.readdirSync(dir).sort(), [...required].sort()), "unexpected local package directory contents");
  return new Map([...required].map((name) => {
    const file = path.join(dir, name);
    const stat = fs.lstatSync(file);
    check(stat.isFile() && stat.nlink === 1 && number(stat.size), "invalid local package file");
    return [name, fs.readFileSync(file)];
  }));
}

function pair(version, platform, assets) {
  const [name, sidecar] = names(version, platform);
  const bytes = assets.get(name);
  const digest = hash(bytes);
  check(bytes.length > 0 && assets.get(sidecar).equals(Buffer.from(`${digest}  ${name}\n`)),
    "package SHA-256 sidecar differs from the original");
  return { bytes: bytes.length, digest };
}

function proofs(env) {
  return new Map(PLATFORMS.map((platform) => {
    const key = platform.toUpperCase();
    const digest = env[`${key}_SHA256`];
    const bytes = env[`${key}_BYTES`];
    check(typeof digest === "string" && DIGEST.test(digest) && digest.length === 64 && id(bytes),
      "missing build verification evidence");
    return [platform, { digest, bytes: Number(bytes) }];
  }));
}

function summary(bundle, request, tree) {
  const report = JSON.parse(bundle.get("summary.json").toString("utf8"));
  check(report.channel === "release" && report.version === request.version &&
    report.source_commit === request.commit && report.source_tree === tree &&
    report.dirty === false && report.release_authorized === false &&
    Array.isArray(report.packages) && report.packages.length === PLATFORMS.length, "summary source mismatch");
  let sums = "";
  for (const [index, platform] of PLATFORMS.entries()) {
    const [name, sidecar] = names(request.version, platform);
    const pairRecord = pair(request.version, platform, bundle);
    const record = report.packages[index];
    const side = bundle.get(sidecar);
    check(record?.platform === platform && record.arch === "x86_64" && record.version === request.version &&
      record.path === name && record.sha256 === pairRecord.digest && record.bytes === pairRecord.bytes &&
      equal(record.sidecar, { path: sidecar, bytes: side.length, sha256: hash(side) }), "summary package record mismatch");
    sums += `${pairRecord.digest}  ${name}\n`;
  }
  check(bundle.get("SHA256SUMS").equals(Buffer.from(sums)), "final SHA256SUMS mismatch");
}

async function matches(api, draft, version, expected, anonymous = false) {
  const list = await inventory(api, draft, version, { anonymous });
  check(list.size === expected.size, "incomplete or extra release assets");
  for (const [name, bytes] of expected) {
    check(bytes.equals(await readAsset(api, list, name, anonymous)), "release asset differs from verified original");
  }
}

function savePackages(directory, version, assets) {
  fs.mkdirSync(directory, { mode: 0o700 });
  try {
    for (const platform of PLATFORMS) {
      const subdir = path.join(directory, platform);
      fs.mkdirSync(subdir, { mode: 0o700 });
      for (const name of names(version, platform)) {
        fs.writeFileSync(path.join(subdir, name), assets.get(name), { flag: "wx", mode: 0o600 });
      }
    }
  } catch (error) {
    fs.rmSync(directory, { recursive: true });
    throw error;
  }
}

async function main(mode, env, fetchImpl = fetch, now = Date.now, readNotes = releaseNotes) {
  check(["gate", "stage", "fetch", "publish"].includes(mode), "invalid release command");
  const request = context(env, JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8")));
  const api = client(request.repository, env.RELEASE_TOKEN, fetchImpl, request.tag, request.repoId);
  const { tree, expires } = await liveSource(api, request, now);
  const marker = draftMarker(request, tree);
  let notes;
  if (mode === "gate" || mode === "publish") {
    try {
      notes = readNotes(path.resolve(__dirname, "../.."), request.commit);
    } catch {
      throw new Rejected("Missing or invalid .github/RELEASE.md in the frozen commit.");
    }
  }
  const originalNames = packages(request.version);
  const output = (text) => fs.appendFileSync(env.GITHUB_OUTPUT, text);
  const current = () => check(now() < expires, "release run expired before mutation");
  async function refresh() {
    check((await liveSource(api, request, now)).tree === tree, "release source tree changed");
  }
  if (mode === "gate") {
    await latestCI(api, request);
    let release = await findRelease(api, request.tag);
    if (!release) {
      await refresh();
      await latestCI(api, request);
      release = await findRelease(api, request.tag);
      if (!release) {
        current();
        release = await api("/releases", { method: "POST", json: {
          tag_name: request.tag, name: request.tag, target_commitish: request.commit, body: marker,
          draft: true, prerelease: false, generate_release_notes: false,
        } });
      }
    }
    const verified = checkRelease(release, request, { draft: true, body: marker });
    await inventory(api, verified, request.version, { originalsOnly: true });
    output(`draft=${verified}\ntree=${tree}\nattempt=${request.attempt}\n`);
    return;
  }

  const draft = env.RELEASE_DRAFT;
  check(id(draft) && env.RELEASE_TREE === tree && env.RELEASE_ATTEMPT === request.attempt,
    "missing or mismatched gate result");
  const verifyDraft = async () => checkRelease(await api(`/releases/${draft}`), request,
    { draft: true, body: marker, id: draft });
  await verifyDraft();

  async function upload(assets, options) {
    const prior = await inventory(api, draft, request.version, options);
    for (const [name, bytes] of assets) {
      if (prior.has(name)) {
        check(bytes.equals(await readAsset(api, prior, name)), "existing asset differs from the original");
      }
    }
    for (const [name, bytes] of assets) {
      if (prior.has(name)) continue;
      await refresh();
      const latest = await inventory(api, draft, request.version, options);
      await verifyDraft();
      check(!latest.has(name), "missing asset appeared before upload");
      // GitHub rejects a conflicting asset name. A lost response must never trigger an overwrite or deletion.
      current();
      await api(`/releases/${draft}/assets?name=${encodeURIComponent(name)}`, { method: "POST", upload: bytes });
    }
  }

  if (mode === "stage") {
    const platform = env.PACKAGE_PLATFORM;
    check(PLATFORMS.includes(platform), "invalid package platform");
    const assets = local(env.PACKAGE_DIR, names(request.version, platform));
    const proof = pair(request.version, platform, assets);
    const inProgress = names(request.version, PLATFORMS.find((other) => other !== platform));
    const options = { inProgress, originalsOnly: true };
    await upload(assets, options);
    const list = await inventory(api, draft, request.version, options);
    for (const [name, bytes] of assets) {
      check(bytes.equals(await readAsset(api, list, name)), "staged bytes differ from the local package");
    }
    await verifyDraft();
    output(`digest=${proof.digest}\nbytes=${proof.bytes}\n`);
    return;
  }

  const approved = proofs(env);
  const originals = new Map();
  const list = await inventory(api, draft, request.version, { originalsOnly: true });
  if (mode === "fetch") check(list.size === originalNames.length, "draft does not contain exactly the four platform files");
  for (const name of originalNames) originals.set(name, await readAsset(api, list, name));
  for (const platform of PLATFORMS) {
    check(equal(pair(request.version, platform, originals), approved.get(platform)),
      "draft package differs from build verification");
  }
  if (mode === "fetch") {
    await verifyDraft();
    savePackages(env.BUNDLE_DIR, request.version, originals);
    return;
  }

  const bundle = local(env.BUNDLE_DIR, allowed(request.version));
  summary(bundle, request, tree);
  for (const [name, bytes] of originals) check(bytes.equals(bundle.get(name)), "summary replaced an original file");
  await latestCI(api, request);
  await upload(new Map(SUMMARY.map((name) => [name, bundle.get(name)])));
  await matches(api, draft, request.version, bundle);
  await refresh();
  await latestCI(api, request);
  const finalAssets = await inventory(api, draft, request.version);
  check(finalAssets.size === bundle.size, "complete release assets are required");
  for (const [name, bytes] of bundle) checkMetadata(finalAssets.get(name), bytes);
  await verifyDraft();
  current();
  let published;
  try {
    published = await api(`/releases/${draft}`, { method: "PATCH", json: { draft: false, body: notes } });
  } catch {
    throw new Rejected("Publication outcome is uncertain. Inspect the actual Release before acting.");
  }
  try {
    const expected = { draft: false, body: notes, id: draft };
    checkRelease(published, request, expected);
    checkRelease(await api(`/releases/tags/${request.tag}`, { anonymous: true }), request, expected);
    await matches(api, draft, request.version, bundle, true);
  } catch {
    throw new Rejected("Publication was acknowledged but public verification failed. Inspect the actual Release and downloads.");
  }
}

if (require.main === module) {
  main(process.argv[2], process.env).catch((error) => {
    console.error(error instanceof Rejected ? error.message : "Release input or transport check failed.");
    console.error("Stop and reconcile the protected tag, draft or public assets. Preserve all remote files.");
    process.exitCode = 1;
  });
}

module.exports = { context, client, main };
