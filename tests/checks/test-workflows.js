'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { parse } = require('yaml');

const ROOT = path.resolve(__dirname, '../..');
const RUNNERS = ['ubuntu-24.04', 'windows-2022'];
const COMMIT = 'ab'.repeat(20);
const OTHER_COMMIT = 'cd'.repeat(20);
const CREDENTIALS = /\b(?:secrets|GH_TOKEN|GITHUB_TOKEN)\b|github\s*(?:\.\s*token|\[\s*['"]token)/i;

function loadWorkflow(name) {
  return parse(fs.readFileSync(path.join(ROOT, `.github/workflows/${name}.yml`), 'utf8'));
}

function actionSteps(job, action) {
  return job.steps.filter(step => step.uses?.startsWith(`actions/${action}@`));
}

test('CI uses read-only permissions and pinned actions without uploading artifacts or caches', () => {
  const workflow = loadWorkflow('ci');
  assert.deepEqual(workflow.permissions, { contents: 'read' });
  assert.equal(workflow.env.GIT_CONFIG_COUNT, '1');
  assert.equal(workflow.env.GIT_CONFIG_KEY_0, 'core.autocrlf');
  assert.equal(workflow.env.GIT_CONFIG_VALUE_0, 'false');
  assert.doesNotMatch(JSON.stringify(workflow), CREDENTIALS);
  for (const [id, job] of Object.entries(workflow.jobs)) {
    for (const key of ['permissions', 'uses', 'environment', 'continue-on-error']) {
      assert.equal(job[key], undefined, id + '.' + key);
    }
    assert.deepEqual(actionSteps(job, 'checkout').map(step => step.with), [{
      'fetch-depth': 0, 'persist-credentials': false,
    }], id);
    assert.deepEqual(actionSteps(job, 'setup-node').map(step => step.with), [{
      'node-version': '24.21.0', 'package-manager-cache': false,
    }], id);
    checkSteps(job.steps, /^(?:actions\/(?:checkout|setup-node))@[0-9a-f]{40}$/);
    assert.doesNotMatch(JSON.stringify(job.steps), /\bgh\s+(?:api|release)\b|upload-artifact|actions\/cache/);
  }
});

function checkSteps(steps, actions) {
  for (const step of steps) {
    assert.equal(step['continue-on-error'], undefined, step.name);
    if (step.uses) assert.match(step.uses, actions, step.name);
    if (!step.run) continue;
    assert.doesNotMatch(step.run, /\$\{\{|\bgit\s+push\b|\bgh\s+release\b/, step.name);
    for (const [repositoryPath] of step.run.matchAll(/\b(?:scripts|tests)\/[\w./-]+\.(?:js|sh|ps1|ya?ml)\b/g)) {
      assert.equal(path.posix.normalize(repositoryPath), repositoryPath);
      assert.ok(fs.statSync(path.join(ROOT, repositoryPath)).isFile(), repositoryPath);
    }
    if (!step.shell || step.shell === 'bash') {
      execFileSync('bash', ['--noprofile', '--norc', '-n'], { input: step.run, env: { PATH: process.env.PATH } });
    }
  }
}

test('CI checks both platforms and calls the explicit Rust test whitelist', () => {
  const workflow = loadWorkflow('ci');
  assert.deepEqual(Object.keys(workflow.on).sort(), ['pull_request', 'push']);
  assert.deepEqual(workflow.on.push, { branches: ['**'] });
  const job = workflow.jobs.verify;
  assert.deepEqual(job.strategy.matrix.os, RUNNERS);
  assert.equal(job['runs-on'], '${{ matrix.os }}');
  assert.equal(job.env.RUSTUP_TOOLCHAIN, '1.100.0');
  assert.equal(job.env.NEXCAB_RELEASE_CHANNEL, 'dev');
  const commands = job.steps.flatMap(step => step.run?.trim().split('\n').map(line => line.trim()) ?? []);
  for (const command of [
    'node scripts/build/build.js --debug --target x86_64-pc-windows-msvc --crt static',
    'node scripts/build/prepare-russh.js', 'cargo fmt --all -- --check', 'cargo check --workspace --locked',
    'cargo clippy --workspace --all-targets --locked -- -D warnings',
    'node scripts/checks/versions.js --mode dev --check-ci', 'node scripts/checks/rust-tests.js', 'npm run test-workflows',
  ]) assert.ok(commands.includes(command), command);
  const locked = job.steps.filter(step => step.run?.trim() === 'cargo build --workspace --locked');
  assert.equal(locked.length, 1, 'both platforms need the independent locked build');
  assert.equal(locked[0].if, undefined);
  assert.equal(locked[0].env?.CARGO_TARGET_DIR, undefined);
  const whitelist = job.steps.find(step => step.run?.trim() === 'node scripts/checks/rust-tests.js');
  assert.equal(whitelist.if, undefined);
  assert.doesNotMatch(JSON.stringify(workflow.jobs), /\bcargo\s+(?:\+\S+\s+)?test\b/);
});

test('Linux CI builds fresh paired debug executables before running upgrade tests', () => {
  const workflow = loadWorkflow('ci');
  const { verify } = workflow.jobs;
  const [upgrade, ...duplicates] = verify.steps.filter(step => /\bnpm run test-upgrade\b/.test(step.run));
  assert.ok(upgrade);
  assert.equal(duplicates.length, 0);
  assert.equal(upgrade.if, "runner.os == 'Linux'");
  assert.equal(upgrade.shell, 'bash');
  assert.deepEqual(upgrade.env, {
    CARGO_TARGET_DIR: '${{ runner.temp }}/nexcab-upgrade',
    CARGO_PROFILE_DEV_DEBUG: '0',
    CARGO_PROFILE_TEST_DEBUG: '0',
    NEXCAB_TEST_PROFILE: 'debug',
  });
  for (const key of ['CARGO_PROFILE_DEV_DEBUG', 'CARGO_PROFILE_TEST_DEBUG']) {
    for (const scope of [workflow, ...Object.values(workflow.jobs),
      ...Object.values(workflow.jobs).flatMap(job => job.steps).filter(step => step !== upgrade)]) {
      assert.equal(scope.env?.[key], undefined, `${key} must be scoped to the upgrade step`);
    }
  }
  assert.ok(verify.steps.slice(0, verify.steps.indexOf(upgrade))
    .some(step => step.run === 'node scripts/build/prepare-russh.js'));
  const commands = upgrade.run.split('\n').map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  assert.deepEqual(commands, [
    'set -euo pipefail',
    'if [ -e "$CARGO_TARGET_DIR" ] || [ -L "$CARGO_TARGET_DIR" ]; then',
    'echo "Upgrade build directory already exists: $CARGO_TARGET_DIR" >&2',
    'exit 1',
    'fi',
    'cargo build --workspace --locked',
    'for binary in nexcab nexcabd; do',
    'file="$CARGO_TARGET_DIR/debug/$binary"',
    'if [ ! -f "$file" ] || [ ! -x "$file" ]; then',
    'echo "Missing executable upgrade test binary: $file" >&2',
    'exit 1',
    'fi',
    'done',
    'npm run test-upgrade',
  ]);
});

test('package accepts only a controlled call and uses two independent native jobs', () => {
  const workflow = loadWorkflow('package');
  assert.deepEqual(Object.keys(workflow.on), ['workflow_call']);
  assert.deepEqual(workflow.on.workflow_call.inputs, {
    platform: { type: 'string', required: true },
    draft: { type: 'string', required: true },
    tree: { type: 'string', required: true },
    attempt: { type: 'string', required: true },
  });
  assert.equal(workflow.on.workflow_call.outputs.digest.value, '${{ jobs.compare.outputs.digest }}');
  assert.equal(workflow.on.workflow_call.outputs.bytes.value, '${{ jobs.compare.outputs.bytes }}');
  assert.equal(workflow.on.workflow_call.outputs.attempt.value, '${{ jobs.compare.outputs.attempt }}');
  assert.deepEqual(workflow.permissions, { actions: 'read', contents: 'write' });
  assert.equal(workflow.env.GIT_CONFIG_COUNT, '1');
  assert.equal(workflow.env.GIT_CONFIG_KEY_0, 'core.autocrlf');
  assert.equal(workflow.env.GIT_CONFIG_VALUE_0, 'false');
  assert.equal(workflow.env.NEXCAB_RELEASE_CHANNEL, 'release');
  assert.equal(workflow.env.PACKAGE_PLATFORM, '${{ inputs.platform }}');
  assert.equal(workflow.env.RELEASE_DRAFT, '${{ inputs.draft }}');
  assert.equal(workflow.env.RELEASE_TREE, '${{ inputs.tree }}');
  assert.equal(workflow.env.RELEASE_ATTEMPT, '${{ inputs.attempt }}');
  assert.match(workflow.env.PACKAGE_DIR, /^\$\{\{ github.workspace \}\}\/dist\/release\//);
  assert.match(workflow.env.PACKAGE_DIR, /x86_64-unknown-linux-musl.*x86_64-pc-windows-msvc/);
  assert.doesNotMatch(JSON.stringify(workflow.env), CREDENTIALS);
  assert.doesNotMatch(JSON.stringify(workflow), /upload-artifact|download-artifact|actions\/cache/);

  const { stage, compare } = workflow.jobs;
  assert.deepEqual(Object.keys(workflow.jobs), ['stage', 'compare']);
  assert.equal(stage.needs, undefined);
  assert.deepEqual(stage.outputs, { attempt: '${{ steps.stage.outputs.attempt }}' });
  assert.equal(compare.needs, 'stage');
  assert.deepEqual(compare.outputs, {
    digest: '${{ steps.compare.outputs.digest }}', bytes: '${{ steps.compare.outputs.bytes }}',
    attempt: '${{ steps.compare.outputs.attempt }}',
  });
  assert.deepEqual(stage.steps.slice(0, -1), compare.steps.slice(1, -1));
  assert.deepEqual(compare.steps[0].env, { FIRST_ROUND_ATTEMPT: '${{ needs.stage.outputs.attempt }}' });
  for (const [id, job] of Object.entries(workflow.jobs)) {
    assert.equal(job['runs-on'], "${{ inputs.platform == 'linux' && 'ubuntu-24.04' || 'windows-2022' }}");
    assert.equal(job.uses, undefined);
    assert.equal(job.environment, undefined);
    assert.equal(job.strategy, undefined);
    assert.equal(job['continue-on-error'], undefined);
    const steps = id === 'compare' ? job.steps.slice(1) : job.steps;
    const [checkout, node, linux, windows, controller] = steps;
    assert.match(checkout.run, /git .*fetch --no-tags/);
    assert.match(checkout.run, /git rev-parse 'HEAD\^\{tree\}'/);
    assert.match(checkout.run, /git rev-parse --is-shallow-repository/);
    assert.deepEqual(node.with, {
      'node-version': '24.21.0', 'package-manager-cache': false, token: '',
    });
    assert.equal(linux.if, "inputs.platform == 'linux'");
    assert.ok(linux.run.includes('docker compose -f scripts/build/compose.yaml build linux-musl'));
    assert.match(linux.run, /bash\s+scripts\/build\.sh\s+--docker\s+--package\s+--target\s+linux-musl\b/);
    assert.equal(windows.if, "inputs.platform == 'windows'");
    assert.equal(windows.env.RUSTUP_TOOLCHAIN, '1.100.0-x86_64-pc-windows-msvc');
    assert.match(windows.run, /node\s+scripts\/build\/build\.js\s+--package\s+--target\s+x86_64-pc-windows-msvc\s+--crt\s+static\b/);
    assert.match(windows.run, /CARGO_HOME = Join-Path \$env:RUNNER_TEMP 'cargo'/);
    assert.doesNotMatch(JSON.stringify(job.steps.slice(0, -1)), CREDENTIALS);
    assert.deepEqual(controller.env, { RELEASE_TOKEN: '${{ github.token }}' });
    assert.equal(controller.id, id);
    assert.ok(controller.run.startsWith("env -u NODE_OPTIONS -u NODE_PATH node scripts/release/github.js " + id + "\n"));
    assert.match(controller.run, /attempt=%s.*RELEASE_ATTEMPT.*GITHUB_OUTPUT/);
    checkSteps(job.steps, /^actions\/setup-node@[0-9a-f]{40}$/);
  }
  assert.equal(compare.steps[0].run, 'test "$FIRST_ROUND_ATTEMPT" = "$GITHUB_RUN_ATTEMPT"');
});

const TREE = 'ef'.repeat(20);

function checkoutFixture(run, overrides = {}) {
  const result = spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', `
    git() {
      case "$*" in
        'init --quiet') printf 'init\\n' ;;
        '-c credential.helper= -c http.followRedirects=false fetch --no-tags https://github.com/fixture/project.git refs/tags/v0.1.0:refs/tags/v0.1.0')
          printf 'fetch\\n' ;;
        'cat-file -t refs/tags/v0.1.0') printf '%s\\n' "$GIT_TYPE" ;;
        'rev-parse refs/tags/v0.1.0') printf '%s\\n' "$GIT_TAG_COMMIT" ;;
        "checkout --quiet --detach $GITHUB_SHA") printf 'checkout\\n' ;;
        'rev-parse HEAD') printf '%s\\n' "$GIT_HEAD" ;;
        'rev-parse HEAD^{tree}') printf '%s\\n' "$GIT_TREE" ;;
        'rev-parse --is-shallow-repository') printf '%s\\n' "$GIT_SHALLOW" ;;
        'status --porcelain') printf '%s' "$GIT_STATUS" ;;
        *) return 98 ;;
      esac
    }
    ${run}
  `], {
    env: {
      PATH: process.env.PATH, GITHUB_ACTIONS: 'true', GITHUB_SERVER_URL: 'https://github.com',
      GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/tags/v0.1.0', GITHUB_REF_PROTECTED: 'true',
      GITHUB_RUN_ATTEMPT: '1', GITHUB_REPOSITORY: 'fixture/project', TRUSTED_REPOSITORY: 'fixture/project',
      GITHUB_REPOSITORY_ID: '123', TRUSTED_REPOSITORY_ID: '123', GITHUB_ACTOR_ID: '456', TRUSTED_OWNER_ID: '456',
      GITHUB_SHA: COMMIT, FROZEN_COMMIT: COMMIT, GITHUB_WORKFLOW_SHA: COMMIT,
      GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/release.yml@refs/tags/v0.1.0',
      GITHUB_ACTOR: 'owner', GITHUB_TRIGGERING_ACTOR: 'owner',
      PACKAGE_PLATFORM: 'linux', RELEASE_DRAFT: '789', RELEASE_TREE: TREE, RELEASE_ATTEMPT: '1',
      GIT_TYPE: 'commit', GIT_TAG_COMMIT: COMMIT, GIT_HEAD: COMMIT, GIT_TREE: TREE, GIT_SHALLOW: 'false', GIT_STATUS: '',
      ...overrides,
    },
    encoding: 'utf8',
  });
  assert.ifError(result.error);
  return result;
}

test('release checkout shells reject untrusted contexts before any Git command', () => {
  const release = loadWorkflow('release');
  const packageBuild = loadWorkflow('package').jobs.stage.steps[0].run;
  const gate = release.jobs.gate.steps[0].run;
  for (const run of [gate, packageBuild]) {
    const result = checkoutFixture(run);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'init\nfetch\ncheckout\n');
    for (const overrides of [
      { GITHUB_ACTIONS: 'false' }, { GITHUB_SERVER_URL: 'https://example.invalid' }, { GITHUB_EVENT_NAME: 'workflow_dispatch' },
      { GITHUB_EVENT_NAME: 'pull_request' }, { GITHUB_REF: 'refs/heads/main' }, { GITHUB_REF: 'refs/tags/v0.1.1' },
      { GITHUB_REF_PROTECTED: 'false' }, { GITHUB_RUN_ATTEMPT: '02' }, { GITHUB_TRIGGERING_ACTOR: 'other' },
      { GITHUB_REPOSITORY: 'fixture/other' }, { GITHUB_REPOSITORY_ID: '124' }, { GITHUB_REPOSITORY_ID: '' },
      { GITHUB_REPOSITORY_ID: '01', TRUSTED_REPOSITORY_ID: '01' }, { GITHUB_REPOSITORY: '../foo', TRUSTED_REPOSITORY: '../foo' },
      { GITHUB_ACTOR_ID: '457' }, { TRUSTED_OWNER_ID: '' }, { GITHUB_SHA: OTHER_COMMIT },
      { FROZEN_COMMIT: '' }, { GITHUB_WORKFLOW_SHA: OTHER_COMMIT },
      { GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/ci.yml@refs/heads/main' },
    ]) {
      const rejected = checkoutFixture(run, overrides);
      assert.equal(rejected.status, 1, JSON.stringify(overrides));
      assert.equal(rejected.stdout, '', 'Git must not run before dispatch validation');
    }
    for (const overrides of [
      { GIT_TYPE: 'tag' }, { GIT_TAG_COMMIT: OTHER_COMMIT }, { GIT_HEAD: OTHER_COMMIT },
      { GIT_SHALLOW: 'true' }, { GIT_STATUS: '?? untracked' },
    ]) assert.equal(checkoutFixture(run, overrides).status, 1, JSON.stringify(overrides));
  }

  assert.equal(checkoutFixture(packageBuild, { PACKAGE_PLATFORM: 'windows' }).status, 0);
  assert.equal(checkoutFixture(packageBuild, { GITHUB_RUN_ATTEMPT: '2', RELEASE_ATTEMPT: '2' }).status, 0);
  for (const overrides of [
    { RELEASE_DRAFT: '' }, { RELEASE_DRAFT: '1\n2' }, { RELEASE_TREE: 'HEAD' }, { PACKAGE_PLATFORM: '../linux' },
    { GITHUB_RUN_ATTEMPT: '2' }, { RELEASE_ATTEMPT: '' },
  ]) {
    const rejected = checkoutFixture(packageBuild, overrides);
    assert.equal(rejected.status, 1, JSON.stringify(overrides));
    assert.equal(rejected.stdout, '');
  }
  assert.equal(checkoutFixture(packageBuild, { GIT_TREE: OTHER_COMMIT }).status, 1);
});
