'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { parse } = require('yaml');

const ROOT = path.resolve(__dirname, '../..');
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
  assert.deepEqual(workflow.on.push, { branches: ['main'] });
  assert.equal(workflow.on.pull_request, null);
  const job = workflow.jobs.verify;
  assert.equal(job.if, undefined);
  assert.equal(job.needs, undefined);
  assert.deepEqual(job.strategy, {
    'fail-fast': false,
    matrix: { include: [
      { os: 'ubuntu-24.04', name: 'ubuntu-24.04', verify: true, upgrade: 'migration' },
      { os: 'windows-2022', name: 'windows-2022', verify: true },
      { os: 'ubuntu-24.04', name: 'Ubuntu upgrade recovery', upgrade: 'recovery' },
    ] },
  });
  assert.equal(job['runs-on'], '${{ matrix.os }}');
  assert.equal(job.name, '${{ matrix.name }}');
  assert.equal(job.env.RUSTUP_TOOLCHAIN, '1.100.0');
  assert.equal(job.env.NEXCAB_RELEASE_CHANNEL, 'dev');

  const linuxVerify = "matrix.verify && runner.os == 'Linux'";
  for (const command of ['node scripts/build/prepare-russh.js', 'cargo build --workspace --locked']) {
    const steps = job.steps.filter(step => step.run?.trim() === command);
    assert.equal(steps.length, 1, command);
    assert.equal(steps[0].if, undefined, command);
    assert.equal(steps[0].env, undefined, command);
  }
  for (const command of [
    'npm run test-prepare',
    'cargo check --workspace --locked',
    'cargo clippy --workspace --all-targets --locked -- -D warnings',
    'node scripts/checks/rust-tests.js',
  ]) assert.equal(job.steps.find(step => step.run?.trim() === command)?.if, 'matrix.verify', command);
  for (const command of [
    'cargo fmt --all -- --check',
    'npm run test-versions',
    'npm run test-release',
    'npm run test-packaging',
    'npm run test-build',
    'npm run test-workflows',
  ]) assert.equal(job.steps.find(step => step.run?.trim() === command)?.if, linuxVerify, command);

  const archives = job.steps.filter(step => step.run === 'npm run test-archives');
  assert.deepEqual(archives.map(step => step.if), ["runner.os == 'Windows'", linuxVerify]);
  const staticCrt = job.steps.find(step => step.id === 'windows-archives');
  assert.equal(staticCrt.if, "runner.os == 'Windows'");
  assert.equal(staticCrt.env.CARGO_TARGET_DIR, '${{ runner.temp }}/nexcab-archives');
  assert.match(staticCrt.run, /node scripts\/build\/build\.js --debug --target x86_64-pc-windows-msvc --crt static\b/);
  assert.equal(archives[0].env.CARGO_TARGET_DIR, '${{ steps.windows-archives.outputs.target_dir }}');

  const versions = job.steps.find(step => /scripts\/checks\/versions\.js/.test(step.run));
  const build = job.steps.find(step => step.run === 'cargo build --workspace --locked');
  assert.ok(job.steps.indexOf(build) < job.steps.indexOf(versions));
  assert.equal(versions.if, 'matrix.verify');
  assert.match(versions.run, /node scripts\/checks\/versions\.js --mode dev --check-ci/);
  assert.ok(versions.run.includes('--bin-nexcab "$bin_dir/nexcab$suffix" --bin-nexcabd "$bin_dir/nexcabd$suffix"'));
  assert.doesNotMatch(JSON.stringify(workflow.jobs), /\bcargo\s+(?:\+\S+\s+)?test\b/);
});

test('Linux CI upgrade groups reuse each runner’s fresh paired debug executables', () => {
  const workflow = loadWorkflow('ci');
  const { verify } = workflow.jobs;
  const configure = verify.steps.find(step => /CARGO_PROFILE_DEV_DEBUG=0/.test(step.run));
  const build = verify.steps.find(step => step.run === 'cargo build --workspace --locked');
  const [upgrade, ...duplicates] = verify.steps.filter(step => /\btests\/upgrade\/test-upgrade\.js\b/.test(step.run));
  assert.ok(upgrade);
  assert.equal(duplicates.length, 0);
  assert.ok(verify.steps.indexOf(configure) < verify.steps.indexOf(build));
  assert.ok(verify.steps.indexOf(build) < verify.steps.indexOf(upgrade));
  assert.equal(configure.if, "runner.os == 'Linux'");
  assert.match(configure.run, /target_dir="\$RUNNER_TEMP\/nexcab"/);
  assert.match(configure.run, /\[ -e "\$target_dir" \] \|\| \[ -L "\$target_dir" \]/);
  assert.match(configure.run, /echo "CARGO_TARGET_DIR=\$target_dir"/);
  assert.match(configure.run, /echo "CARGO_PROFILE_TEST_DEBUG=0"/);
  assert.match(configure.run, />> "\$GITHUB_ENV"/);
  assert.equal(upgrade.if, 'matrix.upgrade');
  assert.equal(upgrade.shell, 'bash');
  assert.deepEqual(upgrade.env, {
    NEXCAB_TEST_PROFILE: 'debug',
    UPGRADE_TEST_GROUP: '${{ matrix.upgrade }}',
  });
  for (const key of ['CARGO_PROFILE_DEV_DEBUG', 'CARGO_PROFILE_TEST_DEBUG']) {
    for (const scope of [workflow, ...Object.values(workflow.jobs),
      ...Object.values(workflow.jobs).flatMap(job => job.steps)]) {
      assert.equal(scope.env?.[key], undefined, `${key} must be confined to the Linux runner`);
    }
  }
  assert.ok(verify.steps.slice(0, verify.steps.indexOf(build))
    .some(step => step.run === 'node scripts/build/prepare-russh.js'));
  const commands = upgrade.run.split('\n').map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  assert.deepEqual(commands, [
    'set -euo pipefail',
    'for binary in nexcab nexcabd; do',
    'file="$CARGO_TARGET_DIR/debug/$binary"',
    'if [ ! -f "$file" ] || [ ! -x "$file" ]; then',
    'echo "Missing executable upgrade test binary: $file" >&2',
    'exit 1',
    'fi',
    'done',
    'node tests/upgrade/test-upgrade.js --group "$UPGRADE_TEST_GROUP"',
  ]);
});

test('package accepts only a controlled call and uses one native build job', () => {
  const workflow = loadWorkflow('package');
  assert.deepEqual(Object.keys(workflow.on), ['workflow_call']);
  assert.deepEqual(workflow.on.workflow_call.inputs, {
    platform: { type: 'string', required: true },
    draft: { type: 'string', required: true },
    tree: { type: 'string', required: true },
    attempt: { type: 'string', required: true },
  });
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

  assert.deepEqual(workflow.on.workflow_call.outputs, {
    digest: { description: 'SHA-256 of the verified native package', value: '${{ jobs.build.outputs.digest }}' },
    bytes: { description: 'Size of the verified native package', value: '${{ jobs.build.outputs.bytes }}' },
  });
  const { build } = workflow.jobs;
  assert.deepEqual(Object.keys(workflow.jobs), ['build']);
  assert.equal(build.needs, undefined);
  assert.deepEqual(build.outputs, {
    digest: '${{ steps.stage.outputs.digest }}', bytes: '${{ steps.stage.outputs.bytes }}',
  });
  assert.equal(build['runs-on'], "${{ inputs.platform == 'linux' && 'ubuntu-24.04' || 'windows-2022' }}");
  assert.equal(build.uses, undefined);
  assert.equal(build.environment, undefined);
  assert.equal(build.strategy, undefined);
  assert.equal(build['continue-on-error'], undefined);
  const [checkout, node, linux, windows, controller] = build.steps;
  assert.equal(build.steps.length, 5);
  assert.match(checkout.run, /git .*fetch --no-tags/);
  assert.match(checkout.run, /git rev-parse 'HEAD\^\{tree\}'/);
  assert.match(checkout.run, /git rev-parse --is-shallow-repository/);
  assert.match(checkout.run, /stable_tag_re/);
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
  assert.doesNotMatch(JSON.stringify(build.steps.slice(0, -1)), CREDENTIALS);
  assert.equal(controller.id, 'stage');
  assert.deepEqual(controller.env, { RELEASE_TOKEN: '${{ github.token }}' });
  assert.equal(controller.run, "env -u NODE_OPTIONS -u NODE_PATH node scripts/release/github.js stage");
  checkSteps(build.steps, /^actions\/setup-node@[0-9a-f]{40}$/);
});

const TREE = 'ef'.repeat(20);

function checkoutFixture(run, overrides = {}) {
  const result = spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', `
    git() {
      case "$*" in
        'init --quiet') printf 'init\\n' ;;
        '-c credential.helper= -c http.followRedirects=false fetch --no-tags https://github.com/fixture/project.git refs/tags/'*)
          printf 'fetch\\n' ;;
        'cat-file -t refs/tags/'*) printf '%s\\n' "$GIT_TYPE" ;;
        'rev-parse refs/tags/'*) printf '%s\\n' "$GIT_TAG_COMMIT" ;;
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
  const packageBuild = loadWorkflow('package').jobs.build.steps[0].run;
  const gate = release.jobs.gate.steps[0].run;
  for (const run of [gate, packageBuild]) {
    const result = checkoutFixture(run);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'init\nfetch\ncheckout\n');
    for (const overrides of [
      { GITHUB_ACTIONS: 'false' }, { GITHUB_SERVER_URL: 'https://example.invalid' }, { GITHUB_EVENT_NAME: 'workflow_dispatch' },
      { GITHUB_EVENT_NAME: 'pull_request' }, { GITHUB_REF: 'refs/heads/main' }, { GITHUB_REF: 'refs/tags/v0.1.1-rc.1' },
      { GITHUB_REF: 'refs/tags/v01.2.3' }, { GITHUB_REF: 'refs/tags/v1.2' },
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
  assert.equal(checkoutFixture(packageBuild, {
    GITHUB_REF: 'refs/tags/v1.2.3',
    GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/release.yml@refs/tags/v1.2.3',
  }).status, 0);
  assert.equal(checkoutFixture(gate, {
    GITHUB_REF: 'refs/tags/v1.2.3',
    GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/release.yml@refs/tags/v1.2.3',
  }).status, 0);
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
