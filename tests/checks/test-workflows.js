'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { Script } = require('node:vm');
const { parse } = require('yaml');

const ROOT = path.resolve(__dirname, '../..');
const CHANNELS = ['dev', 'candidate', 'release'];
const RUNNERS = ['ubuntu-24.04', 'windows-2022'];
const COMMIT = 'ab'.repeat(20);
const OTHER_COMMIT = 'cd'.repeat(20);
const BUNDLE = '${{ env.BUNDLE }}';
const CHECK_PRIVATE = 'Recheck live repository visibility before controlled upload';
const CREDENTIALS = /\b(?:secrets|GH_TOKEN|GITHUB_TOKEN)\b|github\s*(?:\.\s*token|\[\s*['"]token)/i;

function loadWorkflow(name) {
  return parse(fs.readFileSync(path.join(ROOT, `.github/workflows/${name}.yml`), 'utf8'));
}

function actionSteps(job, action) {
  return job.steps.filter(step => step.uses?.startsWith(`actions/${action}@`));
}

for (const name of ['ci', 'package']) {
  test(`${name} uses read-only permissions and pinned actions with safe inputs`, () => {
    const workflow = loadWorkflow(name);
    assert.deepEqual(workflow.permissions, { contents: 'read' });
    assert.equal(workflow.env.GIT_CONFIG_COUNT, '1');
    assert.equal(workflow.env.GIT_CONFIG_KEY_0, 'core.autocrlf');
    assert.equal(workflow.env.GIT_CONFIG_VALUE_0, 'false');
    const { jobs, ...settings } = workflow;
    assert.doesNotMatch(JSON.stringify(settings), CREDENTIALS);
    const actions = name === 'ci' ? 'checkout|setup-node' : 'checkout|setup-node|upload-artifact|download-artifact';
    for (const [id, job] of Object.entries(jobs)) {
      const { steps, ...jobSettings } = job;
      assert.doesNotMatch(JSON.stringify(jobSettings), CREDENTIALS);
      for (const key of ['permissions', 'uses', 'environment', 'continue-on-error']) {
        assert.equal(job[key], undefined, `${id}.${key}`);
      }
      const checkoutOptions = { 'fetch-depth': 0, 'persist-credentials': false };
      if (name === 'package') checkoutOptions.ref = '${{ github.sha }}';
      assert.deepEqual(actionSteps(job, 'checkout').map(step => step.with), [checkoutOptions], id);
      assert.deepEqual(actionSteps(job, 'setup-node').map(step => step.with), [{
        'node-version': '24.21.0', 'package-manager-cache': false,
      }], id);
      for (const step of steps) {
        const liveCheck = name === 'package' && ['build', 'summary'].includes(id) && step.name === CHECK_PRIVATE;
        if (liveCheck) {
          const { env, ...stepSettings } = step;
          assert.deepEqual(env, { GH_TOKEN: '${{ github.token }}' });
          assert.doesNotMatch(JSON.stringify(stepSettings), CREDENTIALS);
        } else {
          assert.doesNotMatch(JSON.stringify(step), CREDENTIALS);
        }
        assert.equal(step['continue-on-error'], undefined, step.name);
        if (step.uses) assert.match(step.uses, new RegExp(`^actions/(${actions})@[0-9a-f]{40}$`), id);
        if (!step.run) continue;
        assert.doesNotMatch(step.run, /\$\{\{|\bgit\s+push\b|\bgh\s+release\b/, step.name);
        if (!liveCheck) assert.doesNotMatch(step.run, /\bgh\s+api\b/, step.name);
        for (const [repositoryPath] of step.run.matchAll(/\b(?:scripts|tests)\/[\w./-]+\.(?:js|sh|ps1|ya?ml)\b/g)) {
          assert.equal(path.posix.normalize(repositoryPath), repositoryPath);
          assert.ok(fs.statSync(path.join(ROOT, repositoryPath)).isFile(), repositoryPath);
        }
        if (!step.shell || step.shell === 'bash') {
          execFileSync('bash', ['--noprofile', '--norc', '-n'], { input: step.run, env: { PATH: process.env.PATH } });
        }
      }
    }
  });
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

test('package builds both platforms and verifies original artifacts from the current run attempt', () => {
  const workflow = loadWorkflow('package');
  assert.deepEqual(Object.keys(workflow.on).sort(), ['workflow_call', 'workflow_dispatch']);
  for (const { inputs } of Object.values(workflow.on)) {
    for (const input of [inputs.commit, inputs.version]) assert.deepEqual([input.type, input.required], ['string', true]);
    assert.equal(inputs.channel.default, 'dev');
  }
  assert.deepEqual(workflow.on.workflow_dispatch.inputs.channel.options, CHANNELS);
  assert.equal(workflow.env.BUNDLE, 'nexcab-${{ inputs.channel }}-${{ github.run_id }}-${{ github.run_attempt }}');
  assert.equal(workflow.env.NEXCAB_RELEASE_CHANNEL, '${{ inputs.channel }}');
  assert.equal(workflow.env.PACKAGE_VERSION, '${{ inputs.version }}');

  const { build, summary } = workflow.jobs;
  assert.equal(build.needs, 'validate');
  assert.equal(build['runs-on'], '${{ matrix.runner }}');
  assert.deepEqual(build.strategy.matrix, {
    platform: ['linux', 'windows'],
    round: "${{ fromJSON(inputs.channel == 'release' && '[1,2]' || '[1]') }}",
    include: [
      { platform: 'linux', runner: RUNNERS[0], target: 'x86_64-unknown-linux-musl', extension: 'tar.gz' },
      { platform: 'windows', runner: RUNNERS[1], target: 'x86_64-pc-windows-msvc', extension: 'zip' },
    ],
  });
  const linux = build.steps.find(step => step.run?.includes('scripts/build.sh'));
  assert.equal(linux.if, "matrix.platform == 'linux'");
  assert.ok(linux.run.includes('docker compose -f scripts/build/compose.yaml build linux-musl'));
  assert.match(linux.run, /bash\s+scripts\/build\.sh\s+--docker\s+--package\s+--target\s+linux-musl\b/);
  const windows = build.steps.find(step => step.run?.includes('scripts/build/build.js'));
  assert.equal(windows.if, "matrix.platform == 'windows'");
  assert.equal(windows.env.RUSTUP_TOOLCHAIN, '1.100.0-x86_64-pc-windows-msvc');
  assert.match(windows.run, /node\s+scripts\/build\/build\.js\s+--package\s+--target\s+x86_64-pc-windows-msvc\s+--crt\s+static\b/);
  assert.equal(build.env.FILE, 'dist/${{ inputs.channel }}/${{ matrix.target }}/nexcab-${{ inputs.version }}-${{ matrix.platform }}-x86_64.${{ matrix.extension }}');
  assert.deepEqual(actionSteps(build, 'upload-artifact').map(step => step.with), [{
    name: `${BUNDLE}-\${{ matrix.platform }}-\${{ matrix.round }}`,
    path: '${{ env.FILE }}\n${{ env.FILE }}.sha256\n',
    'if-no-files-found': 'error', 'retention-days': 7, 'compression-level': 0,
  }]);

  assert.equal(summary.needs, 'build');
  const [download] = actionSteps(summary, 'download-artifact');
  assert.deepEqual(download.with, {
    pattern: `${BUNDLE}-{linux,windows}-\${{ inputs.channel == 'release' && '[12]' || '1' }}`,
    path: '${{ runner.temp }}/packages', 'merge-multiple': false, 'digest-mismatch': 'error',
  });
  const verify = summary.steps.find(step => step.run?.includes('scripts/release/summary.js'));
  assert.ok(summary.steps.indexOf(download) < summary.steps.indexOf(verify));
  const prepare = summary.steps.find(step => step.run?.includes('docker compose'));
  assert.ok(summary.steps.indexOf(prepare) >= 0 && summary.steps.indexOf(prepare) < summary.steps.indexOf(download));
  assert.ok(prepare.run.includes('docker compose -f scripts/build/compose.yaml build verify'));
  assert.ok(verify.run.includes('nexcab-verify:1 scripts/release/summary.js'));
  for (const option of ['--pull=never', '--network none', '--read-only', '--cap-drop ALL',
    '--security-opt no-new-privileges', '"$PWD:/src:ro"', '"$RUNNER_TEMP/packages:/in:ro"']) {
    assert.ok(verify.run.includes(option), option);
  }
  for (const input of ['--channel "$NEXCAB_RELEASE_CHANNEL"', '--version "$PACKAGE_VERSION"', '--commit "$GITHUB_SHA"',
    '--tree "$tree"', '--linux "/in/$BUNDLE-linux-1"', '--windows "/in/$BUNDLE-windows-1"',
    '--linux-rebuild "/in/$BUNDLE-linux-2"', '--windows-rebuild "/in/$BUNDLE-windows-2"']) assert.ok(verify.run.includes(input), input);
  const [publish] = actionSteps(summary, 'upload-artifact');
  assert.ok(summary.steps.indexOf(verify) < summary.steps.indexOf(publish));
  assert.equal(publish.with.name, BUNDLE);
  assert.equal(publish.with.path, '${{ runner.temp }}/results/bundle/');
});

test('only controlled uploads check live private repository identity using the existing read token', () => {
  const { build, summary } = loadWorkflow('package').jobs;
  const checks = [build, summary].map(job => {
    const [upload] = actionSteps(job, 'upload-artifact');
    const check = job.steps[job.steps.indexOf(upload) - 1];
    assert.equal(check.name, CHECK_PRIVATE);
    assert.equal(check.if, "inputs.channel != 'dev'");
    assert.equal(check.shell, 'bash');
    return check;
  });
  assert.deepEqual(checks[0], checks[1]);
  const [{ run }] = checks;
  assert.match(run, /select\(\.fork == false and \.private == true and \.visibility == "private"\)/);
  for (const [reply, status, expected] of [
    ['fixture/project:123', 0, 0], ['', 0, 1], ['fixture/project:124', 0, 1],
    ['fixture/other:123', 0, 1], ['', 1, 1],
  ]) {
    const result = spawnSync('bash', ['--noprofile', '--norc', '-e', '-c', `
      gh() {
        test "$#" -eq 8 &&
        test "$1 $2 $3 $4 $5 $6 $7" = "api --hostname github.com --method GET repos/fixture/project --jq" || return 99
        printf '%s\\n' "$FLAT_REPOSITORY"
        return "$FIXTURE_STATUS"
      }
      ${run}
    `], { env: {
      PATH: process.env.PATH, FLAT_REPOSITORY: reply, FIXTURE_STATUS: String(status),
      GITHUB_REPOSITORY: 'fixture/project', GITHUB_REPOSITORY_ID: '123',
    }, encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.status, expected, result.stderr);
  }
});

function validationScripts() {
  const job = loadWorkflow('package').jobs.validate;
  const [event, version] = job.steps.filter(step => step.run?.includes("<<'NODE'"));
  const [checkout] = actionSteps(job, 'checkout');
  assert.deepEqual(job.steps.filter(step => [event, checkout, version].includes(step)), [event, checkout, version]);
  for (const step of [event, checkout, version]) assert.equal(step.if, undefined, step.name);
  assert.deepEqual(event.env, {
    EXPECTED_COMMIT: '${{ inputs.commit }}', TRUSTED_NAME: '${{ vars.NEXCAB_RELEASE_REPOSITORY }}',
    TRUSTED_ID: '${{ vars.NEXCAB_RELEASE_REPOSITORY_ID }}',
  });
  return [event, version].map(step => new Script(step.run.match(/<<'NODE'\n([\s\S]+?)\nNODE(?:\n|$)/)[1]));
}

// The heredocs receive only synthetic environment values and read-only fixture APIs.
function runValidation(script, env, modules) {
  script.runInNewContext({ process: { env }, require(name) {
    assert.ok(Object.hasOwn(modules, name), `Unexpected fixture module ${name}`);
    return modules[name];
  } }, { timeout: 1000 });
}

test('synthetic events enforce channel, ref, repository, and commit restrictions', () => {
  const [gate] = validationScripts();
  const env = {
    EXPECTED_COMMIT: COMMIT, GITHUB_SHA: COMMIT, GITHUB_WORKFLOW_SHA: COMMIT,
    GITHUB_EVENT_NAME: 'workflow_dispatch', NEXCAB_RELEASE_CHANNEL: 'release',
    GITHUB_REF: 'refs/heads/main', GITHUB_REF_PROTECTED: 'true', GITHUB_EVENT_PATH: 'fixture.json',
    GITHUB_REPOSITORY: 'fixture/project', TRUSTED_NAME: 'fixture/project', GITHUB_REPOSITORY_ID: '123', TRUSTED_ID: '123',
    GITHUB_SERVER_URL: 'https://github.com',
    GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/package.yml@refs/heads/main',
  };
  const trusted = { fork: false, visibility: 'private' };
  function check(overrides, repository = trusted) {
    return () => runValidation(gate, { ...env, ...overrides }, {
      'node:fs': { readFileSync(file) {
        assert.equal(file, env.GITHUB_EVENT_PATH);
        return JSON.stringify({ repository });
      } },
    });
  }
  for (const channel of CHANNELS) assert.doesNotThrow(check({ NEXCAB_RELEASE_CHANNEL: channel }));
  assert.doesNotThrow(check({ NEXCAB_RELEASE_CHANNEL: 'dev', GITHUB_EVENT_NAME: 'push', TRUSTED_ID: '' }, { fork: true }));
  for (const overrides of [
    { EXPECTED_COMMIT: COMMIT.toUpperCase() }, { EXPECTED_COMMIT: OTHER_COMMIT }, { EXPECTED_COMMIT: COMMIT.slice(1) },
    { NEXCAB_RELEASE_CHANNEL: 'preview' }, { GITHUB_EVENT_NAME: 'pull_request', NEXCAB_RELEASE_CHANNEL: 'dev' },
    { GITHUB_EVENT_NAME: 'push' }, { GITHUB_REF: 'refs/heads/topic' }, { GITHUB_REF_PROTECTED: 'false' },
    { GITHUB_WORKFLOW_REF: 'fixture/project/.github/workflows/other.yml@refs/heads/main' },
    { GITHUB_SERVER_URL: 'https://fixture.invalid' },
    { GITHUB_WORKFLOW_SHA: OTHER_COMMIT }, { TRUSTED_NAME: 'fixture/other' }, { TRUSTED_ID: '124' }, { TRUSTED_ID: '' },
  ]) assert.throws(check(overrides), /Invalid event|Controlled packages/, JSON.stringify(overrides));
  for (const repository of [{ ...trusted, fork: true }, { ...trusted, visibility: 'public' }, {}]) {
    assert.throws(check({}, repository), /Controlled packages/);
  }
});

test('synthetic workspace versions enforce channel and reject an existing proposed tag', () => {
  const [, validate] = validationScripts();
  const stable = '0.1.0';
  const candidate = '0.1.0-rc.1';
  function check(channel, version, workspace = version, existingTag = '') {
    return () => runValidation(validate, { NEXCAB_RELEASE_CHANNEL: channel, PACKAGE_VERSION: version }, {
      './scripts/release/rehearse.js': { cargoVersion: () => workspace },
      'node:child_process': { execFileSync(command, args) {
        assert.notEqual(channel, 'dev');
        assert.equal(command, 'git');
        assert.deepEqual([...args], ['tag', '--list', `v${version}`]);
        return existingTag;
      } },
    });
  }
  for (const [channel, version] of [['dev', stable], ['dev', candidate], ['candidate', candidate], ['release', stable]]) {
    assert.doesNotThrow(check(channel, version));
  }
  for (const [channel, version, workspace] of [
    ['dev', '0.1.0-rc.0'], ['dev', '0.1.0; false'], ['candidate', stable], ['release', candidate], ['release', '0.1.1', stable],
  ]) assert.throws(check(channel, version, workspace), /Unexpected product version/);
  assert.throws(check('release', stable, stable, `v${stable}\n`), /Proposed tag already exists/);
});
