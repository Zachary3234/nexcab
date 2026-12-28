"""Read-only checks for the first release. No network, signing, or ledger writes."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile

from rehearse import ROOT, digest, pinned, rehearse, require

TAG = "v0.1.0"
VERSIONS = {"node": "1.0", "enrollment": "1.0", "admin": "1.0",
            "capabilities": {"tcp": 1, "tcp.complete": 1, "websocket": 1},
            "sqlite": {"application_id": "0x4E584342", "user_version": 1}, "aliases": 1}
PREFLIGHT = {"none": "reset-available", "preflight-verified": "reset-reserved"}
VERIFY = {"tag-created": "reset-reserved"}
OFFLINE = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_OPTIONAL_LOCKS": "0", "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0"}


def git(*args):
    result = subprocess.run(
        ["git", "--no-optional-locks", "--no-replace-objects", *args],
        cwd=ROOT, env=OFFLINE,
        capture_output=True, check=True, timeout=30, text=True)
    return result.stdout.strip()


def read(path, pin):
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), "duplicate JSON field")
        return value
    return json.loads(pinned(path, pin), object_pairs_hook=unique)


def source(commit, tree, baseline, candidate, after):
    for oid in (commit, tree, baseline, candidate):
        require(re.fullmatch("[0-9a-f]{40}", oid), "invalid object id")
    require(git("rev-parse", "--is-shallow-repository") == "false" and
            Path(git("rev-parse", "--show-toplevel")).resolve() == ROOT and
            not git("status", "--porcelain", "--untracked-files=normal"), "full clean checkout")
    require(git("rev-parse", "--verify", "HEAD") == commit and
            git("rev-parse", "--verify", "HEAD^{tree}") == tree, "release source")
    git("merge-base", "--is-ancestor", baseline, "HEAD")
    require(candidate != commit, "candidate is not the formal commit")
    git("merge-base", "--is-ancestor", candidate, "HEAD")
    ref = "refs/tags/" + TAG
    if after:
        require(git("rev-parse", "--verify", ref + "^{commit}") == commit, "local tag target")
    else:
        try:
            git("show-ref", "--verify", "--quiet", ref)
        except subprocess.CalledProcessError as error:
            if error.returncode != 1:
                raise
        else:
            raise ValueError("local tag already exists")


def registration(candidate):
    version, commit = candidate["version"], candidate["source_commit"]
    require(re.fullmatch(r"0[.]1[.]0-rc[.][1-9][0-9]*", version) and
            candidate["channel"] == "candidate" and candidate["tag"] == "v" + version,
            "candidate identity")
    cargo = tomllib.loads(git("show", commit + ":Cargo.toml"))
    require(cargo["workspace"]["package"]["version"] == version and
            git("rev-parse", commit + "^{tree}") == candidate["source_tree"], "candidate source")
    packages = candidate["packages"]
    require(len(packages) == 2 and {p["platform"] for p in packages} == {"linux", "windows"},
            "candidate platforms")
    for pkg in packages:
        require(pkg["arch"] == "x86_64" and pkg["version"] == version and
                re.fullmatch("[0-9a-f]{64}", pkg["sha256"]) and
                type(pkg["size"]) is int and pkg["size"] > 0, "candidate package")


def version_check(mode, folder, manifest, binaries):
    # Only the operator chooses executable paths. Never take them from a record or archive.
    directory = binaries.resolve(strict=True)
    require(not directory.is_relative_to(manifest.parent.resolve()) and
            not directory.is_relative_to(folder), "use independent native build outputs")
    args = ["node", ROOT / "scripts/check-versions.js", "--mode", mode, "--json", "--check-ci",
            "--frozen", folder / "frozen.json", "--declaration", folder / "declaration.json"]
    for name in ("nexcab", "nexcabd"):
        binary = directory / name
        require(binary.is_file() and not binary.is_symlink(), "native build output required")
        args += ["--bin-" + name, binary]
    if mode == "tag":
        args += ["--tag", TAG, "--manifest", manifest.resolve()]
    run = subprocess.run(args, cwd=ROOT, env=OFFLINE, timeout=180, capture_output=True)
    require(run.returncode == 0, mode + " version check failed")
    report = json.loads(run.stdout)
    require(report["mode"] == mode and report["ok"] is True and report["checks"] and
            all(c["ok"] is True for c in report["checks"]), "version report")
    return report


def approvals(folder, inputs, release, binding):
    actors = set()
    for role in ("review", "qa", "owner"):
        approval = read(folder / (role + ".json"), inputs["approval_sha256"][role])
        require(approval["role"] == role and approval["id"] == release["approvals"][role]
                and approval["binding"] == binding and approval["decision"] == "approved",
                "final approval binding")
        actor = approval["actor"].strip().casefold()
        require(actor and actor not in actors, "distinct approval actors")
        actors.add(actor)


def check(phase, manifest, state, pin, inputs_pin, dev_bin, release_bin=None):
    after = phase == "release-verify"
    require(after or phase == "release-preflight", "unknown phase")
    folder = state.parent.resolve()
    stage = manifest.parent.resolve()
    require(not folder.is_relative_to(ROOT) and not stage.is_relative_to(ROOT)
            and not folder.is_relative_to(stage) and not stage.is_relative_to(folder),
            "separate external inputs required")
    ledger = read(state, pin)
    allowed = VERIFY if after else PREFLIGHT
    require(ledger["state"] in allowed and ledger["reset"] == allowed[ledger["state"]],
            "invalid release or reset state")
    require(ledger["inputs_sha256"] == inputs_pin, "original preflight input digest")
    inputs = read(folder / "inputs.json", inputs_pin)
    trust = folder / "receipt.json"
    receipt = read(trust, inputs["receipt_sha256"])
    release = read(manifest, receipt["manifest_sha256"])
    require(release["version"] == TAG[1:] and release["channel"] == "release"
            and release["tag"] == TAG, "first release only")
    require(json.dumps(release["versions"], sort_keys=True) == json.dumps(VERSIONS, sort_keys=True),
            "first-release versions")
    commit, tree = release["source_commit"], release["source_tree"]
    group = inputs["group"]
    binding = dict(group=group, tag=TAG, source_commit=commit, source_tree=tree,
                   manifest_sha256=receipt["manifest_sha256"])
    require(isinstance(group, str) and group.strip() and ledger["binding"] == binding, "release group")
    require(ledger["remote_tag_target"] == (commit if after else None), "remote tag observation")
    candidate = read(folder / "candidate.json", inputs["candidate_manifest_sha256"])
    source(commit, tree, receipt["baseline_commit"], candidate["source_commit"], after)
    registration(candidate)
    require(all(type(p["size"]) is int and p["size"] > 0 for p in release["packages"]),
            "integer package size")
    frozen = read(folder / "frozen.json", inputs["frozen_sha256"])
    declaration = read(folder / "declaration.json", inputs["declaration_sha256"])
    require(frozen["baseline_commit"] == receipt["baseline_commit"] and
            frozen["baseline_tree"] == git("rev-parse", receipt["baseline_commit"] + "^{tree}")
            and declaration["approver"] == release["approvals"]["owner"], "frozen inputs")
    reset = read(folder / "reset.json", inputs["reset_sha256"])
    require(reset["decision"] == "approved" and reset["binding"] == binding and
            all(reset[k] == inputs[k] for k in ("frozen_sha256", "declaration_sha256",
                "candidate_manifest_sha256", "approval_sha256")),
            "first-release authorization binding")
    approvals(folder, inputs, release, binding)
    result = rehearse(manifest, trust, inputs["receipt_sha256"], TAG)
    names = {manifest.name}
    for package in release["packages"]:
        name = package["path"]
        names.update((name, name + ".sha256"))
        line = f"{package['sha256']}  {name}\n".encode()
        pinned(stage / (name + ".sha256"), digest(line))
    require({p.name for p in stage.iterdir()} == names, "unexpected staged files")
    require(version_check("pr", folder, manifest, dev_bin) == receipt["version_check"],
            "original PR report differs from fresh checks")
    if after:
        require(release_bin is not None, "release build required")
        version_check("tag", folder, manifest, release_bin)
    return dict(phase=phase, checks_passed=True, release_authorized=False, binding=binding,
                inputs_sha256=inputs_pin, state_sha256=pin, packages=result["packages"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["release-preflight", "release-verify"])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--state-sha256", required=True)
    parser.add_argument("--inputs-sha256", required=True)
    parser.add_argument("--dev-bin-dir", type=Path, required=True)
    parser.add_argument("--release-bin-dir", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.phase, args.manifest, args.state, args.state_sha256,
                               args.inputs_sha256, args.dev_bin_dir, args.release_bin_dir)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        print(json.dumps(dict(phase=args.phase, checks_passed=False, release_authorized=False,
                              error=str(error))))
        sys.exit(1)
