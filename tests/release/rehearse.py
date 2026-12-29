"""Read-only first-release rehearsal. Never run programs from the archives."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = {"linux": "tar.gz", "windows": "zip"}
SENSITIVE = re.compile(rb"NEXCAB_SENSITIVE_SENTINEL|-----BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY-----|/home/[^/\s]+/|[A-Za-z]:[\\/]Users[\\/]", re.I)


def require(value, reason):
    if not value:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    require(path.is_file() and not path.is_symlink(), "missing regular input")
    data = path.read_bytes()
    require(digest(data) == expected, "untrusted digest")
    return data


UPGRADE_SCRIPTS = (
    "upgrade.js", "upgrade_backup.js", "upgrade_common.js", "upgrade_evidence.js",
    "upgrade_lock.js", "upgrade_ops.js", "upgrade_restore.js", "upgrade_service.js",
    "upgrade_stage.js", "upgrade_switch.js",
)
PLATFORM_SCRIPTS = {
    "linux": ("common.sh", "diagnose.sh", "install.sh", "nexcab-service.sh",
              "uninstall.sh", "upgrade.sh"),
    "windows": ("common.ps1", "diagnose.ps1", "install.ps1", "nexcab-service.ps1",
                "uninstall.ps1", "upgrade.ps1"),
}
WINDOWS_LOCK = ROOT / "packaging/windows/upgrade-dependencies/lock.json"

KOFFI_LICENSE = "upgrade/node_modules/koffi/LICENSE.txt"
KOFFI_LICENSE_SHA256 = "22bcbbbacd739b026a8dc484f62a31484ce4c4e31f3408b60b29b4e41d62b290"
KOFFI_PACKAGE = "@koromix/koffi-win32-x64"
KOFFI_ADDON = "win32_x64/koffi.node"
KOFFI_MEMBER = f"upgrade/node_modules/{KOFFI_PACKAGE}/{KOFFI_ADDON}"
KOFFI_ADDON_SHA256 = "196305a93e64abcdbf4eec855df93546903c2dc31c511e076e609c9ceb7856e1"
KOFFI_COMPILER_PREFIX = b"C:\\Users\\windows\\Desktop\\luigi_x64\\src\\koffi\\"


def expected_dependencies(platform):
    # Derive first-party names without Cargo or any data from the archive.
    lock = (ROOT / "Cargo.lock").read_bytes()
    members = sorted(p["name"] for p in tomllib.loads(lock.decode())["package"]
                     if "source" not in p and p["name"].startswith("nexcab-"))
    render = """const [members, lock, platform] = process.argv.slice(1);
const { dependenciesText } = require("./scripts/package.js");
process.stdout.write(dependenciesText({members: JSON.parse(members)}, lock, platform));"""
    return subprocess.check_output(
        ["node", "-e", render, json.dumps(members), digest(lock), platform],
        cwd=ROOT, env={"PATH": os.environ["PATH"]}, timeout=30,
    )


def check_notices(files, platform):
    if platform == "windows":
        require(digest(files[KOFFI_LICENSE]) == KOFFI_LICENSE_SHA256, "Koffi license digest")
    require(files["DEPENDENCIES.md"] == expected_dependencies(platform), "third-party notices differ")


def check_sensitive(files, platform):
    if platform == "windows":
        entry = json.loads(WINDOWS_LOCK.read_bytes()).get(KOFFI_PACKAGE, {})
        require(
            entry.get("version") == "3.5.1"
            and entry.get("url") == "https://registry.npmjs.org/@koromix/koffi-win32-x64/-/koffi-win32-x64-3.5.1.tgz"
            and entry.get("integrity") == "sha512-bQum9wgEKRQKlMSRdbt2AMFO14SJLgOqKiJUdoQLwQXu1Qx9nbj8lAVezayDk68ZbSSI+CyXLQYp0PD2OI06yg=="
            and KOFFI_ADDON in entry.get("files", []),
            "Koffi addon lock identity",
        )
        require(digest(files[KOFFI_MEMBER]) == KOFFI_ADDON_SHA256, "Koffi addon digest")
    for name, data in files.items():
        for match in SENSITIVE.finditer(data):
            if platform == "windows" and name == KOFFI_MEMBER and data.startswith(KOFFI_COMPILER_PREFIX, match.start()):
                continue
            require(False, "sensitive content")


def package_inventory(platform):
    suffix = ".exe" if platform == "windows" else ""
    modes = {"bin/" + app + suffix: "0755" for app in ("nexcab", "nexcabd")}
    modes.update({"README.md": "0644", "DEPENDENCIES.md": "0644", "LICENSE": "0644"})
    sources = {name: ROOT / "packaging" / platform / name for name in PLATFORM_SCRIPTS[platform]}
    modes.update(dict.fromkeys(sources, "0755"))
    upgrades = UPGRADE_SCRIPTS
    if platform == "windows":
        sources["NexCabService.cs"] = ROOT / "packaging/windows/NexCabService.cs"
        sources["upgrade/dependencies.json"] = WINDOWS_LOCK
        modes.update({"NexCabService.cs": "0644", "upgrade/dependencies.json": "0644"})
        upgrades += ("upgrade_windows.js", "upgrade_windows.py")
        for package, entry in json.loads(WINDOWS_LOCK.read_bytes()).items():
            for name in entry["files"]:
                modes[f"upgrade/node_modules/{package}/{name}"] = "0644"
    for name in upgrades:
        modes[f"upgrade/{name}"] = "0644"
        sources[f"upgrade/{name}"] = ROOT / "scripts" / name
    return modes, sources


def metadata_permissions(name, mode):
    # Neither metadata file can carry its own mode in manifest.files.
    if name in ("manifest.json", "SHA256SUMS"):
        require(mode == 0o644, "metadata permissions: " + name)


def contents(path, platform):
    if platform == "linux":
        with tarfile.open(path, "r:gz") as archive:
            for item in archive:
                if item.isdir():
                    require(item.mode == 0o755, "directory permissions")
                    continue
                require(item.isfile(), "unexpected tar member")
                metadata_permissions(item.name, item.mode)
                yield item.name, archive.extractfile(item).read()
    else:
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                metadata_permissions(item.filename, item.external_attr >> 16)
                yield item.filename, archive.read(item)


def inspect(path, platform, release, sha256, lock, *, native_versions):
    result = subprocess.run(
        ["node", ROOT / "scripts/package.js", "--verify", path, "--platform", platform,
         "--arch", "x86_64"], capture_output=True, timeout=120,
        env={"PATH": os.environ["PATH"], "TMPDIR": str(path.parent)}, cwd=ROOT)
    require(result.returncode == 0, "package.js verification failed")
    files = dict(contents(path, platform))
    modes, sources = package_inventory(platform)
    manifest = json.loads(files["manifest.json"])
    require(manifest.get("license") == {"file": "LICENSE", "spdx": "MIT"}
            and files.get("LICENSE") == (ROOT / "LICENSE").read_bytes(),
            "missing or invalid MIT license")
    require(files.keys() == modes.keys() | {"manifest.json", "SHA256SUMS"}, "package inventory")
    for name, source in sources.items():
        require(source.read_bytes() == files[name], "packaged source differs: " + name)
    check_notices(files, platform)
    check_sensitive(files, platform)
    sums = sorted(f"{digest(data)}  {name}" for name, data in files.items() if name != "SHA256SUMS")
    require(files["SHA256SUMS"] == ("\n".join(sums) + "\n").encode(), "SHA256SUMS")
    actual = {entry["path"]: entry["mode"] for entry in manifest["files"]}
    require(actual == modes, "file permissions")
    require(manifest["product"] == "nexcab" and manifest["arch"] == "x86_64"
            and "upgrade" not in manifest, "unexpected product or upgrade fixture")
    for field in ("version", "channel"):
        require(manifest[field] == release[field], "package " + field)
    source = manifest["source"]
    require(source["lock_sha256"] == lock and source["build"]["binary_source"] == "build",
            "lockfile or build source")
    git = source["git"]
    if release["channel"] == "release":
        require(git == {"head": release["source_commit"], "tree": release["source_tree"],
                        "dirty": False}, "source mismatch")
        display = release["version"]
    else:
        require(git == {"head": "unknown", "tree": "unknown", "dirty": None},
                "snapshot must come from an isolated archive")
        display = release["version"] + "+dev.unknown"
    expected = {app: f"{app} {display}" for app in ("nexcab", "nexcabd")}
    require(source["binaries"] == expected, "manifest versions")
    if native_versions is not None:
        require(native_versions == expected, "native versions")
    return {"platform": platform, "sha256": sha256, "versions": expected,
            "toolchain": source["toolchain"], "files": len(modes)}


def rehearse(manifest, trust, pin, tag):
    receipt = json.loads(pinned(trust, pin))
    release = json.loads(pinned(manifest, receipt["manifest_sha256"]))
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    lock = digest((ROOT / "Cargo.lock").read_bytes())
    require(re.fullmatch(r"\d+\.\d+\.\d+", version) and release["version"] == version
            and tag == release["tag"] == "v" + version, "formal version or simulated tag")
    require(release["channel"] in ("dev", "release"), "candidate is not formal")
    require(re.fullmatch("[0-9a-f]{40}", release["source_tree"]) and
            receipt["source_tree"] == release["source_tree"], "source tree")
    if release["channel"] == "dev":
        require(release["source_commit"] is None, "snapshot cannot claim a commit")
    else:
        require(re.fullmatch("[0-9a-f]{40}", release["source_commit"]), "source commit")
    require(re.fullmatch("[0-9a-f]{40}", receipt["baseline_commit"]), "trusted baseline")
    require(isinstance(receipt["used_tags"], list) and tag not in receipt["used_tags"],
            "duplicate tag or missing ledger")
    approvals = [release["approvals"][role] for role in ("review", "qa", "owner")]
    require(all(isinstance(a, str) and a.strip() for a in approvals)
            and len(set(approvals)) == 3, "independent approvals")
    packages = release["packages"]
    require(len(packages) == 2 and {p["platform"] for p in packages} == PLATFORMS.keys(),
            "platform coverage")
    report = receipt["version_check"]
    require(report["mode"] == "pr" and report["ok"] is True
            and all(c["ok"] is True for c in report["checks"]), "S2 PR checks")
    checks = {c["object"]: c for c in report["checks"]}
    require({"change-declaration", "member-version-inheritance", "nexcab-version",
             "nexcabd-version", "sample-and-contract-drift", "workspace-version"} <= checks.keys(),
            "incomplete S2 report")
    require(checks["workspace-version"]["actual"] == version and
            checks["sample-and-contract-drift"]["baseline"] == "baseline " + receipt["baseline_commit"],
            "S2 baseline or workspace version")
    summaries = []
    with tempfile.TemporaryDirectory(prefix="nexcab-rehearsal-") as tmp:
        for record in packages:
            platform = record["platform"]
            evidence = receipt["accepted"][platform]
            name = f"nexcab-{version}-{platform}-x86_64.{PLATFORMS[platform]}"
            require(record["path"] == name and record["arch"] == "x86_64"
                    and record["version"] == version, "package identity")
            require(record["sha256"] == evidence["sha256"] == evidence["rebuild_sha256"],
                    "acceptance or rebuild mismatch")
            archive = pinned(manifest.parent / name, record["sha256"])
            require(len(archive) == record["size"], "package size")
            path = Path(tmp) / name
            path.write_bytes(archive)
            path.with_name(name + ".sha256").write_text(record["sha256"] + "  " + name + "\n")
            require(isinstance(evidence["native_versions"], dict), "missing native versions")
            summaries.append(inspect(path, platform, release, record["sha256"], lock,
                                     native_versions=evidence["native_versions"]))
    return {"offline_checks": True, "release_authorized": False, "tag": tag,
            "source_tree": release["source_tree"], "packages": summaries,
            "pending": ["final commit and tag verification",
                        "external authority and publication approval"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--trust-sha256", required=True)
    parser.add_argument("--tag", required=True)
    args = parser.parse_args()
    try:
        summary = rehearse(args.manifest, args.trust, args.trust_sha256, args.tag)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        print(json.dumps({"offline_checks": False, "release_authorized": False, "error": str(error)}))
        sys.exit(1)
    print(json.dumps(summary, ensure_ascii=False))
    print("离线核对通过，仍禁止发布。待核实正式提交、标签及发布授权。", file=sys.stderr)
