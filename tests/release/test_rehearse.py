"""Synthetic package tests. No native binaries, approvals, or Git writes."""

import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from preflight import preflight
from rehearse import ROOT, PLATFORMS, digest, expected_dependencies, package_inventory, rehearse


KOFFI_LICENSE = "upgrade/node_modules/koffi/LICENSE.txt"
LICENSE_FIXTURE = b"fixture for the Windows component license"
ADDON = "upgrade/node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node"
PUBLIC_PREFIX = b"C:\\Users\\windows\\Desktop\\luigi_x64\\src\\koffi\\"
ADDON_FIXTURE = b"addon:" + PUBLIC_PREFIX + b"src.cpp"


def encoded(obj):
    return json.dumps(obj).encode()


class ArchiveFixture(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.manifest = self.root / "release.json"
        self.trust = self.root / "receipt.json"
        self.release = dict(version="0.1.0", tag="v0.1.0", channel="dev", source_commit=None,
                            source_tree="a"*40, packages=[], approvals=dict(
                                review="test-review", qa="test-qa", owner="test-owner"))
        self.receipt = dict(source_tree="a"*40, baseline_commit="b"*40, used_tags=[], accepted={},
                            version_check=dict(mode="pr", ok=True, checks=[
                                dict(object="workspace-version", actual="0.1.0", ok=True),
                                dict(object="sample-and-contract-drift", baseline="baseline "+"b"*40, ok=True)]))
        for label in ("change-declaration", "member-version-inheritance", "nexcab-version",
                      "nexcabd-version"):
            self.receipt["version_check"]["checks"].append(dict(object=label, ok=True))
        license_pin = patch("rehearse.KOFFI_LICENSE_SHA256", digest(LICENSE_FIXTURE))
        license_pin.start()
        self.addCleanup(license_pin.stop)
        trusted_addon = patch("rehearse.KOFFI_ADDON_SHA256", digest(ADDON_FIXTURE))
        trusted_addon.start()
        self.addCleanup(trusted_addon.stop)
        for platform in PLATFORMS:
            self.package(platform)

    def package(self, platform, license_case="valid", sentinel=False, executable=None, *, extra=None, omit=None,
                change_lock=False, binary_source="build", addon=ADDON_FIXTURE, readme=None,
                notices=None, koffi_license=LICENSE_FIXTURE):
        formal = self.release["channel"] == "release"
        display = "0.1.0" if formal else "0.1.0+dev.unknown"
        versions = {app: f"{app} {display}" for app in ("nexcab", "nexcabd")}
        source = dict(lock_sha256=digest((ROOT / "Cargo.lock").read_bytes()),
                      build=dict(binary_source=binary_source), git=dict(head="unknown", tree="unknown",
                      dirty=None), binaries=versions, toolchain={"cargo": "fixture", "rustc": "fixture"})
        if formal:
            source["git"] = dict(head=self.release["source_commit"],
                                 tree=self.release["source_tree"], dirty=False)
        modes, sources = package_inventory(platform)
        files = {name: sources[name].read_bytes() if name in sources else b"fixture"
                 for name in modes}
        if platform == "windows":
            files[ADDON] = addon
            files[KOFFI_LICENSE] = koffi_license
        files["DEPENDENCIES.md"] = expected_dependencies(platform) if notices is None else notices
        if readme is not None:
            files["README.md"] = readme
        if extra:
            files[extra] = b"extra fixture"
            modes[extra] = "0644"
        if omit:
            del files[omit]
        if change_lock:
            files["upgrade/dependencies.json"] += b" "
        if license_case == "missing":
            del files["LICENSE"]
        else:
            files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
            if license_case == "changed":
                files["LICENSE"] += b"Changed text"
        license = dict(file="LICENSE", spdx="Apache-2.0" if license_case == "metadata" else "MIT")
        if sentinel:
            files["README.md"] = b"NEXCAB_SENSITIVE_SENTINEL"
        records = [dict(path=k, mode=modes[k], size=len(v), sha256=digest(v)) for k,v in files.items()]
        files["manifest.json"] = encoded(dict(product="nexcab", platform=platform, arch="x86_64",
            version="0.1.0", channel=self.release["channel"], source=source, license=license, files=records))
        files["SHA256SUMS"] = "".join(sorted(f"{digest(v)}  {k}\n" for k,v in files.items())).encode()
        path = self.root / f"nexcab-0.1.0-{platform}-x86_64.{PLATFORMS[platform]}"
        if executable:
            modes[executable] = "0755"
        if platform == "linux":
            with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
                for name, data in files.items():
                    info = tarfile.TarInfo(name)
                    info.mode = int(modes.get(name, "0644"), 8)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
        else:
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in files.items():
                    info = zipfile.ZipInfo(name)
                    info.external_attr = int(modes.get(name, "0644"), 8) << 16
                    archive.writestr(info, data)
        sha = digest(path.read_bytes())
        self.receipt["accepted"][platform] = dict(sha256=sha, rebuild_sha256=sha, native_versions=versions)
        packages = self.release["packages"]
        packages[:] = [p for p in packages if p["platform"] != platform]
        packages.append(dict(path=path.name, sha256=sha, platform=platform, arch="x86_64",
                             version="0.1.0", size=path.stat().st_size))

    def check(self, tag="v0.1.0", pin=None):
        self.manifest.write_bytes(encoded(self.release))
        self.receipt["manifest_sha256"] = digest(self.manifest.read_bytes())
        self.trust.write_bytes(encoded(self.receipt))
        return rehearse(self.manifest, self.trust, pin or digest(self.trust.read_bytes()), tag)


class Rehearsal(ArchiveFixture):
    def test_snapshot_never_authorizes(self):
        result = self.check()
        self.assertTrue(result["offline_checks"])
        self.assertFalse(result["release_authorized"])

    def test_linux_only(self):
        record = self.release["packages"][0]
        path = self.root / record["path"]
        result = preflight(path, record["sha256"])
        self.assertTrue(result["linux_preflight"])
        self.assertFalse(result["offline_checks"])
        self.assertFalse(result["release_authorized"])
        with self.assertRaisesRegex(ValueError, "untrusted"):
            preflight(path, "f"*64)
        self.receipt["accepted"]["linux"]["native_versions"] = None
        with self.assertRaisesRegex(ValueError, "missing native"):
            self.check()

    def test_inputs(self):
        with self.assertRaisesRegex(ValueError, "simulated tag"):
            self.check(tag="v0.1.1")
        with self.assertRaisesRegex(ValueError, "untrusted"):
            self.check(pin="f"*64)
        self.release["channel"] = "candidate"
        with self.assertRaisesRegex(ValueError, "candidate"):
            self.check()
        self.release["channel"] = "dev"
        self.receipt["used_tags"] = ["v0.1.0"]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()
        self.receipt["used_tags"] = []
        self.receipt["baseline_commit"] = ""
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.check()
        self.receipt["baseline_commit"] = "b"*40
        self.release["approvals"]["qa"] = ""
        with self.assertRaisesRegex(ValueError, "approvals"):
            self.check()
        self.release["approvals"]["qa"] = "test-qa"
        self.release["packages"].pop()
        with self.assertRaisesRegex(ValueError, "platform"):
            self.check()

    def test_artifact_substitution(self):
        record = self.release["packages"][0]
        (self.root / record["path"]).write_bytes(b"older artifact")
        with self.assertRaisesRegex(ValueError, "untrusted"):
            self.check()
        record["sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "acceptance"):
            self.check()

    def test_evidence(self):
        evidence = self.receipt["accepted"]["linux"]
        evidence["rebuild_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "rebuild"):
            self.check()
        evidence["rebuild_sha256"] = evidence["sha256"]
        evidence["native_versions"]["nexcab"] = "nexcab 0.0.1"
        with self.assertRaisesRegex(ValueError, "native versions"):
            self.check()
        self.receipt["source_tree"] = "0"*40
        with self.assertRaisesRegex(ValueError, "source tree"):
            self.check()

    def test_binary_replacement(self):
        record = self.release["packages"][1]
        path = self.root / record["path"]
        with zipfile.ZipFile(path) as package:
            entries = [(info, package.read(info)) for info in package.infolist()]
        with zipfile.ZipFile(path, "w") as package:
            for info, data in entries:
                package.writestr(info, b"changed" if info.filename == "bin/nexcab.exe" else data)
        sha = digest(path.read_bytes())
        record.update(size=path.stat().st_size, sha256=sha)
        self.receipt["accepted"]["windows"].update(sha256=sha, rebuild_sha256=sha)
        with self.assertRaisesRegex(ValueError, "package.js"):
            self.check()

    def test_platform_inventory(self):
        self.package("linux", extra="upgrade/upgrade_windows.js")
        with self.assertRaisesRegex(ValueError, "^package inventory$"):
            self.check()
        self.package("linux")
        self.package("windows", omit="upgrade/node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node")
        with self.assertRaisesRegex(ValueError, "^package inventory$"):
            self.check()

    def test_pinned_dependency_inventory(self):
        self.package("windows", change_lock=True)
        with self.assertRaisesRegex(ValueError, "^packaged source differs: upgrade/dependencies[.]json$"):
            self.check()

    def test_prebuilt_artifacts_still_refused(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.package(platform, binary_source="bin-dir")
                with self.assertRaisesRegex(ValueError, "^lockfile or build source$"):
                    self.check()
                self.package(platform)

    def test_unsigned_modes(self):
        for platform in PLATFORMS:
            for name in ("manifest.json", "SHA256SUMS"):
                with self.subTest(platform=platform, name=name):
                    self.package(platform, executable=name)
                    with self.assertRaisesRegex(ValueError, "metadata permissions"):
                        self.check()
            self.package(platform)

    def test_rehashed_third_party_notices(self):
        title = "## 第三方声明与许可文本".encode()
        for platform in PLATFORMS:
            original = expected_dependencies(platform)
            self.assertIn(title, original)
            for changed in (b"", b"<!--\n" + original, original.replace(title, b""),
                            original.replace(b"Apache License", b"omitted")):
                with self.subTest(platform=platform, size=len(changed)):
                    self.assertNotEqual(changed, original)
                    self.package(platform, notices=changed)
                    with self.assertRaisesRegex(ValueError, "third-party notices differ"):
                        self.check()
            self.package(platform)
        windows = expected_dependencies("windows")
        section = (ROOT / "packaging/windows/THIRD-PARTY-NOTICES.txt").read_bytes()
        self.assertIn(section, windows)
        self.package("windows", notices=windows.replace(section, b""))
        with self.assertRaisesRegex(ValueError, "third-party notices differ"):
            self.check()
        self.package("windows", koffi_license=b"substituted license")
        with self.assertRaisesRegex(ValueError, "Koffi license digest"):
            self.check()

    def test_license(self):
        for platform in PLATFORMS:
            for case in ("missing", "changed", "metadata"):
                with self.subTest(platform=platform, case=case):
                    self.package(platform, license_case=case)
                    with self.assertRaisesRegex(ValueError, "MIT license"):
                        self.check()
            self.package(platform)

    def test_compiler_prefix_is_allowed_only_in_pinned_addon(self):
        self.assertTrue(self.check()["offline_checks"])
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.package(platform, readme=PUBLIC_PREFIX + b"first-party")
                with self.assertRaisesRegex(ValueError, "^sensitive content$"):
                    self.check()
                self.package(platform)

    def test_addon_other_sensitive_matches_are_rejected(self):
        for payload in (b"-----BEGIN PRIVATE KEY-----", b"C:\\Users\\private\\src\\a.cpp",
                        b"/home/private/src/a.cpp"):
            with self.subTest(payload=payload):
                addon = ADDON_FIXTURE + b"\x00" + payload
                self.package("windows", addon=addon)
                with patch("rehearse.KOFFI_ADDON_SHA256", digest(addon)):
                    with self.assertRaisesRegex(ValueError, "^sensitive content$"):
                        self.check()

    def test_rehashed_addon_without_a_path_is_rejected(self):
        self.package("windows", addon=b"replacement without a path")
        with self.assertRaisesRegex(ValueError, "^Koffi addon digest$"):
            self.check()

    def test_repacked_content(self):
        self.package("windows", sentinel=True)
        with self.assertRaisesRegex(ValueError, "sensitive"):
            self.check()


if __name__ == "__main__":
    unittest.main()
