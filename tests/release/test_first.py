"""Synthetic first-release inputs with real archive validation and no Git writes."""

import copy
import subprocess
import unittest
from unittest.mock import patch

from first import ROOT, TAG, VERSIONS, check, version_check
from test_rehearse import ArchiveFixture, PLATFORMS, digest, encoded


COMMIT = "c" * 40
TREE = "a" * 40
BASE = "b" * 40
CANDIDATE = "d" * 40


class FirstRelease(ArchiveFixture):
    def setUp(self):
        super().setUp()
        self.dev = self.root / "dev"
        self.formal = self.root / "formal"
        self.folder = self.root / "external"
        self.folder.mkdir()
        self.state = self.folder / "state.json"
        self.root = self.root / "stage"
        self.root.mkdir()
        self.manifest = self.root / "manifest.json"
        self.release.update(channel="release", versions=copy.deepcopy(VERSIONS), source_commit=COMMIT)
        for platform in PLATFORMS:
            self.package(platform)
        for pkg in self.release["packages"]:
            sidecar = self.root / (pkg["path"] + ".sha256")
            sidecar.write_bytes(f"{pkg['sha256']}  {pkg['path']}\n".encode())
        self.inputs = dict(group="fixture")
        self.candidate = dict(version="0.1.0-rc.1", channel="candidate", tag="v0.1.0-rc.1",
                              source_commit=CANDIDATE, source_tree="f"*40,
                              packages=[dict(platform=p, version="0.1.0-rc.1", arch="x86_64",
                                             size=1, sha256=digest(p.encode())) for p in PLATFORMS])
        for c in self.receipt["version_check"]["checks"]:
            c.setdefault("actual", "checked")
            if c["object"] in ("nexcab-version", "nexcabd-version"):
                c["actual"] = c["object"].split("-")[0] + " 0.1.0+dev." + COMMIT[:12]
        self.frozen = dict(baseline_commit=BASE, baseline_tree="e"*40,
                           allowed_files=[], approved_reset=[], samples={})
        self.declaration = dict(approver="test-owner", object="fixture", values="unchanged",
                                migration="none", rejection="stop", samples="tests", compatibility="same")
        checks = patch("first.version_check", return_value=copy.deepcopy(self.receipt["version_check"]))
        self.addCleanup(checks.stop)
        self.versions = checks.start()
        self.approvals = {role: dict(role=role, id=ref, actor=role, decision="approved")
                          for role, ref in self.release["approvals"].items()}
        self.ledger = dict(state="none", reset="reset-available", remote_tag_target=None)
        self.local = None
        self.dirty = ""
        self.shallow = "false"
        query = patch("first.git", side_effect=self.git)
        self.addCleanup(query.stop)
        query.start()

    def git(self, *args):
        if args == ("show", CANDIDATE + ":Cargo.toml"):
            return '[workspace.package]\nversion="0.1.0-rc.1"'
        if args[0] == "status":
            return self.dirty
        if args[0] == "merge-base":
            return ""
        if args[0] == "show-ref":
            if self.local is None:
                raise subprocess.CalledProcessError(1, args)
            return ""
        return {"--show-toplevel": str(ROOT), "--is-shallow-repository": self.shallow,
                CANDIDATE + "^{tree}": "f"*40, "HEAD": COMMIT, "HEAD^{tree}": TREE, BASE + "^{tree}": "e"*40,
                "refs/tags/" + TAG + "^{commit}": self.local}[args[-1]]

    def save(self, name, value):
        data = encoded(value)
        (self.folder / (name + ".json")).write_bytes(data)
        return digest(data)

    def prepare(self):
        self.manifest.write_bytes(encoded(self.release))
        r = self.inputs
        self.receipt["manifest_sha256"] = digest(self.manifest.read_bytes())
        r["receipt_sha256"] = self.save("receipt", self.receipt)
        r["candidate_manifest_sha256"] = self.save("candidate", self.candidate)
        binding = dict(group="fixture", tag=TAG, source_commit=COMMIT, source_tree=TREE,
                       manifest_sha256=self.receipt["manifest_sha256"])
        r["approval_sha256"] = {role: self.save(role, {"binding": binding, **value})
                                for role, value in self.approvals.items()}
        r["frozen_sha256"] = self.save("frozen", self.frozen)
        r["declaration_sha256"] = self.save("declaration", self.declaration)
        reset = {k: r[k] for k in ("frozen_sha256", "declaration_sha256",
                                   "candidate_manifest_sha256", "approval_sha256")}
        r["reset_sha256"] = self.save("reset", dict(binding=binding, decision="approved", **reset))
        self.ledger.update(binding=binding, inputs_sha256=self.save("inputs", r))
        return self.save("state", self.ledger)

    def after_tag(self):
        self.local = COMMIT
        self.ledger.update(state="tag-created", reset="reset-reserved", remote_tag_target=COMMIT)

    def run_phase(self, phase="release-preflight"):
        pin = self.prepare()
        return check(phase, self.manifest, self.state, pin, self.ledger["inputs_sha256"],
                     self.dev, self.formal)

    def test_first_preflight_and_same_group_resume(self):
        result = self.run_phase()
        self.assertTrue(result["checks_passed"])
        self.assertFalse(result["release_authorized"])
        self.ledger.update(state="preflight-verified", reset="reset-reserved")
        self.assertEqual(result["inputs_sha256"], self.run_phase()["inputs_sha256"])

    def test_verify_is_read_only_and_keeps_preflight_receipt(self):
        before = self.run_phase()
        self.after_tag()
        pin = self.prepare()

        def snapshot():
            return {p: digest(p.read_bytes()) for folder in (self.folder, self.root)
                    for p in folder.iterdir()}

        files = snapshot()
        result = check("release-verify", self.manifest, self.state, pin,
                       before["inputs_sha256"], self.dev, self.formal)
        self.assertEqual(snapshot(), files)
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["inputs_sha256"], before["inputs_sha256"])
        self.assertEqual([c.args[0] for c in self.versions.call_args_list], ["pr", "pr", "tag"])
        self.ledger.update(state="published", reset="reset-consumed")
        with self.assertRaisesRegex(ValueError, "invalid release"):
            self.run_phase("release-verify")

    def test_phase_and_reset_must_agree(self):
        for state, reset in [("none", "reset-reserved"), ("preflight-verified", "reset-available"),
                             ("tag-created", "reset-reserved"), ("withdrawn", "withdrawn")]:
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, "invalid release"):
                self.ledger.update(state=state, reset=reset)
                self.run_phase()
        self.after_tag()
        self.ledger.update(state="published")
        with self.assertRaisesRegex(ValueError, "invalid release"):
            self.run_phase("release-verify")

    def test_label_before_preflight_and_mismatched_labels(self):
        self.local = COMMIT
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.run_phase()
        self.after_tag()
        self.local = BASE
        with self.assertRaisesRegex(ValueError, "local tag"):
            self.run_phase("release-verify")
        self.ledger.update(remote_tag_target=None)
        with self.assertRaisesRegex(ValueError, "remote tag"):
            self.run_phase("release-verify")

    def test_git_errors_are_not_absence(self):
        with patch("first.git", side_effect=subprocess.CalledProcessError(128, "git")):
            with self.assertRaises(subprocess.CalledProcessError):
                self.run_phase()
        self.dirty = " M Cargo.lock"
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            self.run_phase()
        self.dirty, self.shallow = "", "true"
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            self.run_phase()

    def test_authority_does_not_come_from_artifacts(self):
        pin = self.prepare()
        for name in ["state", "inputs", "candidate", "receipt", "review", "qa", "owner", "reset", "frozen", "declaration"]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "untrusted digest"):
                self.save(name, {})
                check("release-preflight", self.manifest, self.state, pin, self.ledger["inputs_sha256"], self.dev)
            self.prepare()
        self.approvals["qa"]["actor"] = "REVIEW"
        with self.assertRaisesRegex(ValueError, "distinct approval"):
            self.run_phase()
        self.approvals["qa"].update(actor="qa", binding={"source_commit": BASE})
        with self.assertRaisesRegex(ValueError, "final approval"):
            self.run_phase()

    def test_stale_evidence_and_snapshot(self):
        self.inputs["group"] = "elsewhere"
        with self.assertRaisesRegex(ValueError, "release group"):
            self.run_phase()
        self.inputs["group"] = "fixture"
        self.release["versions"]["aliases"] = True
        with self.assertRaisesRegex(ValueError, "first-release versions"):
            self.run_phase()
        self.release.update(channel="dev")
        with self.assertRaisesRegex(ValueError, "first release only"):
            self.run_phase()

    def test_replacing_the_approval_group_after_preflight(self):
        original = self.run_phase()["inputs_sha256"]
        self.after_tag()
        self.approvals["owner"]["actor"] = "another"
        with self.assertRaisesRegex(ValueError, "original preflight"):
            check("release-verify", self.manifest, self.state, self.prepare(), original,
                  self.dev, self.formal)

    def test_candidate_registration(self):
        self.candidate["packages"].pop()
        with self.assertRaisesRegex(ValueError, "candidate platforms"):
            self.run_phase()
        self.candidate["source_tree"] = TREE
        with self.assertRaisesRegex(ValueError, "candidate source"):
            self.run_phase()
        self.candidate["channel"] = "dev"
        with self.assertRaisesRegex(ValueError, "candidate identity"):
            self.run_phase()

    def test_stale_reports(self):
        self.versions.return_value["checks"].append(dict(object="new", ok=True))
        with self.assertRaisesRegex(ValueError, "original PR report"):
            self.run_phase()
        self.after_tag()
        self.versions.side_effect = [self.receipt["version_check"], ValueError("tag check failed")]
        with self.assertRaisesRegex(ValueError, "tag check failed"):
            self.run_phase("release-verify")

    def test_reject_binaries_in_staging(self):
        with self.assertRaisesRegex(ValueError, "independent native"):
            version_check("tag", self.folder, self.manifest, self.root)

    def test_reject_fractional_size(self):
        self.release["packages"][0]["size"] = 1.0
        with self.assertRaisesRegex(ValueError, "integer package"):
            self.run_phase()

    def test_extra_or_altered_files(self):
        (self.root / "extra.zip").write_text("extra")
        with self.assertRaisesRegex(ValueError, "unexpected staged"):
            self.run_phase()
        (self.root / "extra.zip").unlink()
        next(self.root.glob("*.sha256")).write_text("changed")
        with self.assertRaisesRegex(ValueError, "untrusted digest"):
            self.run_phase()


if __name__ == "__main__":
    unittest.main()
