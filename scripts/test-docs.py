"""Integration checks with a real pre-commit hook in a disposable repository."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IndexTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "scripts").mkdir()
        script = Path("scripts/check-docs.py")
        (self.root / script).write_bytes((ROOT / script).read_bytes())
        self.git("init", "-q")
        self.git("config", "core.hooksPath", str(ROOT / ".githooks"))
        self.git("config", "user.name", "Doc Test")
        self.git("config", "user.email", "docs@example.invalid")

    def git(self, *args, fail=False):
        result = subprocess.run(
            ["git", *args], cwd=self.root, capture_output=True,
            env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        )
        self.assertEqual(result.returncode != 0, fail, result.stderr)
        return result.stderr.decode()

    def stage(self, name, content):
        (self.root / name).parent.mkdir(exist_ok=True)
        (self.root / name).write_text(content, encoding="utf-8")
        self.git("add", name)

    def commit(self, problem=None):
        output = self.git("commit", "-qm", "docs: describe usage", fail=bool(problem))
        if problem:
            self.assertIn(problem, output)

    def test_partial_commit_and_target_deletion(self):
        self.stage("README.md", "[usage][id]\n\n[id]: guide.md#入门\n")
        self.stage("guide.md", "# 入门")
        (self.root / "guide.md").write_text("unstaged", encoding="utf-8")
        self.commit()
        self.git("rm", "--cached", "guide.md")
        self.commit("missing staged target")

    def test_plan_citation(self):
        plan = "docs/development/2026-12-14-NexCab开发计划.md"
        (self.root / "docs").mkdir()
        self.stage(plan, "| CAB-008 gateway |")
        citation = f"阶段编号来自[{Path(plan).name}]({plan})。"
        self.stage("CAB-008.md", citation)
        self.commit("process identifier in filename")
        self.git("rm", "-f", "CAB-008.md")
        self.stage("guide.md", f"# **CAB-008**\n\n{citation}")
        self.commit("process identifier in heading")
        self.stage("guide.md", "CAB-008")
        self.commit("cite the development plan")
        self.stage("guide.md", f"CAB-008\n\n{citation}")
        self.commit()

    def test_rejections(self):
        cases = [
            ("![missing](local.png)", "missing staged target"),
            ("[escape](../README.md)", "missing staged target"),
            ("[external](https://example.org)", "repository-relative"),
            ("[missing](#unknown)", "unknown anchor"),
            ("[missing][id]", "unresolved reference"),
            ("`crates/ghost/src/lib.rs`", "unknown source path"),
            ("CAB-999", "undefined capability"),
            ("commit abc1234", "revision"),
            ("a" * 40, "revision"),
            ("## Changelog", "change history"),
        ]
        for body, reason in cases:
            with self.subTest(body=body):
                self.stage("README.md", body)
                (self.root / "README.md").write_text("clean working copy")
                self.commit(reason)

    def test_source_comments(self):
        self.stage("src/main.rs", "// commit abc1234")
        self.commit("revision metadata")

    def test_code_and_files(self):
        self.stage("a b.rs", "fn main() {}")
        self.stage("README.md", "[source](a%20b.rs#L1)\n\n```\n[x](example)\n```")
        self.commit()


if __name__ == "__main__":
    unittest.main()
