import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('prepare_russh', Path(__file__).with_name('prepare-russh.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def archive(name, content=b'original'):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as tar:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    return output.getvalue()


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'patches').mkdir()
        (self.root / 'patches' / (module.VERSION + '.patch')).write_text('patch')
        self.target = self.root / 'target' / 'russh-patched'
        self.target.mkdir(parents=True)
        self.cache = self.target / (module.VERSION + '.crate')

    def test_checksum_rejected(self):
        self.cache.write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            module.prepare(self.root, offline=True)

    def test_unsafe_path_rejected(self):
        data = archive(module.VERSION + '/../escape')
        self.cache.write_bytes(data)
        with patch.object(module, 'SHA256', hashlib.sha256(data).hexdigest()):
            with self.assertRaisesRegex(ValueError, 'unsafe archive member'):
                module.prepare(self.root, offline=True)

    def test_real_patch_cache_and_failed_patch_preserves_output(self):
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        data = archive(module.VERSION + '/Cargo.toml', b'original\n')
        self.cache.write_bytes(data)
        patch_file = self.root / 'patches' / (module.VERSION + '.patch')
        patch_file.write_text('--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-original\n+patched\n')
        with patch.object(module, 'SHA256', hashlib.sha256(data).hexdigest()):
            module.prepare(self.root, offline=True)
            result = self.target / module.VERSION / 'Cargo.toml'
            self.assertEqual(result.read_text(), 'patched\n')
            with patch.object(module.subprocess, 'run', side_effect=AssertionError('cache missed')):
                module.prepare(self.root, offline=True)
            result.write_text('modified\n')
            module.prepare(self.root, offline=True)
            self.assertEqual(result.read_text(), 'patched\n')
            patch_file.write_text('--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-missing\n+bad\n')
            with self.assertRaises(subprocess.CalledProcessError):
                module.prepare(self.root, offline=True)
            self.assertEqual(result.read_text(), 'patched\n')

    def test_existing_lock_is_not_removed(self):
        lock = self.target / 'prepare.lock'
        lock.mkdir()
        with self.assertRaisesRegex(ValueError, 'lock exists'):
            module.prepare(self.root, offline=True)
        self.assertTrue(lock.is_dir())

    def test_rebuild_discards_modified_output(self):
        data = archive(module.VERSION + '/Cargo.toml')
        self.cache.write_bytes(data)
        with patch.object(module, 'SHA256', hashlib.sha256(data).hexdigest()), \
             patch.object(module.subprocess, 'run'):
            module.prepare(self.root, offline=True)
            result = self.target / module.VERSION / 'Cargo.toml'
            result.write_text('modified')
            module.prepare(self.root, offline=True)
            self.assertEqual(result.read_bytes(), b'original')


if __name__ == '__main__':
    unittest.main()
