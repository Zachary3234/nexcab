#!/usr/bin/env python3
"""Prepare the pinned upstream russh with the project's local patch."""
import argparse
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
VERSION = 'russh-0.66.2'
URL = 'https://static.crates.io/crates/russh/russh-0.66.2.crate'
SHA256 = '25af06e8bdcf60aef54e1aae1f26aa586eabdd7692c5167e15f7d5906c9963ec'


def tree_hashes(directory):
    result = {}
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError(f'unsupported cached entry: {path}')
        if path.is_file():
            result[path.relative_to(directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def prepare(root, offline=False):
    target = root / 'target' / 'russh-patched'
    target.mkdir(parents=True, exist_ok=True)
    lock = target / 'prepare.lock'
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise ValueError(f'preparation lock exists: {lock}; verify its owner before removing it') from exc
    try:
        prepare_locked(root, offline)
    finally:
        lock.rmdir()


def prepare_locked(root, offline=False):
    target = root / 'target' / 'russh-patched'
    patch = root / 'patches' / (VERSION + '.patch')
    if not patch.is_file():
        raise ValueError(f'missing patch: {patch}')
    target.mkdir(parents=True, exist_ok=True)
    archive = target / (VERSION + '.crate')
    if not archive.exists():
        if offline:
            raise ValueError(f'offline archive missing: {archive}')
        try:
            with urllib.request.urlopen(URL, timeout=60) as response:
                data = response.read()
        except (OSError, urllib.error.URLError) as exc:
            raise ValueError(f'download failed: {exc}') from exc
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError('downloaded archive checksum mismatch')
        archive.write_bytes(data)
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError(f'archive checksum mismatch: {archive}')
    destination = target / VERSION
    manifest = target / (VERSION + '.json')
    patch_hash = hashlib.sha256(patch.read_bytes()).hexdigest()
    try:
        cached = json.loads(manifest.read_text())
        if (cached.get('archive') == SHA256 and cached.get('patch') == patch_hash
                and destination.is_dir() and not destination.is_symlink()
                and cached.get('files') == tree_hashes(destination)):
            return
    except (OSError, ValueError, AttributeError):
        pass
    with tempfile.TemporaryDirectory(dir=target, prefix='prepare-') as temporary:
        stage = Path(temporary)
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            members = tar.getmembers()
            for member in members:
                path = PurePosixPath(member.name)
                if (path.is_absolute() or not path.parts or path.parts[0] != VERSION
                        or '..' in path.parts or '\\' in member.name or ':' in member.name
                        or not (member.isfile() or member.isdir())):
                    raise ValueError(f'unsafe archive member: {member.name}')
            tar.extractall(stage, members=members)
        source = stage / VERSION
        if not (source / 'Cargo.toml').is_file():
            raise ValueError('archive is missing Cargo.toml')
        subprocess.run(['git', 'apply', '--whitespace=nowarn', str(patch.resolve())],
                       cwd=source, check=True)
        metadata = {'archive': SHA256, 'patch': patch_hash, 'files': tree_hashes(source)}
        backup = stage / 'previous'
        if destination.exists():
            destination.rename(backup)
        try:
            source.rename(destination)
        except OSError:
            if backup.exists():
                backup.rename(destination)
            raise
        temp_manifest = stage / 'manifest.json'
        temp_manifest.write_text(json.dumps(metadata, sort_keys=True))
        temp_manifest.replace(manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    try:
        prepare(ROOT, args.offline)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        print(f'prepare-russh: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
