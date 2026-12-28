"""Check one Linux dev snapshot without claiming native acceptance."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from rehearse import ROOT, digest, inspect, pinned, require


def preflight(archive, sha256):
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    lock = digest((ROOT / "Cargo.lock").read_bytes())
    require(archive.name == f"nexcab-{version}-linux-x86_64.tar.gz", "Linux package name")
    with tempfile.TemporaryDirectory(prefix="nexcab-preflight-") as tmp:
        path = Path(tmp) / archive.name
        path.write_bytes(pinned(archive, sha256))
        path.with_name(path.name + ".sha256").write_text(sha256 + "  " + path.name + "\n")
        package = inspect(path, "linux", {"channel": "dev", "version": version},
                          sha256, lock, native_versions=None)
    return {"linux_preflight": True, "offline_checks": False, "release_authorized": False,
            "native_versions_checked": False, "package": package}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    try:
        print(json.dumps(preflight(args.archive, args.sha256)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            tarfile.TarError) as error:
        print(json.dumps({"linux_preflight": False, "offline_checks": False,
                          "release_authorized": False, "error": str(error)}))
        sys.exit(1)
