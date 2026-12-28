"""Verify the offline Koffi inputs and stage the Windows x64 runtime closure."""

import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    lock = json.loads(Path(__file__).with_name("lock.json").read_text(encoding="utf-8"))
    files = {}
    for package, entry in lock.items():
        basename = entry["url"].rsplit("/", 1)[-1]
        archive = (args.archives / basename).read_bytes()
        digest = base64.b64encode(hashlib.sha512(archive).digest()).decode("ascii")
        if "sha512-" + digest != entry["integrity"]:
            raise SystemExit(f"Koffi input integrity mismatch: {basename}")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for name in entry["files"]:
                members = [item for item in tar.getmembers() if item.name == f"package/{name}"]
                if len(members) != 1 or not members[0].isfile():
                    raise SystemExit(f"Koffi input has a missing or invalid member: {package}/{name}")
                with tar.extractfile(members[0]) as stream:
                    files[Path(package) / name] = stream.read()
        metadata = json.loads(files[Path(package) / "package.json"])
        if metadata["name"] != package or metadata["version"] != entry["version"]:
            raise SystemExit(f"Koffi input metadata differs from the lock: {package}")

    args.destination.mkdir(exist_ok=False)
    for relative, data in files.items():
        target = args.destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)


if __name__ == "__main__":
    main()
