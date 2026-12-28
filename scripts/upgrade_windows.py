"""Windows filesystem operations for the offline upgrade engine."""

import json
import stat
import sys
from pathlib import Path, PureWindowsPath
from zipfile import ZipFile


def entry_name(info):
    original = info.orig_filename
    name = original.rstrip("/")
    parts = name.split("/")
    if (
        original != info.filename
        or "\\" in name
        or any(
            not part
            or part in {".", ".."}
            or part.endswith((" ", "."))
            or PureWindowsPath(part).is_reserved()
            or any(ord(char) < 32 or char in '<>:"|?*' for char in part)
            for part in parts
        )
    ):
        raise ValueError(f"unsafe ZIP member: {original!r}")
    mode = info.external_attr >> 16
    if stat.S_IFMT(mode) not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG):
        raise ValueError(f"unsupported ZIP member type: {name!r}")
    if info.external_attr & 0x400:
        raise ValueError(f"ZIP member is a reparse point: {name!r}")
    return name, mode & 0o7777


def extract_zip(archive, destination):
    with ZipFile(archive) as package:
        names = {}
        entries = []
        for entry in package.infolist():
            name, mode = entry_name(entry)
            parts = name.split("/")
            for index in range(1, len(parts) + 1):
                member = "/".join(parts[:index])
                directory = index < len(parts) or entry.is_dir()
                key = member.casefold()
                if key in names and names[key] != (member, directory):
                    raise ValueError(f"ZIP member collides with another path: {member!r}")
                names[key] = (member, directory)
            entries.append((entry, name, mode))
        if len({name for _, name, _ in entries}) != len(entries):
            raise ValueError("ZIP contains a duplicate member")

        destination.mkdir(exist_ok=False)
        import shutil

        for entry, name, _ in entries:
            target = destination.joinpath(*name.split("/"))
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with package.open(entry) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
    return [
        {"name": name, "mode": mode, "directory": entry.is_dir()}
        for entry, name, mode in entries
    ]


if __name__ == "__main__":
    print(json.dumps(extract_zip(Path(sys.argv[1]), Path(sys.argv[2]))))
