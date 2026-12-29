"""Reproduce the distribution notices from existing, locked archives only."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc")
NOTICE = re.compile(r"(?i)(?:^|/)(?:licen[cs]e|copying|copyright|notice|patents|unlicense)(?:[-_.]|$)")
# Only these audited releases declare Apache-2.0 without shipping the text.
APACHE = {"delegate-0.13.5": "MIT OR Apache-2.0", "pageant-0.2.5": "Apache-2.0",
          "russh-0.66.2": "Apache-2.0", "russh-cryptovec-0.66.2": "Apache-2.0",
          "russh-util-0.66.0": "Apache-2.0"}
RUSSH = "russh-0.66.2"
RUSSH_SHA = "25af06e8bdcf60aef54e1aae1f26aa586eabdd7692c5167e15f7d5906c9963ec"


def text(raw):
    # Preserve paragraphs, indentation, attribution and wording.
    return "\n".join(line.rstrip() for line in raw.decode("utf-8").splitlines()).strip("\n")


def inventory():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT))
    local = {p["name"] for p in metadata["packages"] if p["id"] in metadata["workspace_members"]}
    packages = {}
    for target in TARGETS:
        tree = subprocess.check_output([
            "cargo", "tree", "--locked", "--offline", "-p", "nexcab-cli", "-p", "nexcab-daemon",
            "--target", target, "--edges", "normal", "--prefix", "none", "--format", "{p}",
        ], cwd=ROOT, encoding="utf-8")
        for line in tree.splitlines():
            if not line.strip():
                continue
            name, version, *_ = line.split()
            if name not in local:
                packages.setdefault((name, version.removeprefix("v")), set()).add(target)
    return packages


def crate(name, version, checksum):
    label = f"{name}-{version}"
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    if label == RUSSH:
        paths = [ROOT / "target/russh-patched" / (label + ".crate")]
        checksum = RUSSH_SHA
    else:
        paths = sorted(cache.glob(f"*/{label}.crate"))
    for path in paths:
        raw = path.read_bytes()
        if checksum and hashlib.sha256(raw).hexdigest() == checksum:
            break
    else:
        raise ValueError(f"missing or mismatched locked archive: {label}")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        package = tomllib.loads(archive.extractfile(label + "/Cargo.toml").read().decode())["package"]
        if (package["name"], package["version"]) != (name, version):
            raise ValueError(f"crate identity mismatch: {label}")
        files = {f.name.removeprefix(label + "/"): text(archive.extractfile(f).read())
                 for f in archive if f.isfile() and NOTICE.search(f.name.removeprefix(label + "/"))}
    return package["license"], files


def rust():
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text("utf-8"))
    checksums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip())
    licenses = sysroot / "share/doc/rust/licenses"
    texts = {}

    def register(data):
        if not data or "~~~~" in data:
            raise ValueError("empty or unsafe license text")
        key = hashlib.sha256(data.encode()).hexdigest()[:12]
        if texts.setdefault(key, data) != data:
            raise ValueError("duplicate text identifier")
        return key

    apache, unicode, llvm = [register(text((licenses / (name + ".txt")).read_bytes()))
                             for name in ("Apache-2.0", "Unicode-3.0", "LLVM-exception")]
    rows = []
    for (name, version), targets in sorted(inventory().items()):
        label = f"{name}-{version}"
        license_id, files = crate(name, version, checksums[name, version])
        if not files and label in APACHE and APACHE[label] == license_id:
            refs = "Apache-2.0=" + apache
        elif files:
            refs = ", ".join(f"{file}={register(body)}" for file, body in sorted(files.items()))
        else:
            raise ValueError(f"review missing notices for {label}")
        systems = ", ".join(t for t in TARGETS if t in targets) if len(targets) != len(TARGETS) else "all"
        rows.append(f"{name} {version} | {systems} | {license_id} | {refs}")

    intro = f"""NexCab 第三方声明

本清单合并 CLI 和守护进程的 Cargo 普通依赖，包含过程宏。all 代表以下三个目标。
{', '.join(TARGETS)}
各目标按需使用其中的组件。下表保留上游许可表达式，文本编号为每份正文
经换行和行尾空白规范化后 SHA-256 的前 12 位。相同正文只列一次。

NexCab contributors 修改了 russh 0.66.2 的下列文件，补丁见 patches/{RUSSH}.patch。
src/channels/io/tx.rs 调整通道写入与关闭。src/session.rs、src/client/encrypted.rs
和 src/server/encrypted.rs 调整通道关闭处理。
上游归档 https://static.crates.io/crates/russh/{RUSSH}.crate
SHA-256 {RUSSH_SHA}
russh 和 russh-cryptovec 的上游源码声明 Copyright 2016 Pierre-Étienne Meunier。
russh、russh-cryptovec、russh-util、pageant 使用 Apache-2.0。delegate 选用
其双许可中的 Apache-2.0。以上五个归档未附独立许可文本，共用 {apache}。

libsqlite3-sys 的 MIT 文本适用于绑定代码。随附的 SQLite 引擎由其作者置于公有领域。
https://www.sqlite.org/copyright.html

Rust 标准库的通用许可选用 Apache-2.0 ({apache})。
Copyright The Rust Project Developers (https://thanks.rust-lang.org)
部分组件另有声明，包括 Unicode 数据 ({unicode}) 及 LLVM 例外 ({llvm})。
标准库逐文件与外部依赖的声明见构建工具链 share/doc/rust/COPYRIGHT-library.html。
此处的 Cargo 范围不包含工具链依赖、仅构建或测试依赖和系统库。

组件与版本 | 目标 | Cargo 许可声明 | 文本索引"""
    return "\n".join([intro, *rows, *[f"\n=== {key} ===\n{body}" for key, body in texts.items()]]) + "\n"


def windows():
    lock = json.loads((PACKAGING / "windows/upgrade-dependencies/lock.json").read_bytes())
    parts = ["Windows 升级组件的第三方声明"]
    for name, item in lock.items():
        raw = (Path(os.environ["NEXCAB_WINDOWS_UPGRADE_ARCHIVES"]) / item["url"].split("/")[-1]).read_bytes()
        if "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode() != item["integrity"]:
            raise ValueError(f"archive mismatch: {name}")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            meta = json.loads(archive.extractfile("package/package.json").read())
            if (meta["name"], meta["version"], meta["license"]) != (name, item["version"], "MIT"):
                raise ValueError(f"review Windows component: {name}")
            parts.append(f"{name} {item['version']} | MIT")
            for f in sorted(archive, key=lambda f: f.name):
                if f.isfile() and NOTICE.search(f.name):
                    parts.append(f"\n=== {name} / {f.name} ===\n{text(archive.extractfile(f).read())}")
    return "\n".join(parts) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print", choices=["rust", "windows"], dest="component")
    args = parser.parse_args()
    for component, folder, render in (("rust", PACKAGING, rust), ("windows", PACKAGING / "windows", windows)):
        if args.component and args.component != component:
            continue
        expected = render().encode()
        path = folder / "THIRD-PARTY-NOTICES.txt"
        if args.component:
            sys.stdout.buffer.write(expected)
        elif path.read_bytes() != expected:
            raise SystemExit(f"outdated third-party notices: {path}")
        else:
            print(f"{component} {hashlib.sha256(expected).hexdigest()}")
