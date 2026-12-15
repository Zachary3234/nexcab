#!/usr/bin/env python3
"""Check repository references in the Git index, including partial commits."""
import fnmatch
import posixpath
import re
import subprocess
import sys
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

try:
    from markdown_it import MarkdownIt
except ImportError:
    sys.exit("Install documentation dependencies: python3 -m pip install -r scripts/docs-requirements.txt")

# Short hashes need context to avoid matching numeric limits and example values.
REVISION = re.compile(
    r"(?<![a-z0-9])(?:[a-f0-9]{40}|[a-f0-9]{64})(?![a-z0-9])"
    r"|(?:commit|sha|提交|基线|HEAD)\s*[:：]?\s*`?[a-f0-9]{7,39}(?![a-f0-9])"
    r"|`(?=[a-f0-9]*[a-f])(?=[a-f0-9]*\d)[a-f0-9]{7,39}`",
    re.I,
)

md = MarkdownIt("commonmark").enable("table")
problems = []
targets = []
capabilities = set()
PLAN = "docs/development/2026-12-14-NexCab开发计划.md"
PROCESS = re.compile(r"(?:CAB|MERC|ECO|HUD|BOT|TAB)-[0-9]+|(?<![A-Za-z0-9])(?:R[0-9]{2,}|P[0-9]+-[0-9]+)(?![A-Za-z0-9])", re.I)
mentions = []
headings = {}
files = {}
dirs = {"."}


def git(*args):
    return subprocess.check_output(["git", *args])


def error(path, line, reason):
    problems.append(f"{path}:{line}: {reason}")


def resolve(path, line, url):
    try:
        parts = urlsplit(url)
    except ValueError:
        error(path, line, f"invalid URL: {url}")
        return
    name = unquote(parts.path)
    if parts.scheme or parts.netloc or name.startswith("/") or "\\" in name:
        error(path, line, f"use a repository-relative source: {url}")
        return
    dest = posixpath.normpath(posixpath.join(posixpath.dirname(path), name)) if name else path
    if not url or (dest not in files and dest not in dirs):
        error(path, line, f"missing staged target: {url}")
    elif parts.fragment:
        fragment = unquote(parts.fragment)
        if dest in headings:
            ok = fragment in headings[dest]
        else:
            match = re.fullmatch(r"L([1-9]\d*)(?:-L([1-9]\d*))?", fragment)
            ok = dest in files and match and 1 <= int(match[1]) <= int(match[2] or match[1]) <= len(git("cat-file", "blob", files[dest]).splitlines())
        if not ok:
            error(path, line, f"unknown anchor: {url}")


def code_path(path, line, text):
    if text.startswith("./target/"):
        return
    if text.endswith(".hex") and "/" not in text:
        text = "docs/protocols/samples/" + text
    prefixes = ("crates/", "docs/", "scripts/", "tests/", "src/", "win-stop/",
                ".agents/notes/", ".github/", ".githooks/", "../", "./")
    if not text.startswith(prefixes) and not text.endswith(".md"):
        return
    group = re.search(r"\{([^{}]+)\}", text)
    if group:
        for item in group[1].split(","):
            code_path(path, line, text.replace(group[0], item))
        return
    name = text.rstrip("/")
    for root in ("", posixpath.dirname(path)):
        candidate = posixpath.normpath(posixpath.join(root, name))
        if candidate in files or candidate in dirs or ("*" in name and fnmatch.filter(files, candidate)):
            break
    else:
        error(path, line, f"unknown source path: {name}")


def inspect(path, text):
    if PROCESS.search(posixpath.basename(path)):
        error(path, 1, "process identifier in filename")
    cited = False
    ids = headings[path] = set()
    for i, line in enumerate(text.splitlines(), 1):
        if path == PLAN and line.startswith("| CAB-"):
            capabilities.add(line.split()[1])
        for number in re.findall(r"(?<![A-Za-z0-9])CAB-[0-9]+(?![0-9])", line):
            mentions.append((path, i, number))
        if REVISION.search(line):
            error(path, i, "use a source link instead of a revision")
        if re.match(r"^#{1,6}\s+(?:变更记录|更新日志|开发流水|changelog|release notes)\s*$", line, re.I):
            error(path, i, "keep change history in git log")
    tokens = md.parse(text)
    for idx, token in enumerate(tokens):
        line = token.map[0] + 1 if token.map else 1
        if token.type == "heading_open":
            label = "".join(c.content for c in tokens[idx + 1].children if c.type in ("text", "code_inline"))
            if PROCESS.search(label):
                error(path, line, "process identifier in heading")
            slug = re.sub(r"[^\w -]", "", label.lower()).replace(" ", "-")
            suffix = 0
            key = slug
            while key in ids:
                suffix += 1
                key = f"{slug}-{suffix}"
            ids.add(key)
        if token.type == "inline" and tokens[idx - 1].type != "heading_open":
            visible = "".join(c.content for c in token.children if c.type in ("text", "code_inline"))
            if "编号来自" + posixpath.basename(PLAN) in visible:
                cited |= any(c.type == "link_open" and unquote(c.attrGet("href")) ==
                             posixpath.relpath(PLAN, posixpath.dirname(path) or ".") for c in token.children)
        for part in [token, *(token.children or [])]:
            if part.type in ("link_open", "image"):
                targets.append((path, line, part.attrGet("href" if part.type == "link_open" else "src")))
            elif part.type == "code_inline":
                code_path(path, line, part.content)
            elif part.type.startswith("html") and re.search(r"\b(?:src|href)\s*=", part.content, re.I):
                error(path, line, "use Markdown links instead of HTML")
            elif part.type == "text" and re.search(r"\[[^\]]+\]\[[^\]]*\]", part.content):
                error(path, line, "unresolved reference link")

    if path != PLAN and not cited and any(src == path for src, _, _ in mentions):
        error(path, 1, "cite the development plan in the body")


for record in git("ls-files", "--stage", "-z").decode().split("\0"):
    if not record:
        continue
    meta, path = record.split("\t", 1)
    mode, oid, stage = meta.split()
    if stage != "0":
        sys.exit(f"Unmerged index: {path}")
    if mode.startswith("100"):
        files[path] = oid
        dirs.update(map(str, PurePosixPath(path).parents))

for path, oid in files.items():
    if path.endswith((".rs", ".sh", ".ps1", ".py", ".toml", ".yml")):
        for i, line in enumerate(git("cat-file", "blob", oid).decode("utf-8-sig").splitlines(), 1):
            if line.lstrip().startswith(("//", "# ", "/*", "* ")) and REVISION.search(line):
                error(path, i, "keep revision metadata out of comments")
    if path.lower().endswith((".md", ".markdown")):
        inspect(path, git("cat-file", "blob", oid).decode("utf-8-sig"))
for source, line, number in mentions:
    if number not in capabilities:
        error(source, line, f"undefined capability: {number}")
for target in targets:
    resolve(*target)
if problems:
    sys.exit("\n".join(problems))
print(f"Checked {len(headings)} staged documents and {len(targets)} links.")
