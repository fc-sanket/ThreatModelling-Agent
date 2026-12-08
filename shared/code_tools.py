"""
shared/code_tools.py
=====================

The four filesystem tools an analysing agent is allowed to call, each
sandboxed to the run's workspace.

Two separate things are being contained here and they fail differently:

  1. Path escape. An LLM asked to "read the config" will cheerfully try
     ../../../etc/passwd or follow a symlink out of the tree. Every path is
     resolved and re-checked against the root; symlinks are allowed only
     when their target also resolves inside the root.

  2. Oracle leakage. The workspace may legitimately contain the project's
     own answer-key documents. Those are fatal to read during analysis --
     not because they are secret, but because a model that reads
     SOLUTIONS.md stops threat modelling and starts transcribing, and the
     resulting run tells you nothing about whether the method works. The
     block is enforced here, at the only place the filesystem is reachable,
     rather than trusted to a prompt.

Output is capped and truncation is always announced. A silently truncated
file read is worse than a refused one: the model concludes the rest of the
file does not exist.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from shared.profiles import is_oracle_path

MAX_READ_BYTES = 120_000
MAX_READ_LINES = 1_200
MAX_LIST_ENTRIES = 400
MAX_GREP_MATCHES = 120
MAX_SEARCH_RESULTS = 200

# Directories never worth an LLM call.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "target", "vendor", ".idea", ".vscode", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", "coverage", ".tox", "site-packages",
}

SKIP_SUFFIXES = {
    ".pyc", ".pyo", ".so", ".dylib", ".dll", ".class", ".jar", ".war",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".mp4", ".mp3", ".woff",
    ".woff2", ".ttf", ".eot", ".lock", ".min.js", ".map",
}

SOURCE_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".java",
    ".go", ".rb", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".kt", ".swift",
    ".scala", ".sh", ".bash", ".sql", ".yml", ".yaml", ".json", ".xml",
    ".toml", ".ini", ".conf", ".env", ".tf", ".gradle", ".properties",
    ".html", ".htm", ".vue", ".svelte", ".md", ".dockerfile",
}


class ToolError(Exception):
    """A tool call that must be reported to the model as a refusal, not a
    crash -- the model needs to know it asked for something out of bounds so
    it can ask for something else."""


@dataclass
class ToolResult:
    ok: bool
    output: str
    truncated: bool = False


# ---------------------------------------------------------------------------
# Path safety
# ---------------------------------------------------------------------------

def resolve_safe_path(root: Path, user_path: str) -> Path:
    """Resolve `user_path` under `root`, or raise.

    Resolution happens before the containment check so that symlinks,
    `..` segments and absolute paths are all judged by where they actually
    land, not by how they are spelled.
    """
    root_resolved = root.resolve()
    raw = (user_path or ".").strip()

    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (root_resolved / candidate).resolve()

    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        raise ToolError(
            f"path escapes the analysis workspace: {raw!r} resolves outside {root_resolved}"
        )

    if is_oracle_path(str(resolved)):
        raise ToolError(
            f"refused: {resolved.name} is confirmed-vulnerability reference material. "
            "Reading it would make this run a transcription of known answers rather "
            "than an independent analysis. Model the system from its code and design."
        )

    return resolved


def _should_skip(path: Path) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    name = path.name.lower()
    return any(name.endswith(suf) for suf in SKIP_SUFFIXES)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

def read_file(
    root: Path,
    path: str,
    start_line: int = 1,
    max_lines: int = MAX_READ_LINES,
) -> ToolResult:
    """Read a file with 1-indexed line numbers in the output.

    Line numbers are part of the contract, not decoration: evidence
    verification later has to match a quoted snippet back to a line, and a
    model that never saw line numbers invents them.
    """
    target = resolve_safe_path(root, path)
    if not target.exists():
        return ToolResult(False, f"not found: {path}")
    if target.is_dir():
        return ToolResult(False, f"{path} is a directory; use list_directory")

    try:
        raw = target.read_bytes()[:MAX_READ_BYTES]
        text = raw.decode("utf-8", errors="replace")
    except OSError as e:
        return ToolResult(False, f"unreadable: {path} ({e})")

    lines = text.splitlines()
    start = max(1, start_line)
    window = lines[start - 1: start - 1 + max(1, max_lines)]
    truncated = (start - 1 + len(window)) < len(lines)

    body = "\n".join(f"{start + i:>5}\t{line}" for i, line in enumerate(window))
    if truncated:
        body += (
            f"\n... [truncated: showing lines {start}-{start + len(window) - 1} "
            f"of {len(lines)}; call read_file again with start_line to continue]"
        )
    return ToolResult(True, body, truncated)


def list_directory(root: Path, path: str = ".") -> ToolResult:
    target = resolve_safe_path(root, path)
    if not target.exists():
        return ToolResult(False, f"not found: {path}")
    if not target.is_dir():
        return ToolResult(False, f"{path} is a file; use read_file")

    rows: List[str] = []
    try:
        entries = sorted(target.iterdir(), key=lambda p: (p.is_file(), p.name.lower()))
    except OSError as e:
        return ToolResult(False, f"unreadable: {path} ({e})")

    for entry in entries:
        if entry.name in SKIP_DIRS or is_oracle_path(str(entry)):
            continue
        if entry.is_dir():
            rows.append(f"{entry.name}/")
        else:
            try:
                size = entry.stat().st_size
            except OSError:
                size = 0
            rows.append(f"{entry.name}  ({size:,}b)")
        if len(rows) >= MAX_LIST_ENTRIES:
            rows.append(f"... [truncated at {MAX_LIST_ENTRIES} entries]")
            break

    return ToolResult(True, "\n".join(rows) or "(empty)")


def search_files(root: Path, pattern: str, path: str = ".") -> ToolResult:
    """Glob for filenames. Use when you know roughly what a file is called."""
    base = resolve_safe_path(root, path)
    if not base.is_dir():
        return ToolResult(False, f"{path} is not a directory")

    hits: List[str] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = Path(dirpath) / name
            if _should_skip(full) or is_oracle_path(str(full)):
                continue
            if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(str(full), pattern):
                hits.append(str(full.relative_to(root_resolved)))
                if len(hits) >= MAX_SEARCH_RESULTS:
                    hits.append(f"... [truncated at {MAX_SEARCH_RESULTS}]")
                    return ToolResult(True, "\n".join(hits), True)

    return ToolResult(True, "\n".join(sorted(hits)) or f"no files matching {pattern!r}")


def grep_content(
    root: Path,
    pattern: str,
    path: str = ".",
    file_glob: str = "",
    context: int = 0,
) -> ToolResult:
    """Regex search across file contents, with file:line prefixes.

    Tries ripgrep first because on a real tree it is an order of magnitude
    faster; falls back to a pure-Python walk so the agent image does not
    have to carry rg.
    """
    base = resolve_safe_path(root, path)
    rg = _grep_with_ripgrep(base, pattern, file_glob, context, root.resolve())
    if rg is not None:
        return rg
    return _grep_with_python(base, pattern, file_glob, context, root.resolve())


def _grep_with_ripgrep(
    base: Path, pattern: str, file_glob: str, context: int, root_resolved: Path
) -> Optional[ToolResult]:
    cmd = ["rg", "--line-number", "--no-heading", "--color", "never",
           "--max-count", "20", "-m", "20"]
    if context:
        cmd += ["-C", str(context)]
    if file_glob:
        cmd += ["--glob", file_glob]
    for d in SKIP_DIRS:
        cmd += ["--glob", f"!{d}/**"]
    cmd += ["-e", pattern, str(base)]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode not in (0, 1):
        return None

    lines = [
        ln.replace(f"{root_resolved}/", "")
        for ln in proc.stdout.splitlines()
        if not is_oracle_path(ln.split(":", 1)[0])
    ]
    truncated = len(lines) > MAX_GREP_MATCHES
    if truncated:
        lines = lines[:MAX_GREP_MATCHES]
        lines.append(f"... [truncated at {MAX_GREP_MATCHES} matches; narrow the pattern]")
    return ToolResult(True, "\n".join(lines) or f"no matches for {pattern!r}", truncated)


def _grep_with_python(
    base: Path, pattern: str, file_glob: str, context: int, root_resolved: Path
) -> ToolResult:
    try:
        rx = re.compile(pattern)
    except re.error as e:
        return ToolResult(False, f"bad regex {pattern!r}: {e}")

    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = Path(dirpath) / name
            if _should_skip(full) or is_oracle_path(str(full)):
                continue
            if file_glob and not fnmatch.fnmatch(name, file_glob):
                continue
            if full.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(full.relative_to(root_resolved))
            lines = text.splitlines()
            for i, line in enumerate(lines, start=1):
                if not rx.search(line):
                    continue
                if context:
                    lo, hi = max(1, i - context), min(len(lines), i + context)
                    for j in range(lo, hi + 1):
                        out.append(f"{rel}:{j}:{lines[j - 1]}")
                    out.append("--")
                else:
                    out.append(f"{rel}:{i}:{line}")
                if len(out) >= MAX_GREP_MATCHES:
                    out.append(f"... [truncated at {MAX_GREP_MATCHES} matches; narrow the pattern]")
                    return ToolResult(True, "\n".join(out), True)

    return ToolResult(True, "\n".join(out) or f"no matches for {pattern!r}")


# ---------------------------------------------------------------------------
# Tool schema exposed to the model
# ---------------------------------------------------------------------------

TOOL_SCHEMA = [
    {
        "name": "read_file",
        "description": (
            "Read a source file with line numbers. Prefer this over guessing "
            "what code does. Returns at most ~1200 lines; pass start_line to page."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path relative to the workspace root."},
                "start_line": {"type": "integer", "description": "1-indexed first line. Default 1."},
                "max_lines": {"type": "integer", "description": "How many lines to return."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_directory",
        "description": "List a directory's entries. Use to orient before reading.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Directory, default '.'"}},
        },
    },
    {
        "name": "search_files",
        "description": "Glob for filenames, e.g. '*.php' or 'docker-compose*'.",
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string", "description": "Directory to search under, default '.'"},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "grep_content",
        "description": (
            "Regex search file contents, returning file:line:match. The fastest "
            "way to locate a sink (query execution, deserialization, exec, "
            "outbound request) across a whole tree."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string"},
                "file_glob": {"type": "string", "description": "Restrict to filenames matching this glob."},
                "context": {"type": "integer", "description": "Lines of context around each match."},
            },
            "required": ["pattern"],
        },
    },
]


def execute_tool(root: Path, name: str, args: dict) -> str:
    """Dispatch a tool call, converting refusals into text the model can act on."""
    try:
        if name == "read_file":
            res = read_file(
                root,
                args.get("path", ""),
                int(args.get("start_line", 1) or 1),
                int(args.get("max_lines", MAX_READ_LINES) or MAX_READ_LINES),
            )
        elif name == "list_directory":
            res = list_directory(root, args.get("path", "."))
        elif name == "search_files":
            res = search_files(root, args.get("pattern", "*"), args.get("path", "."))
        elif name == "grep_content":
            res = grep_content(
                root,
                args.get("pattern", ""),
                args.get("path", "."),
                args.get("file_glob", ""),
                int(args.get("context", 0) or 0),
            )
        else:
            return f"unknown tool: {name}"
    except ToolError as e:
        return str(e)
    except Exception as e:  # a tool crash must not kill the sweep
        return f"tool error: {e}"

    return res.output if res.ok else f"error: {res.output}"


def inventory(root: Path) -> dict:
    """Cheap pre-pass: file counts by language, for planning and for the
    ingest record. Deterministic, no LLM."""
    counts: dict = {}
    total_files = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = Path(dirpath) / name
            if _should_skip(full):
                continue
            suffix = full.suffix.lower()
            if suffix not in SOURCE_SUFFIXES:
                continue
            counts[suffix] = counts.get(suffix, 0) + 1
            total_files += 1
            try:
                total_bytes += full.stat().st_size
            except OSError:
                pass
    return {
        "file_count": total_files,
        "total_bytes": total_bytes,
        "languages": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
    }
