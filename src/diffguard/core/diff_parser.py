"""Deterministic path normalization, glob matching, unified diff parsing, and git diff loading."""

from __future__ import annotations

import difflib
import functools
import re
import subprocess
from pathlib import Path
from typing import Sequence

from diffguard.core.types import FileChange, FileStatus, PatchSet

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_DIFF_GIT_RE = re.compile(r"^diff --git (?:a/|\"a/)?(.+?) (?:b/|\"b/)?(.+?)$")


def normalize_repo_path(raw_path: str, *, strip_diff_prefix: bool = False) -> tuple[str, bool]:
    """Normalize a repository-relative path and flag unsafe traversal/absolute paths.

    Returns (normalized_path, is_unsafe).
    """
    if not raw_path or "\x00" in raw_path:
        return raw_path, True

    cleaned = raw_path.strip()
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        cleaned = cleaned[1:-1]

    cleaned = cleaned.replace("\\", "/")
    if strip_diff_prefix and (cleaned.startswith("a/") or cleaned.startswith("b/")):
        cleaned = cleaned[2:]

    while cleaned.startswith("./"):
        cleaned = cleaned[2:]

    if not cleaned or cleaned.startswith("/") or _DRIVE_PREFIX_RE.match(cleaned):
        return cleaned, True

    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return cleaned, True

    return "/".join(parts), False


@functools.lru_cache(maxsize=512)
def compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a repo-relative glob pattern supporting *, ?, [...], and ** segments."""
    pat = pattern.replace("\\", "/").strip()
    while pat.startswith("./"):
        pat = pat[2:]

    regex_parts: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat.startswith("**/", i):
            regex_parts.append("(?:.+/)?")
            i += 3
        elif pat.startswith("**", i):
            regex_parts.append(".*")
            i += 2
        elif pat[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = i + 1
            if j < n and pat[j] in ("!", "^"):
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                regex_parts.append(re.escape("["))
                i += 1
            else:
                inner = pat[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                regex_parts.append(f"[{inner}]")
                i = j + 1
        else:
            regex_parts.append(re.escape(pat[i]))
            i += 1

    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def match_glob(path: str, pattern: str) -> bool:
    """Return True if normalized repo path matches the glob pattern."""
    norm, unsafe = normalize_repo_path(path)
    if unsafe:
        return False
    return compile_glob(pattern).match(norm) is not None


def matches_any_glob(path: str, patterns: Sequence[str]) -> str | None:
    """Return the first matching glob pattern for path, or None."""
    for pat in patterns:
        if match_glob(path, pat):
            return pat
    return None


def _compute_line_diff(before: str | None, after: str | None, path: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    before_lines = before.splitlines() if before is not None else []
    after_lines = after.splitlines() if after is not None else []
    added: list[str] = []
    removed: list[str] = []
    for line in difflib.unified_diff(before_lines, after_lines, fromfile=f"a/{path}", tofile=f"b/{path}", lineterm=""):
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            added.append(line[1:])
        elif line.startswith("-"):
            removed.append(line[1:])
    return tuple(added), tuple(removed)


def build_inline_change(before: str | None, after: str | None, path: str = "module.py") -> PatchSet:
    """Build a single-file PatchSet from before/after source strings."""
    if before is None and after is None:
        return PatchSet(files=(), source="inline")
    status: FileStatus
    if before is None:
        status = "added"
    elif after is None:
        status = "deleted"
    else:
        status = "modified"
    added, removed = _compute_line_diff(before, after, path)
    return PatchSet(
        files=(
            FileChange(
                path=path,
                old_path=None,
                status=status,
                before=before,
                after=after,
                added_lines=added,
                removed_lines=removed,
                is_binary=False,
            ),
        ),
        source="inline",
    )


def load_before_after(
    before_path: Path | None,
    after_path: Path | None,
    *,
    logical_path: str | None = None,
) -> PatchSet:
    """Load before/after files from disk into a PatchSet."""
    before_text = before_path.read_text(encoding="utf-8") if before_path is not None else None
    after_text = after_path.read_text(encoding="utf-8") if after_path is not None else None
    resolved_path = logical_path or (str(after_path) if after_path is not None else str(before_path or "module.py"))
    ps = build_inline_change(before_text, after_text, path=resolved_path)
    return PatchSet(files=ps.files, source="before_after")


def _strip_diff_ab(raw: str) -> str:
    s = raw.strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1]
    if s.startswith("a/") or s.startswith("b/"):
        return s[2:]
    return s


def parse_unified_diff(
    patch_text: str,
    *,
    before_files: dict[str, str] | None = None,
    after_files: dict[str, str] | None = None,
    source: str = "patch_file",
) -> PatchSet:
    """Parse git diff or plain unified diff text into a structured PatchSet."""
    if not patch_text.strip():
        return PatchSet(files=(), source=source)

    lines = patch_text.splitlines()
    blocks: list[list[str]] = []
    current: list[str] = []

    has_git_headers = any(line.startswith("diff --git ") for line in lines)
    for line in lines:
        if has_git_headers:
            if line.startswith("diff --git "):
                if current:
                    blocks.append(current)
                current = [line]
            else:
                if current:
                    current.append(line)
        else:
            if line.startswith("--- "):
                if current:
                    blocks.append(current)
                current = [line]
            else:
                if current:
                    current.append(line)
    if current:
        blocks.append(current)

    parsed_files: list[FileChange] = []
    for block in blocks:
        old_path: str | None = None
        new_path: str | None = None
        status: FileStatus = "modified"
        is_binary = False
        added: list[str] = []
        removed: list[str] = []
        in_hunk = False

        for line in block:
            if line.startswith("diff --git "):
                m = _DIFF_GIT_RE.match(line)
                if m:
                    old_path = _strip_diff_ab(m.group(1))
                    new_path = _strip_diff_ab(m.group(2))
                continue
            if line.startswith("new file mode "):
                status = "added"
                continue
            if line.startswith("deleted file mode "):
                status = "deleted"
                continue
            if line.startswith("rename from "):
                status = "renamed"
                old_path = _strip_diff_ab(line[len("rename from ") :])
                continue
            if line.startswith("rename to "):
                status = "renamed"
                new_path = _strip_diff_ab(line[len("rename to ") :])
                continue
            if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
                is_binary = True
                continue
            if line.startswith("--- ") and not in_hunk:
                raw_old = line[4:].split("\t")[0].strip()
                if raw_old == "/dev/null":
                    status = "added"
                    old_path = None
                elif old_path is None:
                    old_path = _strip_diff_ab(raw_old)
                continue
            if line.startswith("+++ ") and not in_hunk:
                raw_new = line[4:].split("\t")[0].strip()
                if raw_new == "/dev/null":
                    status = "deleted"
                else:
                    new_path = _strip_diff_ab(raw_new)
                continue
            if line.startswith("@@ "):
                in_hunk = True
                continue
            if in_hunk:
                if line.startswith("+"):
                    added.append(line[1:])
                elif line.startswith("-"):
                    removed.append(line[1:])

        final_path = new_path or old_path or ""
        if status != "renamed":
            old_for_record = None if status != "deleted" else old_path
        else:
            old_for_record = old_path

        before_content = before_files.get(old_path or final_path) if before_files else None
        after_content = after_files.get(final_path) if after_files else None

        parsed_files.append(
            FileChange(
                path=final_path,
                old_path=old_for_record,
                status=status,
                before=before_content,
                after=after_content,
                added_lines=tuple(added),
                removed_lines=tuple(removed),
                is_binary=is_binary,
            )
        )

    return PatchSet(files=tuple(parsed_files), source=source)


def _run_git(repo_dir: Path, args: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _git_show_optional(repo_dir: Path, spec: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "show", spec],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def load_git_diff(
    repo_dir: str | Path,
    *,
    staged: bool = False,
    base_ref: str | None = None,
    head_ref: str | None = None,
) -> PatchSet:
    """Inspect a live git repository diff and load full before/after file contents."""
    root = Path(repo_dir).resolve()
    head_exists = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).returncode == 0

    diff_args: list[str]
    before_ref: str | None
    if base_ref and head_ref:
        diff_args = ["diff", "--unified=3", base_ref, head_ref]
        before_ref = base_ref
    elif base_ref:
        diff_args = ["diff", "--unified=3", base_ref]
        before_ref = base_ref
    elif staged:
        diff_args = ["diff", "--cached", "--unified=3"]
        before_ref = "HEAD" if head_exists else None
    else:
        if head_exists:
            diff_args = ["diff", "--unified=3", "HEAD"]
            before_ref = "HEAD"
        else:
            diff_args = ["diff", "--cached", "--unified=3"]
            before_ref = None

    proc = _run_git(root, diff_args, check=True)
    raw_patch = parse_unified_diff(proc.stdout, source="git_diff")

    enriched: list[FileChange] = []
    for fc in raw_patch.files:
        if fc.is_binary:
            enriched.append(fc)
            continue

        norm_path, unsafe = normalize_repo_path(fc.path)
        if unsafe:
            enriched.append(fc)
            continue

        old_lookup = fc.old_path or norm_path
        before_text: str | None = None
        if fc.status != "added" and before_ref is not None:
            before_text = _git_show_optional(root, f"{before_ref}:{old_lookup}")

        after_text: str | None = None
        if fc.status != "deleted":
            if head_ref is not None:
                after_text = _git_show_optional(root, f"{head_ref}:{norm_path}")
            elif staged:
                after_text = _git_show_optional(root, f":{norm_path}")
            else:
                target = root / norm_path
                if target.is_file():
                    after_text = target.read_text(encoding="utf-8", errors="replace")

        enriched.append(
            FileChange(
                path=fc.path,
                old_path=fc.old_path,
                status=fc.status,
                before=before_text,
                after=after_text,
                added_lines=fc.added_lines,
                removed_lines=fc.removed_lines,
                is_binary=fc.is_binary,
            )
        )

    return PatchSet(files=tuple(enriched), source="git_diff")
