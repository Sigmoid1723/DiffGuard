"""Tests for path normalization, glob matching, unified diff parsing, and git diff loading."""

from __future__ import annotations

import subprocess
from pathlib import Path

from diffguard.core.diff_parser import (
    load_before_after,
    load_git_diff,
    match_glob,
    normalize_repo_path,
    parse_unified_diff,
)


def test_normalize_repo_path_and_traversal_defense() -> None:
    assert normalize_repo_path("./src/app.py") == ("src/app.py", False)
    assert normalize_repo_path("src\\pkg\\mod.py") == ("src/pkg/mod.py", False)
    assert normalize_repo_path("../secret.py")[1] is True
    assert normalize_repo_path("src/../../etc/passwd")[1] is True
    assert normalize_repo_path("/etc/passwd")[1] is True
    assert normalize_repo_path("C:\\Windows\\system32")[1] is True
    assert normalize_repo_path("src/bad\x00.py")[1] is True
    assert normalize_repo_path("")[1] is True


def test_glob_matching_double_star_and_wildcards() -> None:
    assert match_glob("tests/test_a.py", "tests/**") is True
    assert match_glob("tests/sub/test_a.py", "tests/**") is True
    assert match_glob("src/a.py", "src/**/*.py") is True
    assert match_glob("src/pkg/a.py", "src/**/*.py") is True
    assert match_glob("test_root.py", "**/test_*.py") is True
    assert match_glob("pkg/sub/test_root.py", "**/test_*.py") is True
    assert match_glob("src/mod1.py", "src/mod?.py") is True
    assert match_glob("src/mod12.py", "src/mod?.py") is False
    assert match_glob("../escape.py", "src/**") is False


def test_parse_unified_diff_add_modify_delete_rename_binary() -> None:
    patch = (
        "diff --git a/src/a.py b/src/a.py\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-x = 1\n"
        "+x = 2\n"
        "diff --git a/src/new.py b/src/new.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1 @@\n"
        "+y = 10\n"
        "diff --git a/src/old.py b/src/renamed.py\n"
        "similarity index 100%\n"
        "rename from src/old.py\n"
        "rename to src/renamed.py\n"
        "diff --git a/assets/logo.png b/assets/logo.png\n"
        "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
    )
    ps = parse_unified_diff(patch)
    assert len(ps.files) == 4
    assert ps.files[0].status == "modified"
    assert ps.files[0].removed_lines == ("x = 1",)
    assert ps.files[0].added_lines == ("x = 2",)
    assert ps.files[1].status == "added"
    assert ps.files[1].path == "src/new.py"
    assert ps.files[2].status == "renamed"
    assert ps.files[2].old_path == "src/old.py"
    assert ps.files[2].path == "src/renamed.py"
    assert ps.files[3].is_binary is True


def test_load_before_after(tmp_path: Path) -> None:
    b = tmp_path / "before.py"
    a = tmp_path / "after.py"
    b.write_text("def f():\n    return 1\n", encoding="utf-8")
    a.write_text("def f():\n    return 2\n", encoding="utf-8")
    ps = load_before_after(b, a, logical_path="src/f.py")
    assert len(ps.files) == 1
    assert ps.files[0].path == "src/f.py"
    assert ps.files[0].removed_lines == ("    return 1",)
    assert ps.files[0].added_lines == ("    return 2",)


def test_load_git_diff_working_staged_and_refs(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True)

    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.com")

    src = tmp_path / "src"
    src.mkdir()
    app = src / "app.py"
    app.write_text("def calc(x):\n    if x < 0:\n        raise ValueError('neg')\n    return x\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "init")

    # Working tree edit
    app.write_text("def calc(x):\n    return x\n", encoding="utf-8")
    ps_wt = load_git_diff(tmp_path)
    assert len(ps_wt.files) == 1
    assert ps_wt.files[0].before is not None and "raise ValueError" in ps_wt.files[0].before
    assert ps_wt.files[0].after is not None and "raise ValueError" not in ps_wt.files[0].after

    # Staged edit
    git("add", "src/app.py")
    ps_staged = load_git_diff(tmp_path, staged=True)
    assert len(ps_staged.files) == 1
    assert ps_staged.files[0].path == "src/app.py"

    # Commit & compare HEAD~1..HEAD
    git("commit", "-m", "remove guard")
    ps_refs = load_git_diff(tmp_path, base_ref="HEAD~1", head_ref="HEAD")
    assert len(ps_refs.files) == 1
    assert ps_refs.files[0].removed_lines == ("    if x < 0:", "        raise ValueError('neg')")
