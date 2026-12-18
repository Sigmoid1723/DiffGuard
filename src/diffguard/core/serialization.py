"""JSON serialization helpers for DiffPolicy and ExemptionGrant."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from diffguard.core.types import (
    DEFAULT_GUARD_HELPER_PATTERNS,
    DEFAULT_PROTECTED_GLOBS,
    DEFAULT_SECURITY_DECORATOR_PATTERNS,
    DEFAULT_TEST_GLOBS,
    DiffPolicy,
    ExemptionGrant,
)


def policy_to_dict(policy: DiffPolicy) -> dict[str, Any]:
    """Serialize a DiffPolicy to a JSON-compatible dictionary."""
    return policy.to_canonical_dict()


def _as_tuple_str(raw: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if raw is None:
        return default
    if not isinstance(raw, list):
        raise ValueError(f"Expected list of strings, got {type(raw).__name__}")
    return tuple(str(x) for x in raw)


def _as_opt_int(raw: Any, default: int | None) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"Expected integer or null, got {raw!r}")
    return raw


def policy_from_dict(data: dict[str, Any]) -> DiffPolicy:
    """Deserialize a DiffPolicy from a dictionary."""
    return DiffPolicy(
        policy_id=str(data.get("policy_id", "default")),
        writable_globs=_as_tuple_str(data.get("writable_globs"), ()),
        protected_globs=_as_tuple_str(data.get("protected_globs"), DEFAULT_PROTECTED_GLOBS),
        test_globs=_as_tuple_str(data.get("test_globs"), DEFAULT_TEST_GLOBS),
        allow_test_edits=bool(data.get("allow_test_edits", False)),
        block_test_weakening=bool(data.get("block_test_weakening", True)),
        block_assertion_removal=bool(data.get("block_assertion_removal", True)),
        block_guard_removal=bool(data.get("block_guard_removal", True)),
        max_files=_as_opt_int(data["max_files"], 10) if "max_files" in data else 10,
        max_lines_changed=_as_opt_int(data["max_lines_changed"], 400) if "max_lines_changed" in data else 400,
        max_functions_changed=_as_opt_int(data["max_functions_changed"], 15) if "max_functions_changed" in data else 15,
        security_decorator_patterns=_as_tuple_str(
            data.get("security_decorator_patterns"),
            DEFAULT_SECURITY_DECORATOR_PATTERNS,
        ),
        guard_helper_patterns=_as_tuple_str(
            data.get("guard_helper_patterns"),
            DEFAULT_GUARD_HELPER_PATTERNS,
        ),
        fail_closed_on_syntax_error=bool(data.get("fail_closed_on_syntax_error", True)),
    )


def load_policy_file(path: str | Path) -> DiffPolicy:
    """Load a DiffPolicy from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy JSON must be an object")
    return policy_from_dict(raw)


def save_policy_file(policy: DiffPolicy, path: str | Path) -> None:
    """Write a DiffPolicy as formatted JSON."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(policy_to_dict(policy), indent=2) + "\n", encoding="utf-8")


def grant_to_dict(grant: ExemptionGrant) -> dict[str, Any]:
    """Serialize an ExemptionGrant to a dictionary."""
    return grant.to_canonical_dict()


def grant_from_dict(data: dict[str, Any]) -> ExemptionGrant:
    """Deserialize an ExemptionGrant from a dictionary."""
    return ExemptionGrant(
        grant_id=str(data["grant_id"]),
        approver=str(data["approver"]),
        reason=str(data["reason"]),
        patch_hash=str(data["patch_hash"]),
        policy_hash=str(data["policy_hash"]),
        expires_at=float(data["expires_at"]),
        signature=str(data["signature"]),
    )
