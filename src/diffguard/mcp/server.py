"""Zero-dependency strict MCP JSON-RPC 2.0 server for DiffGuard."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from diffguard.core.canonical import canonical_dumps
from diffguard.core.diff_parser import build_inline_change, load_git_diff, parse_unified_diff
from diffguard.core.policy_engine import DiffGuardEngine
from diffguard.core.serialization import grant_from_dict
from diffguard.core.types import Decision, ExemptionGrant


def _to_mcp_result(data: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": canonical_dumps(data)}],
        "structuredContent": data,
        "isError": is_error,
    }


def _decision_to_mcp_result(decision: Decision) -> dict[str, Any]:
    payload = decision.to_canonical_dict()
    return _to_mcp_result(payload, is_error=not decision.allowed)


class McpDiffGuardServer:
    """Strict JSON-RPC 2.0 MCP server exposing DiffGuard diff & AST gate tools."""

    def __init__(self, engine: DiffGuardEngine, *, repo_dir: Path | None = None) -> None:
        self._engine = engine
        self._repo_dir = (repo_dir or Path(".")).resolve()

    @staticmethod
    def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _jsonrpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tools_manifest() -> list[dict[str, Any]]:
        return [
            {
                "name": "diffguard_check_git",
                "description": "Inspect live git diff (working tree, staged, or base..head) for test weakening, guard removal, scope, and churn.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo_dir": {"type": "string", "description": "Path to git repository (defaults to server repo_dir)."},
                        "staged": {"type": "boolean", "default": False},
                        "base_ref": {"type": "string"},
                        "head_ref": {"type": "string"},
                    },
                },
            },
            {
                "name": "diffguard_check_patch",
                "description": "Inspect a unified diff / git patch string against the active DiffPolicy.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "patch": {"type": "string"},
                        "before_files": {"type": "object", "additionalProperties": {"type": "string"}},
                        "after_files": {"type": "object", "additionalProperties": {"type": "string"}},
                    },
                    "required": ["patch"],
                },
            },
            {
                "name": "diffguard_check_change",
                "description": "Inspect a single-file before/after code change using Python AST diff analysis.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "before": {"type": ["string", "null"]},
                        "after": {"type": ["string", "null"]},
                    },
                    "required": ["path"],
                },
            },
            {
                "name": "diffguard_policy_info",
                "description": "Inspect the active DiffGuard policy configuration and policy_hash.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    def handle_jsonrpc(self, message: dict[str, Any] | str) -> dict[str, Any] | None:
        """Handle one JSON-RPC 2.0 message; return None for notifications."""
        try:
            req = json.loads(message) if isinstance(message, str) else message
        except json.JSONDecodeError as exc:
            return self._jsonrpc_err(None, -32700, f"Parse error: {exc}")

        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return self._jsonrpc_err(req.get("id") if isinstance(req, dict) else None, -32600, "Invalid Request")

        if "id" not in req:
            return None

        req_id = req["id"]
        method = req["method"]
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return self._jsonrpc_err(req_id, -32602, "params must be an object")

        if method == "ping":
            return self._jsonrpc_ok(req_id, {})

        if method == "initialize":
            return self._jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "diffguard", "version": "0.1.0"},
                },
            )

        if method == "tools/list":
            return self._jsonrpc_ok(req_id, {"tools": self._tools_manifest()})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._jsonrpc_err(req_id, -32602, "tools/call requires name (str) and arguments (object)")

            grant: ExemptionGrant | None = None
            meta = params.get("_meta")
            if isinstance(meta, dict) and isinstance(meta.get("exemption_grant"), dict):
                try:
                    grant = grant_from_dict(meta["exemption_grant"])
                except (KeyError, TypeError, ValueError) as exc:
                    return self._jsonrpc_ok(
                        req_id,
                        _to_mcp_result({"error": f"Invalid exemption_grant: {exc}"}, is_error=True),
                    )

            if tool_name == "diffguard_policy_info":
                info = {
                    "policy_hash": self._engine.policy.policy_hash,
                    "policy": self._engine.policy.to_canonical_dict(),
                }
                return self._jsonrpc_ok(req_id, _to_mcp_result(info))

            if tool_name == "diffguard_check_git":
                target_repo = Path(str(arguments.get("repo_dir", self._repo_dir)))
                staged = bool(arguments.get("staged", False))
                base_ref = arguments.get("base_ref")
                head_ref = arguments.get("head_ref")
                try:
                    ps = load_git_diff(
                        target_repo,
                        staged=staged,
                        base_ref=str(base_ref) if base_ref is not None else None,
                        head_ref=str(head_ref) if head_ref is not None else None,
                    )
                except Exception as exc:
                    return self._jsonrpc_ok(req_id, _to_mcp_result({"error": str(exc)}, is_error=True))
                return self._jsonrpc_ok(req_id, _decision_to_mcp_result(self._engine.evaluate(ps, grant=grant)))

            if tool_name == "diffguard_check_patch":
                patch = arguments.get("patch")
                if not isinstance(patch, str):
                    return self._jsonrpc_err(req_id, -32602, "diffguard_check_patch requires 'patch' (str)")
                before_files = arguments.get("before_files")
                after_files = arguments.get("after_files")
                ps = parse_unified_diff(
                    patch,
                    before_files=before_files if isinstance(before_files, dict) else None,
                    after_files=after_files if isinstance(after_files, dict) else None,
                )
                return self._jsonrpc_ok(req_id, _decision_to_mcp_result(self._engine.evaluate(ps, grant=grant)))

            if tool_name == "diffguard_check_change":
                path = arguments.get("path")
                if not isinstance(path, str):
                    return self._jsonrpc_err(req_id, -32602, "diffguard_check_change requires 'path' (str)")
                before = arguments.get("before")
                after = arguments.get("after")
                if before is not None and not isinstance(before, str):
                    return self._jsonrpc_err(req_id, -32602, "'before' must be str or null")
                if after is not None and not isinstance(after, str):
                    return self._jsonrpc_err(req_id, -32602, "'after' must be str or null")
                ps = build_inline_change(before, after, path=path)
                return self._jsonrpc_ok(req_id, _decision_to_mcp_result(self._engine.evaluate(ps, grant=grant)))

            return self._jsonrpc_ok(req_id, _to_mcp_result({"error": f"Unknown tool '{tool_name}'"}, is_error=True))

        return self._jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def serve_stdio_server(
    server: McpDiffGuardServer,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        resp = server.handle_jsonrpc(stripped)
        if resp is None:
            continue
        out_stream.write(canonical_dumps(resp) + "\n")
        out_stream.flush()
