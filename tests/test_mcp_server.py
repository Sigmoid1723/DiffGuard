"""Tests for strict MCP JSON-RPC 2.0 server."""

from __future__ import annotations

import io
import json

from diffguard import DiffGuardEngine, DiffPolicy, ExemptionGrantService, McpDiffGuardServer, serve_stdio_server
from diffguard.core.diff_parser import build_inline_change
from diffguard.core.serialization import grant_to_dict


def test_mcp_jsonrpc_lifecycle_and_errors() -> None:
    pol = DiffPolicy(writable_globs=("src/**",))
    srv = McpDiffGuardServer(DiffGuardEngine(pol))

    # Parse error & invalid request
    assert srv.handle_jsonrpc("{bad json")["error"]["code"] == -32700  # type: ignore[index]
    assert srv.handle_jsonrpc({"jsonrpc": "1.0", "id": 1, "method": "ping"})["error"]["code"] == -32600  # type: ignore[index]
    assert srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "unknown"})["error"]["code"] == -32601  # type: ignore[index]

    # Notification returns None
    assert srv.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Initialize & ping & tools/list
    init_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "diffguard"
    assert srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "ping"}) == {"jsonrpc": "2.0", "id": 2, "result": {}}

    list_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"diffguard_check_git", "diffguard_check_patch", "diffguard_check_change", "diffguard_policy_info"} == names


def test_mcp_tools_call_and_stdio_loop() -> None:
    svc = ExemptionGrantService(b"mcp-secret")
    pol = DiffPolicy(writable_globs=("src/**",), allow_test_edits=False)
    srv = McpDiffGuardServer(DiffGuardEngine(pol, grant_service=svc))

    # Check change -> DENY
    bad_req = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "diffguard_check_change",
            "arguments": {
                "path": "src/app.py",
                "before": "def f(x):\n    if x < 0:\n        raise ValueError('bad')\n    return x\n",
                "after": "def f(x):\n    return x\n",
            },
        },
    }
    bad_resp = srv.handle_jsonrpc(bad_req)
    assert bad_resp is not None
    assert bad_resp["result"]["isError"] is True
    assert bad_resp["result"]["structuredContent"]["verdict"] == "DENY"

    # Check with exemption grant via _meta
    ps = build_inline_change("def test_a():\n    assert 1 == 1\n", "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n", path="tests/test_a.py")
    grant = svc.issue_grant(approver="human:bob", reason="ok", patch_hash=ps.patch_hash, policy_hash=pol.policy_hash)
    grant_req = {
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "diffguard_check_change",
            "arguments": {
                "path": "tests/test_a.py",
                "before": "def test_a():\n    assert 1 == 1\n",
                "after": "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n",
            },
            "_meta": {"exemption_grant": grant_to_dict(grant)},
        },
    }
    grant_resp = srv.handle_jsonrpc(grant_req)
    assert grant_resp is not None
    assert grant_resp["result"]["isError"] is False
    assert grant_resp["result"]["structuredContent"]["verdict"] == "ALLOW"

    # Stdio loop smoke test
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "diffguard_policy_info", "arguments": {}}})
        + "\n"
    )
    stdout = io.StringIO()
    serve_stdio_server(srv, stdin=stdin, stdout=stdout)
    line = json.loads(stdout.getvalue().strip())
    assert line["result"]["structuredContent"]["policy_hash"] == pol.policy_hash
