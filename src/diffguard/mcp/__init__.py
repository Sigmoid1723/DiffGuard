"""Zero-dependency MCP JSON-RPC 2.0 server for DiffGuard."""

from diffguard.mcp.server import McpDiffGuardServer, serve_stdio_server

__all__ = ["McpDiffGuardServer", "serve_stdio_server"]
