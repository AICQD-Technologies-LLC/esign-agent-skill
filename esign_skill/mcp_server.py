"""Zero-dependency, standards-compliant MCP server (JSON-RPC 2.0 over stdio) for Open E-Sign.

Compatible with any MCP host (Claude Desktop, Cursor, Antigravity, VS Code, custom agents).
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from .config import ESignConfig
from .client import ESignClient
from .tools import ESignToolbox

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "esign-agent"
SERVER_VERSION = "1.0.0"


class ESignMCPServer:
    """Handles MCP JSON-RPC 2.0 requests and dispatches them to ESignToolbox."""

    def __init__(self, toolbox: Optional[ESignToolbox] = None) -> None:
        self.toolbox = toolbox or ESignToolbox(ESignClient(ESignConfig.from_env()))

    def handle_message(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process one JSON-RPC 2.0 message and return a response dict (or None for notifications)."""
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method string")

        # Notifications have no id and expect no response.
        if method.startswith("notifications/") and req_id is None:
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": self.toolbox.list_tools()})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not tool_name:
                return self._error(req_id, -32602, "Invalid params: 'name' must be a non-empty string")
            if not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Invalid params: 'arguments' must be an object")

            outcome = self.toolbox.call_tool(tool_name, arguments)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(outcome, ensure_ascii=False)}],
                    "isError": not bool(outcome.get("ok")),
                },
            )

        return self._error(req_id, -32601, f"Method not found: {method}")

    def run_stdio(self) -> None:
        """Serve newline-delimited JSON-RPC 2.0 messages over stdin/stdout."""
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                self._write(self._error(None, -32700, f"Parse error: {exc}"))
                continue

            if not isinstance(message, dict):
                self._write(self._error(None, -32600, "Invalid Request: expected JSON object"))
                continue

            response = self.handle_message(message)
            if response is not None:
                self._write(response)

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _write(payload: Dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def main() -> None:
    server = ESignMCPServer()
    server.run_stdio()


if __name__ == "__main__":
    main()
