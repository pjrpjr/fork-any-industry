"""Zero-dependency MCP JSON-RPC 2.0 server (stdio & HTTP) for Fork-AnyIndustry."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__, live_kernel, pain_predator
from .lstar_cleanroom import (
    BlackBoxProtocolOracle,
    compile_cleanroom_class,
    create_closure_oracle,
    differential_verify_cleanroom,
    learn_mealy_lstar,
    synthesize_cleanroom_python,
)
from .lstar_protocols import PROTOCOL_NAMES, build_protocol_oracle, run_protocol_suite

PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "fork_industry",
        "description": (
            "Compile an OpenAPI 3.1/3.0, Swagger 2.0, or GraphQL SDL spec into a zero-dependency "
            "Python 3 stdlib SQLite WAL server + bidirectional JSON/CSV migrator, prove stateful "
            "differential equivalence, and issue an RFC-8785 JCS signed TCO collapse receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "public_openapi_url": {"type": "string"},
                "public_pricing_url": {"type": "string"},
                "spec_path": {"type": "string"},
                "pricing_path": {"type": "string"},
                "openapi_spec": {"type": "object"},
                "graphql_sdl": {"type": "string"},
                "incumbent_name": {"type": "string"},
                "category": {"type": "string"},
                "min_sequences": {"type": "integer", "minimum": 10, "maximum": 5000, "default": 100},
                "seat_count": {"type": "integer", "minimum": 1, "maximum": 1000000, "default": 1},
            },
        },
    },
    {
        "name": "extract_contract",
        "description": (
            "Extract ProtocolAutomaton entity DAG, state machines, auth schemes, and pagination "
            "invariants from an OpenAPI / Swagger / GraphQL spec or preset."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "public_openapi_url": {"type": "string"},
                "spec_path": {"type": "string"},
                "openapi_spec": {"type": "object"},
                "graphql_sdl": {"type": "string"},
                "category": {"type": "string", "default": "general"},
            },
        },
    },
    {
        "name": "learn_protocol_lstar",
        "description": (
            "Run active black-box Mealy L* + Rivest-Schapire + Chow W-Method inference on a "
            "custom transition spec or built-in RFC protocol and synthesize standalone Python code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "protocol": {
                    "type": "string",
                    "description": f"Optional built-in RFC protocol ({', '.join(PROTOCOL_NAMES)}) or ALL.",
                    "default": "TCP_RFC793",
                },
                "alphabet": {"type": "array", "items": {"type": "string"}},
                "initial_state": {"type": "string"},
                "transitions": {"type": "object"},
                "extra_depth": {"type": "integer", "minimum": 0, "maximum": 3, "default": 1},
                "num_sequences": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 500},
            },
        },
    },
    {
        "name": "analyze_tco",
        "description": (
            "Calculate 1-year & 3-year Total Cost of Ownership collapse and Idiot Index against "
            "a $6/mo ($72/yr) clean-room self-hosted replacement."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "incumbent_monthly_usd": {"type": "number", "minimum": 0},
                "selfhost_monthly_usd": {"type": "number", "exclusiveMinimum": 0, "default": 6.0},
                "seats": {"type": "integer", "minimum": 1, "default": 1},
                "per_seat": {"type": "boolean", "default": False},
            },
            "required": ["incumbent_monthly_usd"],
        },
    },
    {
        "name": "score_pain_signals",
        "description": (
            "Score public SaaS switching-pain signals (pricing spikes, rate limits, fake-200 credit "
            "burn, lock-in) from Hacker News & GitHub or caller-supplied snippets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "competitor": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
                "snippets": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["competitor"],
        },
    },
    {
        "name": "verify_receipt",
        "description": "Verify an RFC-8785 JCS canonical SHA-256 and HMAC-SHA256 clean-room receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact": {"type": "object"},
            },
            "required": ["artifact"],
        },
    },
]


def _run_lstar_tool(args: dict[str, Any]) -> dict[str, Any]:
    extra_depth = max(0, min(3, int(args.get("extra_depth", 1))))
    num_seq = max(50, min(5000, int(args.get("num_sequences", 500))))
    if isinstance(args.get("transitions"), dict) and args.get("alphabet") and args.get("initial_state"):
        oracle = create_closure_oracle(
            name=str(args.get("protocol") or "CUSTOM_PROTOCOL"),
            alphabet=[str(x) for x in args["alphabet"]],
            initial_state=str(args["initial_state"]),
            transitions={
                str(st): {str(sym): (str(pair[0]), str(pair[1])) for sym, pair in edges.items()}
                for st, edges in args["transitions"].items()
            },
        )
        fsm = learn_mealy_lstar(oracle, extra_depth=extra_depth)
        src = synthesize_cleanroom_python(fsm, "CleanRoomProtocol")
        cls = compile_cleanroom_class(src, "CleanRoomProtocol")
        rep = differential_verify_cleanroom(oracle, cls, oracle.name, num_sequences=num_seq)
        return {
            "ok": rep["adversarial_mismatches"] == 0,
            "protocol": oracle.name,
            "learned_states": len(fsm.states),
            "alphabet": list(fsm.alphabet),
            "adversarial_mismatches": rep["adversarial_mismatches"],
            "num_sequences": rep["num_sequences"],
            "synthesized_python": src,
            "graphviz_dot": fsm.to_graphviz_dot(oracle.name),
        }

    proto = str(args.get("protocol") or "TCP_RFC793").strip().upper()
    if proto == "ALL":
        return run_protocol_suite(extra_depth=extra_depth, sequences_per_protocol=num_seq)
    if proto not in PROTOCOL_NAMES:
        raise ValueError(f"Unknown protocol {proto!r}; expected one of {PROTOCOL_NAMES} or ALL")
    oracle = build_protocol_oracle(proto)
    fsm = learn_mealy_lstar(oracle, extra_depth=extra_depth)
    src = synthesize_cleanroom_python(fsm, f"CleanRoom_{proto}")
    cls = compile_cleanroom_class(src, f"CleanRoom_{proto}")
    rep = differential_verify_cleanroom(oracle, cls, proto, num_sequences=num_seq)
    return {
        "ok": rep["adversarial_mismatches"] == 0,
        "protocol": proto,
        "learned_states": len(fsm.states),
        "adversarial_mismatches": rep["adversarial_mismatches"],
        "num_sequences": rep["num_sequences"],
        "learning_stats": fsm.learning_stats,
        "synthesized_python": src,
    }


def dispatch_tool(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    args = dict(arguments) if isinstance(arguments, dict) else {}
    if name == "fork_industry":
        args.setdefault("min_sequences", 100)
        args.setdefault("fast_mode", True)
        return live_kernel.execute(args)
    if name == "extract_contract":
        args["fast_mode"] = True
        args["min_sequences"] = 10
        res = live_kernel.execute(args)
        if not res.get("ok"):
            return res
        return {"ok": True, "contract": res["contract"], "metrics": res["metrics"]}
    if name == "learn_protocol_lstar":
        return _run_lstar_tool(args)
    if name == "analyze_tco":
        return pain_predator.compute_switching_tco(
            incumbent_monthly_usd=float(args["incumbent_monthly_usd"]),
            selfhost_monthly_usd=float(args.get("selfhost_monthly_usd", 6.0)),
            seats=int(args.get("seats", 1)),
            per_seat=bool(args.get("per_seat", False)),
        )
    if name == "score_pain_signals":
        comp = str(args.get("competitor") or "")
        if isinstance(args.get("snippets"), list):
            return pain_predator.score_offline_pain_corpus(comp, args["snippets"])
        return pain_predator.fetch_public_pain_signals(comp, limit=int(args.get("limit", 8)))
    if name == "verify_receipt":
        return live_kernel.verify_receipt(args.get("artifact"))
    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_request(req: Any) -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "fork-any-industry", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments")
        try:
            out = dispatch_tool(tname, targs if isinstance(targs, dict) else {})
            is_err = isinstance(out, dict) and out.get("ok") is False
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                    "structuredContent": out,
                    "isError": is_err,
                },
            }
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": str(exc)}}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                    "isError": True,
                },
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    """Run line-delimited JSON-RPC 2.0 MCP server on stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc_request(payload)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


class _MCPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in ("/health", "/healthz"):
            self._send_json(200, {"ok": True, "server": "fork-any-industry", "version": __version__, "tools": len(TOOLS_SPEC)})
            return
        if self.path == "/.well-known/mcp.json":
            self._send_json(
                200,
                {
                    "schemaVersion": PROTOCOL_VERSION,
                    "name": "fork-any-industry",
                    "version": __version__,
                    "transport": "streamable-http",
                    "endpoint": "/mcp",
                    "tools": TOOLS_SPEC,
                },
            )
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send_json(404, {"ok": False, "error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return
        if length <= 0 or length > 2_000_000:
            self._send_json(413, {"ok": False, "error": "payload size out of bounds"})
            return
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
            return
        resp = handle_jsonrpc_request(req)
        self._send_json(200, resp or {"ok": True})


def serve_http(host: str = "127.0.0.1", port: int = 8765) -> int:
    srv = ThreadingHTTPServer((host, port), _MCPHandler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
