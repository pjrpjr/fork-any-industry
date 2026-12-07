"""Zero-dependency CLI entrypoint for Fork-AnyIndustry."""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
from typing import Any

from . import __version__, live_kernel, mcp_server, pain_predator
from .lstar_protocols import run_protocol_suite

PRESET_SPECS: dict[str, dict[str, str]] = {
    "openstatus": {
        "spec_path": "openstatus_openapi.json",
        "pricing_path": "openstatus_pricing.html",
        "incumbent_name": "OpenStatus",
        "category": "incident_status_page",
    },
    "svix": {
        "spec_path": "svix_openapi.json",
        "pricing_path": "svix_pricing.html",
        "incumbent_name": "Svix",
        "category": "webhook_relay",
    },
    "keygen": {
        "spec_path": "keygen_openapi.yml",
        "pricing_path": "keygen_pricing.html",
        "incumbent_name": "Keygen",
        "category": "license_entitlement",
    },
}


def _repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def _write_bundle_from_result(out_dir: pathlib.Path, result: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    synth = result.get("synthesized_artifacts") or {}
    sources = synth.get("sources") or {}
    for rel_path, content in sources.items():
        target = out_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")
    (out_dir / "receipt.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fork-any-industry",
        description="Clean-room OpenAPI/GraphQL protocol-differential compiler, L* learner, and TCO collapse toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"fork-any-industry {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fork = sub.add_parser("fork", help="Compile a spec/preset into clean-room server + migrator + signed receipt")
    p_fork.add_argument("--preset", choices=sorted(PRESET_SPECS.keys()), default=None)
    p_fork.add_argument("--spec-path", default=None)
    p_fork.add_argument("--pricing-path", default=None)
    p_fork.add_argument("--openapi-url", default=None)
    p_fork.add_argument("--pricing-url", default=None)
    p_fork.add_argument("--incumbent-name", default="")
    p_fork.add_argument("--category", default="general")
    p_fork.add_argument("--min-sequences", type=int, default=100)
    p_fork.add_argument("--seat-count", type=int, default=1)
    p_fork.add_argument("--allow-local-file", action="store_true")
    p_fork.add_argument("--out", type=pathlib.Path, default=None, help="Optional directory to write generated files + receipt.json")

    p_ver = sub.add_parser("verify", help="Verify a saved receipt JSON artifact")
    p_ver.add_argument("receipt_file", type=pathlib.Path)

    p_lstar = sub.add_parser("lstar-bench", help="Run zero-dep 6-RFC Mealy L* + W-method suite")
    p_lstar.add_argument("--extra-depth", type=int, default=1)
    p_lstar.add_argument("--num-sequences", type=int, default=500)

    p_pain = sub.add_parser("pain-scan", help="Scan public Hacker News / GitHub switching-pain signals")
    p_pain.add_argument("competitor")
    p_pain.add_argument("--limit", type=int, default=8)

    sub.add_parser("showcase", help="Run isolated python3 -I tests across bundled OpenStatus/Svix/Keygen forks")
    sub.add_parser("mcp-stdio", help="Start zero-dependency stdio JSON-RPC 2.0 MCP server")

    p_srv = sub.add_parser("serve", help="Start zero-dependency HTTP JSON-RPC 2.0 MCP server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)

    if args.cmd == "fork":
        payload: dict[str, Any] = {
            "min_sequences": args.min_sequences,
            "seat_count": args.seat_count,
            "fast_mode": args.min_sequences < 500,
        }
        if args.preset:
            payload.update(PRESET_SPECS[args.preset])
        if args.spec_path:
            payload["spec_path"] = args.spec_path
        if args.pricing_path:
            payload["pricing_path"] = args.pricing_path
        if args.openapi_url:
            payload["public_openapi_url"] = args.openapi_url
        if args.pricing_url:
            payload["public_pricing_url"] = args.pricing_url
        if args.incumbent_name:
            payload["incumbent_name"] = args.incumbent_name
        if args.category and args.category != "general":
            payload["category"] = args.category
        if args.allow_local_file:
            payload["allow_local_file"] = True

        res = live_kernel.execute(payload)
        if args.out is not None and res.get("ok"):
            _write_bundle_from_result(args.out, res)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "verify":
        art = json.loads(args.receipt_file.read_text(encoding="utf-8"))
        res = live_kernel.verify_receipt(art)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "lstar-bench":
        res = run_protocol_suite(extra_depth=args.extra_depth, sequences_per_protocol=args.num_sequences)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "pain-scan":
        res = pain_predator.fetch_public_pain_signals(args.competitor, limit=args.limit)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "showcase":
        bundles_dir = _repo_root() / "bundles"
        summary: list[dict[str, Any]] = []
        all_ok = True
        for bname in ("openstatus-cleanroom", "svix-cleanroom", "keygen-cleanroom"):
            bdir = bundles_dir / bname
            if not bdir.is_dir():
                summary.append({"bundle": bname, "ok": False, "error": "missing"})
                all_ok = False
                continue
            proc = subprocess.run(
                [sys.executable, "-I", "-m", "unittest", "discover", "-s", "tests", "-v"],
                cwd=str(bdir),
                capture_output=True,
                text=True,
            )
            ok = proc.returncode == 0
            all_ok = all_ok and ok
            summary.append({"bundle": bname, "ok": ok, "returncode": proc.returncode})
        print(json.dumps({"ok": all_ok, "bundles": summary}, indent=2))
        return 0 if all_ok else 1

    if args.cmd == "mcp-stdio":
        return mcp_server.serve_stdio()

    if args.cmd == "serve":
        return mcp_server.serve_http(host=args.host, port=args.port)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
