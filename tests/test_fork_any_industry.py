"""Pure-stdlib unit, hygiene, MCP, L*, and SPEC-003 visual tests for Fork-AnyIndustry."""

from __future__ import annotations

import ast
import html.parser
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "fork_any_industry"
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from fork_any_industry import live_kernel, mcp_server, pain_predator  # noqa: E402
from fork_any_industry.lstar_protocols import run_protocol_suite  # noqa: E402

FORBIDDEN_EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
ZH_RE = re.compile(r"[\u4e00-\u9fff]+")


class _TagBalanceParser(html.parser.HTMLParser):
    VOID = {"meta", "link", "input", "br", "hr", "img"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() not in self.VOID:
            self.stack.append(tag.lower())

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl in self.VOID:
            return
        if not self.stack or self.stack[-1] != tl:
            self.errors.append(f"mismatch:{tl}:stack={self.stack[-4:]}")
        elif self.stack:
            self.stack.pop()


class ForkAnyIndustryTests(unittest.TestCase):
    def test_01_ast_zero_third_party_deps(self) -> None:
        stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
        forbidden_dyn = {"__import__", "eval", "exec", "compile"}
        violations: list[str] = []
        for py_file in sorted(SRC_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in stdlib_names:
                            violations.append(f"{py_file.name}:import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0]
                    if top not in stdlib_names and top != "fork_any_industry":
                        violations.append(f"{py_file.name}:from {node.module}")
                elif isinstance(node, ast.Call):
                    if (
                        py_file.name != "lstar_cleanroom.py"
                        and isinstance(node.func, ast.Name)
                        and node.func.id in forbidden_dyn
                    ):
                        violations.append(f"{py_file.name}:call {node.func.id}")
        self.assertEqual(violations, [])

    def test_02_cleanroom_hygiene_no_internal_paths_or_tokens(self) -> None:
        restricted = [
            "/users/" + "a1-6",
            "sk_" + "live_",
            "sk2" + "_",
            "ghp" + "_",
            "wish-" + "v3",
            "emperor " + "shell",
            "singu" + "larity",
            "burner",
        ]
        targets = list(SRC_DIR.glob("*.py")) + [
            REPO_ROOT / "README.md",
            REPO_ROOT / "docs" / "index.html",
            REPO_ROOT / "bundles" / "openstatus-cleanroom" / "PROVENANCE.json",
            REPO_ROOT / "bundles" / "svix-cleanroom" / "PROVENANCE.json",
            REPO_ROOT / "bundles" / "keygen-cleanroom" / "PROVENANCE.json",
        ]
        hits: list[str] = []
        for p in targets:
            txt = p.read_text(encoding="utf-8").lower()
            for tok in restricted:
                if tok in txt:
                    hits.append(f"{p.name}:{tok}")
        self.assertEqual(hits, [])

    def test_03_live_kernel_openstatus_and_tamper_rejection(self) -> None:
        res = live_kernel.execute(
            {
                "spec_path": "openstatus_openapi.json",
                "pricing_path": "openstatus_pricing.html",
                "incumbent_name": "OpenStatus",
                "category": "incident_status_page",
                "min_sequences": 50,
                "fast_mode": True,
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["conformance"]["equivalence_rate_pct"], 100.0)
        self.assertGreater(res["tco"]["tco_collapse_pct"], 95.0)
        self.assertTrue(live_kernel.verify_receipt(res)["verified"])

        tampered = json.loads(json.dumps(res))
        tampered["tco"]["tco_collapse_pct"] = 99.99
        self.assertFalse(live_kernel.verify_receipt(tampered)["verified"])

        ssrf = live_kernel.execute({"public_openapi_url": "http://169.254.169.254/latest/meta-data/"})
        self.assertFalse(ssrf["ok"])

    def test_04_lstar_6_rfc_protocol_suite(self) -> None:
        suite = run_protocol_suite(extra_depth=1, sequences_per_protocol=200)
        self.assertTrue(suite["ok"])
        self.assertEqual(suite["protocols_learned"], 6)
        self.assertTrue(suite["cleanroom_compile_ok"])
        self.assertEqual(sum(p["adversarial_mismatches"] for p in suite["protocols"]), 0)

    def test_05_pain_predator_tco_and_pii_scrub(self) -> None:
        tco = pain_predator.compute_switching_tco(incumbent_monthly_usd=500.0, selfhost_monthly_usd=6.0)
        self.assertEqual(tco["annual_savings_usd"], 5928.0)
        self.assertEqual(tco["three_year_savings_usd"], 17784.0)
        self.assertEqual(tco["tco_collapse_pct"], 98.8)

        corp = pain_predator.score_offline_pain_corpus(
            "IncumbentSaaS",
            [
                {
                    "title": "Leaving IncumbentSaaS after 3x pricing hike and fake 200 credits burned",
                    "body": "Contact dev@example.com or 415-555-0199 for migration notes",
                }
            ],
        )
        self.assertTrue(corp["ok"])
        self.assertGreaterEqual(corp["signals"][0]["switching_urgency_score"], 75)
        self.assertNotIn("dev@example.com", json.dumps(corp))

    def test_06_mcp_jsonrpc_roundtrip(self) -> None:
        init = mcp_server.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init)
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        tlist = mcp_server.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in tlist["result"]["tools"]]
        self.assertEqual(
            names,
            ["fork_industry", "extract_contract", "learn_protocol_lstar", "analyze_tco", "score_pain_signals", "verify_receipt"],
        )
        tco_call = mcp_server.handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "analyze_tco", "arguments": {"incumbent_monthly_usd": 490.0}},
            }
        )
        self.assertFalse(tco_call["result"]["isError"])
        self.assertEqual(tco_call["result"]["structuredContent"]["tco_collapse_pct"], 98.78)

    def test_07_spec003_github_pages_visual_guard(self) -> None:
        page = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        raw_bytes = len(page.encode("utf-8"))
        self.assertLess(raw_bytes, 50_000)
        for tok in ("#FBFBF8", "#F3F3EF", "#10110F", "#118453", "#0B0C0B"):
            self.assertIn(tok, page)
        self.assertIsNone(FORBIDDEN_EMOJI_RE.search(page))
        self.assertIsNone(ZH_RE.search(page))
        self.assertNotIn("cdn.", page.lower())
        self.assertNotIn("fonts.googleapis", page.lower())

        parser = _TagBalanceParser()
        parser.feed(page)
        parser.close()
        self.assertEqual(parser.errors, [])
        self.assertEqual(parser.stack, [])

        m = re.search(r"<script>([\s\S]*?)</script>", page)
        self.assertIsNotNone(m)
        node = shutil.which("node") or "/Users/a1-6/.local/node24/bin/node"
        if os.path.isfile(node) and os.access(node, os.X_OK):
            proc = subprocess.run([node, "--check", "-"], input=m.group(1), text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
