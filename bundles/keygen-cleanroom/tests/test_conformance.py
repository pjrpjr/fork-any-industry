"""Zero-dependency standalone conformance suite (runs under `python3 -I -m unittest`)."""

from __future__ import annotations

import base64
import csv
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import migrator  # noqa: E402
import server  # noqa: E402


def _synth_value(schema: dict[str, Any] | None, depth: int = 0) -> Any:
    if not schema or depth > 4:
        return "sample"
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    if "default" in schema:
        return schema["default"]
    raw_t = schema.get("type", "string")
    if isinstance(raw_t, list):
        non_null = [t for t in raw_t if t != "null"]
        raw_t = non_null[0] if non_null else "string"
    if raw_t == "object":
        props = schema.get("properties") or {}
        req = schema.get("required") or []
        out: dict[str, Any] = {}
        keys = list(dict.fromkeys(list(req) + list(props.keys())[:4]))
        for k in keys:
            out[k] = _synth_value(props.get(k), depth + 1)
        return out
    if raw_t == "array":
        min_items = int(schema.get("minItems", 1) or 1)
        return [_synth_value(schema.get("items"), depth + 1) for _ in range(min_items)]
    if raw_t == "integer":
        return int(schema.get("minimum", 1) or 1)
    if raw_t == "number":
        return float(schema.get("minimum", 1.0) or 1.0)
    if raw_t == "boolean":
        return True
    fmt = schema.get("format", "")
    if fmt == "email":
        return "cleanroom@example.com"
    if fmt == "uuid":
        return "12345678-1234-5678-1234-567812345678"
    if fmt == "date-time":
        return "2026-12-04T00:00:00Z"
    if fmt in ("uri", "url"):
        return "https://example.com/hook"
    min_len = int(schema.get("minLength", 3) or 3)
    return "x" * max(min_len, 4)


def _auth_headers(contract: dict[str, Any], api_key: str) -> dict[str, str]:
    hdrs: dict[str, str] = {"Content-Type": "application/json"}
    schemes = [s for s in (contract.get("auth_schemes") or []) if s.get("scheme_type") != "none"]
    if not schemes:
        return hdrs
    s = schemes[0]
    stype = s.get("scheme_type")
    if stype in ("bearer", "oauth2"):
        hdrs["Authorization"] = f"Bearer {api_key}"
    elif stype == "basic":
        tok = base64.b64encode(f"api:{api_key}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    elif stype == "apiKey" and s.get("location") == "header":
        hdrs[s.get("param_name", "X-API-Key")] = api_key
    return hdrs


class CleanRoomBundleConformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.contract = json.loads((ROOT_DIR / "contract.json").read_text(encoding="utf-8"))
        self.api_key = "test-cleanroom-key"
        self.db_path = self.tmp_path / "test.db"
        self.srv, self.db = server.create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            api_key=self.api_key,
            rate_limit_rpm=6000,
            rate_limit_burst=1000,
        )
        self.port = self.srv.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.db.close()
        self.tmp.cleanup()

    def _http(
        self,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"{self.base_url}{path}", data=raw, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    def test_01_health_and_openapi(self) -> None:
        st, _, raw = self._http("GET", "/healthz")
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["spec_id"], self.contract["spec_id"])

        st_doc, _, raw_doc = self._http("GET", "/openapi.json")
        self.assertEqual(st_doc, 200)
        doc = json.loads(raw_doc.decode("utf-8"))
        self.assertEqual(doc["x-spec-id"], self.contract["spec_id"])

    def test_02_fail_closed_auth_and_rate_limit(self) -> None:
        protected = [op for op in self.contract.get("operations", []) if op.get("requires_auth") and op.get("kind") != "health"]
        schemes = [s for s in (self.contract.get("auth_schemes") or []) if s.get("scheme_type") != "none"]
        if schemes and protected:
            op = protected[0]
            path = op["path_template"]
            for pp in op.get("path_params") or []:
                path = path.replace("{" + pp["name"] + "}", "demo-id")
            st, _, _ = self._http(op["method"], path)
            self.assertEqual(st, 401)

        # Rate limiter burst enforcement on isolated server instance
        rl_db = self.tmp_path / "rl.db"
        rl_srv, rl_db_obj = server.create_server(
            host="127.0.0.1",
            port=0,
            db_path=rl_db,
            api_key=self.api_key,
            rate_limit_rpm=60,
            rate_limit_burst=2,
        )
        rl_thread = threading.Thread(target=rl_srv.serve_forever, daemon=True)
        rl_thread.start()
        try:
            rl_url = f"http://127.0.0.1:{rl_srv.server_address[1]}"
            hdrs = _auth_headers(self.contract, self.api_key)
            target_op = (self.contract.get("operations") or [None])[0]
            if target_op is not None:
                p = target_op["path_template"]
                for pp in target_op.get("path_params") or []:
                    p = p.replace("{" + pp["name"] + "}", "demo-1")
                statuses: list[int] = []
                for _ in range(4):
                    req = urllib.request.Request(f"{rl_url}{p}", method=target_op["method"], headers=hdrs)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            statuses.append(resp.status)
                    except urllib.error.HTTPError as exc:
                        statuses.append(exc.code)
                self.assertIn(429, statuses)
        finally:
            rl_srv.shutdown()
            rl_srv.server_close()
            rl_db_obj.close()

    def test_03_migrator_json_csv_roundtrip_and_formula_guard(self) -> None:
        # Seed records directly via SQLite to test migrator cleanly across all spec types
        first_entity = next(iter(self.contract.get("entities") or {"item": {}}))
        sample_rec = {
            "id": "rec_001",
            "name": "=CMD|' /C calc'!A0",
            "plus": "+1+1",
            "nested": {"count": 42, "ratio": 3.5, "active": True, "tags": ["a", "b"]},
        }
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                VALUES (?, ?, NULL, NULL, 'active', 1, ?, ?, '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')
                """,
                (
                    first_entity,
                    "rec_001",
                    server.compute_etag(1, sample_rec),
                    server.canonical_json_bytes(sample_rec).decode("utf-8"),
                ),
            )

        digest_orig = migrator.canonical_db_digest(self.db_path)

        json_out = self.tmp_path / "export.json"
        migrator.export_json(self.db_path, json_out, ROOT_DIR / "contract.json")
        db_json = self.tmp_path / "reimport_json.db"
        dry = migrator.import_json(db_json, json_out, ROOT_DIR / "contract.json", dry_run=True)
        self.assertTrue(dry["dry_run"])
        migrator.import_json(db_json, json_out, ROOT_DIR / "contract.json")
        self.assertEqual(migrator.canonical_db_digest(db_json), digest_orig)

        csv_dir = self.tmp_path / "csv_export"
        migrator.export_csv(self.db_path, csv_dir, ROOT_DIR / "contract.json")
        with (csv_dir / f"{first_entity}.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["name"].startswith("'="))
        self.assertTrue(rows[0]["plus"].startswith("'+"))

        db_csv = self.tmp_path / "reimport_csv.db"
        migrator.import_csv(db_csv, csv_dir, ROOT_DIR / "contract.json")
        self.assertEqual(migrator.canonical_db_digest(db_csv), digest_orig)


if __name__ == "__main__":
    unittest.main()
