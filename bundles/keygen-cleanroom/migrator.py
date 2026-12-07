#!/usr/bin/env python3
"""Zero-dependency Bidirectional JSON & CSV Data Migrator.

Features:
- Topological parent-before-child entity ordering derived from `contract.json`.
- Dot-flattened nested CSV columns + JSON complex cell & exact type preservation.
- CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\\t`, `\\r`) with
  lossless round-trip unescaping on import.
- Idempotent upsert, `--dry-run`, and `canonical_db_digest(db_path)`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
from collections import deque
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = ROOT_DIR / "contract.json"
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
_DOT_ESCAPE = "%2E"


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_etag(version: int, data_obj: Any) -> str:
    digest = hashlib.sha256(_canonical_bytes(data_obj)).hexdigest()[:12]
    return f'W/"v{version}-{digest}"'


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS resources (
            entity_name TEXT NOT NULL,
            id TEXT NOT NULL,
            parent_entity TEXT,
            parent_id TEXT,
            status TEXT,
            version INTEGER NOT NULL DEFAULT 1,
            etag TEXT NOT NULL,
            data_json TEXT NOT NULL,
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(entity_name, id)
        );
        CREATE INDEX IF NOT EXISTS idx_resources_entity_seq ON resources(entity_name, seq);
        CREATE INDEX IF NOT EXISTS idx_resources_parent ON resources(parent_entity, parent_id, entity_name);
        """
    )


def topological_entity_order(contract: dict[str, Any]) -> list[str]:
    """Compute deterministic Kahn topological order (parents before children)."""
    entities: dict[str, dict[str, Any]] = dict(contract.get("entities") or {})
    names = sorted(entities.keys())
    in_deg: dict[str, int] = {n: 0 for n in names}
    children: dict[str, list[str]] = {n: [] for n in names}

    for n in names:
        parent = entities[n].get("parent_entity")
        if parent and parent in entities and parent != n:
            children[parent].append(n)
            in_deg[n] += 1

    queue: deque[str] = deque(sorted(n for n in names if in_deg[n] == 0))
    order: list[str] = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for ch in sorted(children[cur]):
            in_deg[ch] -= 1
            if in_deg[ch] == 0:
                queue.append(ch)

    # Break any cycles deterministically
    for n in names:
        if n not in order:
            order.append(n)
    return order


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula-injection triggers losslessly."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    if not value:
        return value
    if value[0] in _FORMULA_TRIGGERS:
        return "'" + value
    if value[0] == "'" and len(value) > 1 and (value[1] in _FORMULA_TRIGGERS or value[1] == "'"):
        return "'" + value
    return value


def unsanitize_csv_cell(raw: str) -> str:
    """Reverse `sanitize_csv_cell` losslessly on import."""
    if len(raw) > 1 and raw[0] == "'" and (raw[1] in _FORMULA_TRIGGERS or raw[1] == "'"):
        return raw[1:]
    return raw


def _flatten_dict(obj: dict[str, Any], prefix: str = "") -> tuple[dict[str, str], dict[str, str]]:
    """Flatten nested dict into dot-separated strings + original JSON type tags."""
    flat: dict[str, str] = {}
    types: dict[str, str] = {}
    for k, v in sorted(obj.items(), key=lambda kv: str(kv[0])):
        safe_key = str(k).replace("%", "%25").replace(".", _DOT_ESCAPE)
        col = f"{prefix}.{safe_key}" if prefix else safe_key
        if isinstance(v, dict) and v:
            sub_flat, sub_types = _flatten_dict(v, col)
            flat.update(sub_flat)
            types.update(sub_types)
        elif isinstance(v, bool):
            flat[col] = "true" if v else "false"
            types[col] = "bool"
        elif isinstance(v, int):
            flat[col] = sanitize_csv_cell(str(v))
            types[col] = "int"
        elif isinstance(v, float):
            flat[col] = sanitize_csv_cell(repr(v))
            types[col] = "float"
        elif v is None:
            flat[col] = ""
            types[col] = "null"
        elif isinstance(v, (list, dict)):
            flat[col] = sanitize_csv_cell(json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
            types[col] = "json"
        else:
            flat[col] = sanitize_csv_cell(str(v))
            types[col] = "str"
    return flat, types


def _unflatten_row(flat_cols: dict[str, str], type_map: dict[str, str]) -> dict[str, Any]:
    root: dict[str, Any] = {}
    ordered_keys = list(dict.fromkeys(list(flat_cols.keys()) + list(type_map.keys())))
    for col_key in ordered_keys:
        raw_cell = flat_cols.get(col_key, "")
        if col_key not in type_map and raw_cell == "":
            continue
        t = type_map.get(col_key, "str")
        cell = unsanitize_csv_cell(raw_cell)
        val: Any
        if t == "null":
            val = None
        elif t == "bool":
            val = cell.lower() in ("true", "1")
        elif t == "int":
            val = int(cell)
        elif t == "float":
            val = float(cell)
        elif t == "json":
            val = json.loads(cell)
        else:
            val = cell

        parts = [p.replace(_DOT_ESCAPE, ".").replace("%25", "%") for p in col_key.split(".")]
        cur = root
        for part in parts[:-1]:
            if part not in cur or not isinstance(cur[part], dict):
                cur[part] = {}
            cur = cur[part]
        cur[parts[-1]] = val
    return root


def canonical_db_digest(db_path: str | Path) -> str:
    """Compute canonical SHA-256 digest of all logical resource records in SQLite."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        _ensure_tables(conn)
        rows = conn.execute(
            """
            SELECT entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at
            FROM resources
            ORDER BY entity_name ASC, id ASC
            """
        ).fetchall()
        normalized: list[dict[str, Any]] = []
        for r in rows:
            normalized.append(
                {
                    "entity_name": r["entity_name"],
                    "id": r["id"],
                    "parent_entity": r["parent_entity"],
                    "parent_id": r["parent_id"],
                    "status": r["status"],
                    "version": int(r["version"]),
                    "etag": r["etag"],
                    "data": json.loads(r["data_json"]),
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                }
            )
        return hashlib.sha256(_canonical_bytes(normalized)).hexdigest()
    finally:
        conn.close()


def _load_contract(contract_path: Path | None) -> dict[str, Any]:
    cpath = contract_path or CONTRACT_PATH
    if cpath.exists():
        return json.loads(cpath.read_text(encoding="utf-8"))
    return {"spec_id": "unknown", "entities": {}}


def _ordered_entities_for_db(conn: sqlite3.Connection, contract: dict[str, Any]) -> list[str]:
    base_order = topological_entity_order(contract)
    db_entities = [
        r[0] for r in conn.execute("SELECT DISTINCT entity_name FROM resources ORDER BY entity_name ASC").fetchall()
    ]
    for ename in db_entities:
        if ename not in base_order:
            base_order.append(ename)
    return base_order


def export_json(db_path: Path, out_file: Path, contract_path: Path | None = None) -> dict[str, Any]:
    contract = _load_contract(contract_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        _ensure_tables(conn)
        order = _ordered_entities_for_db(conn, contract)
        entities_payload: dict[str, list[dict[str, Any]]] = {}
        total_records = 0
        for ename in order:
            rows = conn.execute(
                "SELECT * FROM resources WHERE entity_name = ? ORDER BY seq ASC, id ASC",
                (ename,),
            ).fetchall()
            recs: list[dict[str, Any]] = []
            for r in rows:
                recs.append(
                    {
                        "id": r["id"],
                        "parent_entity": r["parent_entity"],
                        "parent_id": r["parent_id"],
                        "status": r["status"],
                        "version": int(r["version"]),
                        "etag": r["etag"],
                        "data": json.loads(r["data_json"]),
                        "created_at": r["created_at"],
                        "updated_at": r["updated_at"],
                    }
                )
            entities_payload[ename] = recs
            total_records += len(recs)
    finally:
        conn.close()

    bundle = {
        "format": "cleanroom-migration-v1",
        "spec_id": contract.get("spec_id", "unknown"),
        "topological_order": order,
        "total_records": total_records,
        "entities": entities_payload,
    }
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    return {"format": "json", "out_file": str(out_file), "records_exported": total_records, "topological_order": order}


def import_json(
    db_path: Path,
    in_file: Path,
    contract_path: Path | None = None,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    contract = _load_contract(contract_path)
    bundle = json.loads(in_file.read_text(encoding="utf-8"))
    entities_data: dict[str, list[dict[str, Any]]] = bundle.get("entities") or {}
    order = list(bundle.get("topological_order") or topological_entity_order(contract))
    for k in sorted(entities_data.keys()):
        if k not in order:
            order.append(k)

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        _ensure_tables(conn)
        conn.execute("BEGIN IMMEDIATE")
        imported = 0
        for ename in order:
            for rec in entities_data.get(ename) or []:
                rid = str(rec["id"])
                data_obj = rec["data"]
                ver = int(rec.get("version", 1))
                etag = rec.get("etag") or _compute_etag(ver, data_obj)
                conn.execute(
                    """
                    INSERT INTO resources(
                        entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(entity_name, id) DO UPDATE SET
                        parent_entity = excluded.parent_entity,
                        parent_id = excluded.parent_id,
                        status = excluded.status,
                        version = excluded.version,
                        etag = excluded.etag,
                        data_json = excluded.data_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        ename,
                        rid,
                        rec.get("parent_entity"),
                        rec.get("parent_id"),
                        rec.get("status"),
                        ver,
                        etag,
                        _canonical_bytes(data_obj).decode("utf-8"),
                        rec.get("created_at", ""),
                        rec.get("updated_at", ""),
                    ),
                )
                imported += 1
        if dry_run:
            conn.execute("ROLLBACK")
        else:
            conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    return {
        "format": "json",
        "dry_run": dry_run,
        "records_imported": imported,
        "topological_order": order,
        "db_digest": canonical_db_digest(db_path),
    }


def export_csv(db_path: Path, out_dir: Path, contract_path: Path | None = None) -> dict[str, Any]:
    contract = _load_contract(contract_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        _ensure_tables(conn)
        order = _ordered_entities_for_db(conn, contract)
        exported_files: list[str] = []
        total_records = 0

        for ename in order:
            rows = conn.execute(
                "SELECT * FROM resources WHERE entity_name = ? ORDER BY seq ASC, id ASC",
                (ename,),
            ).fetchall()
            flat_records: list[tuple[sqlite3.Row, dict[str, str], dict[str, str]]] = []
            dynamic_cols: list[str] = []
            seen_cols: set[str] = set()
            for r in rows:
                data_obj = json.loads(r["data_json"])
                flat_map, type_map = _flatten_dict(data_obj)
                for col in flat_map:
                    if col not in seen_cols:
                        seen_cols.add(col)
                        dynamic_cols.append(col)
                flat_records.append((r, flat_map, type_map))

            dynamic_cols.sort()
            sys_cols = [
                "__id",
                "__parent_entity",
                "__parent_id",
                "__status",
                "__version",
                "__etag",
                "__created_at",
                "__updated_at",
                "__raw_types",
            ]
            csv_path = out_dir / f"{ename}.csv"
            with csv_path.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=sys_cols + dynamic_cols)
                writer.writeheader()
                for r, flat_map, type_map in flat_records:
                    row_out: dict[str, Any] = {
                        "__id": sanitize_csv_cell(r["id"]),
                        "__parent_entity": sanitize_csv_cell(r["parent_entity"] or ""),
                        "__parent_id": sanitize_csv_cell(r["parent_id"] or ""),
                        "__status": sanitize_csv_cell(r["status"] or "") if r["status"] is not None else "",
                        "__version": sanitize_csv_cell(str(r["version"])),
                        "__etag": sanitize_csv_cell(r["etag"]),
                        "__created_at": sanitize_csv_cell(r["created_at"]),
                        "__updated_at": sanitize_csv_cell(r["updated_at"]),
                        "__raw_types": json.dumps(type_map, sort_keys=True, separators=(",", ":")),
                    }
                    for dc in dynamic_cols:
                        row_out[dc] = flat_map.get(dc, "")
                    writer.writerow(row_out)
            exported_files.append(csv_path.name)
            total_records += len(flat_records)

        manifest = {
            "format": "cleanroom-csv-v1",
            "spec_id": contract.get("spec_id", "unknown"),
            "topological_order": order,
            "files": exported_files,
            "total_records": total_records,
        }
        (out_dir / "_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    finally:
        conn.close()

    return {
        "format": "csv",
        "out_dir": str(out_dir),
        "files": exported_files,
        "records_exported": total_records,
        "topological_order": order,
    }


def import_csv(
    db_path: Path,
    in_dir: Path,
    contract_path: Path | None = None,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    contract = _load_contract(contract_path)
    manifest_path = in_dir / "_manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        order = list(manifest.get("topological_order") or topological_entity_order(contract))
    else:
        order = topological_entity_order(contract)
    for csv_f in sorted(in_dir.glob("*.csv")):
        if csv_f.stem not in order:
            order.append(csv_f.stem)

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        _ensure_tables(conn)
        conn.execute("BEGIN IMMEDIATE")
        imported = 0
        _sys_cols = {
            "__id",
            "__parent_entity",
            "__parent_id",
            "__status",
            "__version",
            "__etag",
            "__created_at",
            "__updated_at",
            "__raw_types",
        }
        for ename in order:
            csv_path = in_dir / f"{ename}.csv"
            if not csv_path.exists():
                continue
            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    rid = unsanitize_csv_cell(row["__id"])
                    p_ent_raw = unsanitize_csv_cell(row.get("__parent_entity") or "")
                    p_id_raw = unsanitize_csv_cell(row.get("__parent_id") or "")
                    status_raw = row.get("__status")
                    status_val = unsanitize_csv_cell(status_raw) if status_raw not in (None, "") else None
                    ver = int(unsanitize_csv_cell(row.get("__version") or "1"))
                    type_map = json.loads(row["__raw_types"]) if row.get("__raw_types") else {}
                    dyn = {k: v for k, v in row.items() if k not in _sys_cols}
                    data_obj = _unflatten_row(dyn, type_map)
                    raw_etag = unsanitize_csv_cell(row.get("__etag") or "")
                    etag = raw_etag or _compute_etag(ver, data_obj)

                    conn.execute(
                        """
                        INSERT INTO resources(
                            entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(entity_name, id) DO UPDATE SET
                            parent_entity = excluded.parent_entity,
                            parent_id = excluded.parent_id,
                            status = excluded.status,
                            version = excluded.version,
                            etag = excluded.etag,
                            data_json = excluded.data_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ename,
                            rid,
                            p_ent_raw or None,
                            p_id_raw or None,
                            status_val,
                            ver,
                            etag,
                            _canonical_bytes(data_obj).decode("utf-8"),
                            unsanitize_csv_cell(row.get("__created_at") or ""),
                            unsanitize_csv_cell(row.get("__updated_at") or ""),
                        ),
                    )
                    imported += 1
        if dry_run:
            conn.execute("ROLLBACK")
        else:
            conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    return {
        "format": "csv",
        "dry_run": dry_run,
        "records_imported": imported,
        "topological_order": order,
        "db_digest": canonical_db_digest(db_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Clean-room bidirectional JSON/CSV migrator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_exp = sub.add_parser("export")
    p_exp.add_argument("--db", required=True)
    p_exp.add_argument("--format", choices=["json", "csv"], required=True)
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--contract", default=str(CONTRACT_PATH))

    p_imp = sub.add_parser("import")
    p_imp.add_argument("--db", required=True)
    p_imp.add_argument("--format", choices=["json", "csv"], required=True)
    p_imp.add_argument("--in", dest="in_path", required=True)
    p_imp.add_argument("--dry-run", action="store_true")
    p_imp.add_argument("--contract", default=str(CONTRACT_PATH))

    p_dig = sub.add_parser("digest")
    p_dig.add_argument("--db", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "export":
        if args.format == "json":
            res = export_json(Path(args.db), Path(args.out), Path(args.contract))
        else:
            res = export_csv(Path(args.db), Path(args.out), Path(args.contract))
        print(json.dumps(res, indent=2))
    elif args.cmd == "import":
        if args.format == "json":
            res = import_json(Path(args.db), Path(args.in_path), Path(args.contract), dry_run=args.dry_run)
        else:
            res = import_csv(Path(args.db), Path(args.in_path), Path(args.contract), dry_run=args.dry_run)
        print(json.dumps(res, indent=2))
    elif args.cmd == "digest":
        print(json.dumps({"db": args.db, "canonical_sha256": canonical_db_digest(args.db)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
