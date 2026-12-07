#!/usr/bin/env python3
"""Zero-dependency Clean-Room EFSM Protocol Runtime Server.

Driven exclusively by `contract.json` using Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import decimal
import hashlib
import hmac
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import signal
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = ROOT_DIR / "contract.json"

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_UNSET = object()


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_json_nan(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is forbidden")


def strict_json_loads(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_json_nan)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha256(data).hexdigest()


def compute_etag(version: int, data_obj: Any) -> str:
    digest = hashlib.sha256(canonical_json_bytes(data_obj)).hexdigest()[:12]
    return f'"v{version}-{digest}"'


def _etag_matches(if_match_header: str, current_etag: str) -> bool:
    """Strict RFC 9110 strong ETag comparison (rejects weak `W/` tags)."""
    raw = if_match_header.strip()
    if raw == "*":
        return True
    if current_etag.startswith("W/"):
        return False
    for candidate in raw.split(","):
        cand = candidate.strip()
        if cand.startswith("W/"):
            continue
        if cand == current_etag:
            return True
    return False


_B64_CURSOR_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def encode_cursor(payload: dict[str, Any], secret_key: bytes = b"cleanroom-cursor") -> str:
    body_b = canonical_json_bytes(payload)
    body_tok = base64.urlsafe_b64encode(body_b).decode("ascii").rstrip("=")
    mac = hmac.new(secret_key, body_tok.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    return f"{body_tok}.{mac}"


def decode_cursor(token: str, secret_key: bytes = b"cleanroom-cursor") -> dict[str, Any] | None:
    if not token or not isinstance(token, str) or "." not in token:
        return None
    body_tok, sig = token.rsplit(".", 1)
    if not _B64_CURSOR_RE.fullmatch(body_tok):
        return None
    expected_sig = hmac.new(secret_key, body_tok.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padded = body_tok + "=" * ((4 - len(body_tok) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = strict_json_loads(decoded.decode("utf-8"))
        if isinstance(obj, dict) and type(obj.get("seq")) is int and obj.get("seq") >= 0:
            return obj
    except Exception:
        return None
    return None


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(_EMAIL_RE.match(value))
    if fmt in ("uuid", "uuid4"):
        return bool(_UUID_RE.match(value))
    if fmt == "date":
        if not _DATE_RE.match(value):
            return False
        try:
            dt.datetime.strptime(value, "%Y-%m-%d")
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        if "T" not in value and "t" not in value and " " not in value:
            return False
        try:
            norm = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
            dt.datetime.fromisoformat(norm)
            return True
        except ValueError:
            return False
    if fmt in ("uri", "url"):
        parsed = urllib.parse.urlparse(value)
        return bool(parsed.scheme and (parsed.netloc or parsed.path) and not any(c.isspace() for c in value))
    if fmt == "ipv4":
        try:
            ipaddress.IPv4Address(value)
            return True
        except ValueError:
            return False
    if fmt == "ipv6":
        try:
            ipaddress.IPv6Address(value)
            return True
        except ValueError:
            return False
    return True


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return _is_int(value)
    if expected_type == "number":
        return _is_number(value)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "null":
        return value is None
    return True


def _resolve_local_ref(schema: dict[str, Any], root_schema: dict[str, Any]) -> dict[str, Any]:
    ref = schema.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    parts = ref[2:].split("/")
    cur: Any = root_schema
    for part in parts:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return schema
    if isinstance(cur, dict):
        merged = dict(cur)
        for k, v in schema.items():
            if k != "$ref":
                merged[k] = v
        return merged
    return schema


def validate_json_schema(
    value: Any,
    schema: dict[str, Any] | None,
    path: str = "$",
    root_schema: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Pure-stdlib recursive validator supporting OpenAPI 3.0 / 3.1 / JSON Schema."""
    if not schema or not isinstance(schema, dict):
        return []
    if root_schema is None:
        root_schema = schema

    schema = _resolve_local_ref(schema, root_schema)
    errors: list[dict[str, str]] = []

    if value is None and schema.get("nullable") is True:
        return []

    if "allOf" in schema and isinstance(schema["allOf"], list):
        for sub in schema["allOf"]:
            errors.extend(validate_json_schema(value, sub, path, root_schema))

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        sub_list = schema["anyOf"]
        if not any(len(validate_json_schema(value, sub, path, root_schema)) == 0 for sub in sub_list):
            errors.append({"path": path, "code": "ANY_OF_MISMATCH", "message": f"{path} failed anyOf constraint"})
            return errors

    if "oneOf" in schema and isinstance(schema["oneOf"], list):
        sub_list = schema["oneOf"]
        matches = sum(1 for sub in sub_list if len(validate_json_schema(value, sub, path, root_schema)) == 0)
        if matches != 1:
            errors.append(
                {
                    "path": path,
                    "code": "ONE_OF_MISMATCH",
                    "message": f"{path} matched {matches} branches of oneOf (expected exactly 1)",
                }
            )
            return errors

    if "not" in schema and isinstance(schema["not"], dict):
        if len(validate_json_schema(value, schema["not"], path, root_schema)) == 0:
            errors.append({"path": path, "code": "NOT_MATCHED", "message": f"{path} must not match negated schema"})
            return errors

    raw_type = schema.get("type")
    if raw_type is not None:
        allowed_types = [raw_type] if isinstance(raw_type, str) else list(raw_type)
        if schema.get("nullable") is True and "null" not in allowed_types:
            allowed_types.append("null")
        if not any(_matches_type(value, t) for t in allowed_types):
            errors.append(
                {
                    "path": path,
                    "code": "INVALID_TYPE",
                    "message": f"{path} expected type {allowed_types}, got {type(value).__name__}",
                }
            )
            return errors

    if "const" in schema and not _json_equal(value, schema["const"]):
        errors.append({"path": path, "code": "CONST_MISMATCH", "message": f"{path} must equal {schema['const']!r}"})

    if "enum" in schema and isinstance(schema["enum"], list):
        if not any(_json_equal(value, item) for item in schema["enum"]):
            errors.append(
                {
                    "path": path,
                    "code": "ENUM_MISMATCH",
                    "message": f"{path} value {value!r} not in allowed enum {schema['enum']!r}",
                }
            )

    if isinstance(value, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append({"path": path, "code": "MIN_LENGTH", "message": f"{path} length < {min_len}"})
        if isinstance(max_len, int) and len(value) > max_len:
            errors.append({"path": path, "code": "MAX_LENGTH", "message": f"{path} length > {max_len}"})
        pat = schema.get("pattern")
        if isinstance(pat, str):
            try:
                if not re.search(pat, value):
                    errors.append({"path": path, "code": "PATTERN_MISMATCH", "message": f"{path} failed pattern {pat}"})
            except re.error:
                pass
        fmt = schema.get("format")
        if isinstance(fmt, str) and not _check_format(value, fmt):
            errors.append({"path": path, "code": "FORMAT_MISMATCH", "message": f"{path} invalid format '{fmt}'"})

    if _is_number(value):
        num = float(value)
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        excl_min = schema.get("exclusiveMinimum")
        excl_max = schema.get("exclusiveMaximum")
        if _is_number(minimum):
            if excl_min is True and num <= float(minimum):
                errors.append({"path": path, "code": "MINIMUM", "message": f"{path} must be > {minimum}"})
            elif excl_min is not True and num < float(minimum):
                errors.append({"path": path, "code": "MINIMUM", "message": f"{path} must be >= {minimum}"})
        if _is_number(excl_min) and not isinstance(excl_min, bool) and num <= float(excl_min):
            errors.append({"path": path, "code": "EXCLUSIVE_MINIMUM", "message": f"{path} must be > {excl_min}"})
        if _is_number(maximum):
            if excl_max is True and num >= float(maximum):
                errors.append({"path": path, "code": "MAXIMUM", "message": f"{path} must be < {maximum}"})
            elif excl_max is not True and num > float(maximum):
                errors.append({"path": path, "code": "MAXIMUM", "message": f"{path} must be <= {maximum}"})
        if _is_number(excl_max) and not isinstance(excl_max, bool) and num >= float(excl_max):
            errors.append({"path": path, "code": "EXCLUSIVE_MAXIMUM", "message": f"{path} must be < {excl_max}"})

    if isinstance(value, list):
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        if isinstance(min_items, int) and len(value) < min_items:
            errors.append({"path": path, "code": "MIN_ITEMS", "message": f"{path} has fewer than {min_items} items"})
        if isinstance(max_items, int) and len(value) > max_items:
            errors.append({"path": path, "code": "MAX_ITEMS", "message": f"{path} has more than {max_items} items"})
        if schema.get("uniqueItems") is True:
            seen_items: set[bytes] = set()
            for idx, elem in enumerate(value):
                ck = canonical_json_bytes(elem)
                if ck in seen_items:
                    errors.append({"path": f"{path}[{idx}]", "code": "UNIQUE_ITEMS", "message": "Duplicate item in array"})
                    break
                seen_items.add(ck)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, elem in enumerate(value):
                errors.extend(validate_json_schema(elem, item_schema, f"{path}[{idx}]", root_schema))

    if isinstance(value, dict):
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    errors.append(
                        {
                            "path": f"{path}.{req_key}",
                            "code": "REQUIRED_FIELD",
                            "message": f"Missing required field '{req_key}'",
                        }
                    )
        min_props = schema.get("minProperties")
        max_props = schema.get("maxProperties")
        if isinstance(min_props, int) and len(value) < min_props:
            errors.append({"path": path, "code": "MIN_PROPERTIES", "message": f"{path} properties < {min_props}"})
        if isinstance(max_props, int) and len(value) > max_props:
            errors.append({"path": path, "code": "MAX_PROPERTIES", "message": f"{path} properties > {max_props}"})

        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        add_props = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                errors.extend(validate_json_schema(v, props[k], f"{path}.{k}", root_schema))
            elif add_props is False:
                errors.append(
                    {
                        "path": f"{path}.{k}",
                        "code": "ADDITIONAL_PROPERTY",
                        "message": f"Unknown property '{k}' is not allowed",
                    }
                )
            elif isinstance(add_props, dict):
                errors.extend(validate_json_schema(v, add_props, f"{path}.{k}", root_schema))

    return errors


def coerce_param_value(raw_values: list[str], schema_def: dict[str, Any] | None) -> tuple[bool, Any, str]:
    """Coerce and validate a path or query parameter string against `schema_def`."""
    schema = schema_def or {"type": "string"}
    # Handle OpenAPI 3.1 anyOf / oneOf query param unions (e.g. string | array | null)
    for union_key in ("anyOf", "oneOf"):
        if union_key in schema and "type" not in schema and isinstance(schema[union_key], list):
            branches = schema[union_key]
            # Try array branch first when multiple values given, else scalar branches first
            ordered_branches = (
                [b for b in branches if b.get("type") == "array"] + [b for b in branches if b.get("type") != "array"]
                if len(raw_values) > 1
                else [b for b in branches if b.get("type") != "array"] + [b for b in branches if b.get("type") == "array"]
            )
            for branch in ordered_branches:
                ok, val, _err = coerce_param_value(raw_values, branch)
                if ok:
                    return True, val, ""
            return False, None, f"Parameter failed {union_key} validation"

    raw_type = schema.get("type", "string")
    types = [raw_type] if isinstance(raw_type, str) else list(raw_type)
    nullable = schema.get("nullable") is True or "null" in types
    non_null_types = [t for t in types if t != "null"] or ["string"]
    primary_type = non_null_types[0]

    if primary_type == "object":
        return True, raw_values[-1], ""

    if primary_type == "array":
        items_raw: list[str] = []
        for entry in raw_values:
            if "," in entry:
                items_raw.extend([p for p in entry.split(",") if p != ""])
            elif entry != "":
                items_raw.append(entry)
        item_schema = schema.get("items") if isinstance(schema.get("items"), dict) else {"type": "string"}
        coerced_list: list[Any] = []
        for item_str in items_raw:
            ok, item_val, err = coerce_param_value([item_str], item_schema)
            if not ok:
                return False, None, err
            coerced_list.append(item_val)
        errs = validate_json_schema(coerced_list, schema, "$param")
        if errs:
            return False, None, errs[0]["message"]
        return True, coerced_list, ""

    val_str = raw_values[-1]
    if nullable and val_str in ("null", ""):
        return True, None, ""

    coerced: Any = val_str
    if primary_type == "integer":
        if not re.fullmatch(r"[+-]?\d+", val_str):
            return False, None, f"Expected integer, got {val_str!r}"
        coerced = int(val_str)
    elif primary_type == "number":
        try:
            coerced = float(val_str)
            if not math.isfinite(coerced):
                return False, None, f"Non-finite number {val_str!r}"
        except ValueError:
            return False, None, f"Expected number, got {val_str!r}"
    elif primary_type == "boolean":
        low = val_str.lower()
        if low in ("true", "1"):
            coerced = True
        elif low in ("false", "0"):
            coerced = False
        else:
            return False, None, f"Expected boolean, got {val_str!r}"

    errs = validate_json_schema(coerced, schema, "$param")
    if errs:
        return False, None, errs[0]["message"]
    return True, coerced, ""


class TokenBucketLimiter:
    """Thread-safe token bucket rate limiter."""

    def __init__(self, rpm: int, burst: int) -> None:
        self.rpm = max(1, int(rpm))
        self.burst = max(1, int(burst))
        self.refill_per_sec = self.rpm / 60.0
        self.tokens = float(self.burst)
        self.last_ts = time.monotonic()
        self._lock = threading.Lock()

    def consume(self) -> tuple[bool, int, int, int]:
        """Attempt to take 1 token; return `(allowed, limit, remaining, retry_after_sec)`."""
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self.last_ts)
            self.last_ts = now
            self.tokens = min(float(self.burst), self.tokens + elapsed * self.refill_per_sec)
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True, self.burst, int(self.tokens), 0
            deficit = 1.0 - self.tokens
            retry_after = max(1, math.ceil(deficit / self.refill_per_sec))
            return False, self.burst, 0, retry_after


class CleanRoomDatabase:
    """SQLite WAL state store with atomic transaction and idempotency support."""

    def __init__(self, db_path: Path, bootstrap_api_key: str) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None, timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA busy_timeout=5000;")
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()
            self.register_api_key(bootstrap_api_key, label="bootstrap")

    def _init_schema(self) -> None:
        self.conn.executescript(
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

            CREATE TABLE IF NOT EXISTS api_keys (
                key_hash TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                scopes TEXT NOT NULL DEFAULT '*',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS idempotency_records (
                idempotency_key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                body_hash TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                headers_json TEXT NOT NULL,
                response_body BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (idempotency_key, method, path)
            );

            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                id TEXT PRIMARY KEY,
                endpoint_id TEXT,
                app_id TEXT,
                event_type TEXT NOT NULL,
                target_url TEXT,
                payload_json TEXT NOT NULL,
                signature_header TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                next_retry_at TEXT,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

    def register_api_key(self, raw_key: str, label: str = "runtime") -> str:
        key_hash = sha256_hex(raw_key)
        with self.lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO api_keys(key_hash, label, scopes, created_at) VALUES (?, ?, '*', ?)",
                (key_hash, label, utc_now_iso()),
            )
        return key_hash

    def verify_api_key(self, raw_key: str) -> bool:
        if not raw_key:
            return False
        candidate_hash = sha256_hex(raw_key)
        with self.lock:
            row = self.conn.execute("SELECT key_hash FROM api_keys WHERE key_hash = ?", (candidate_hash,)).fetchone()
            if row is None:
                return False
            return hmac.compare_digest(row["key_hash"], candidate_hash)

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                self.conn.commit()
            except sqlite3.Error:
                pass
            self.conn.close()


def _singular_variants(name: str) -> set[str]:
    low = name.strip().lower().replace("-", "_")
    out = {low}
    if low.endswith("ies") and len(low) > 3:
        out.add(low[:-3] + "y")
    if low.endswith("ses") and len(low) > 3:
        out.add(low[:-2])
    if low.endswith("s") and len(low) > 1:
        out.add(low[:-1])
    else:
        out.add(low + "s")
    if low == "app":
        out.update({"apps", "application", "applications"})
    if low in ("application", "applications"):
        out.update({"app", "apps"})
    if low in ("auth", "authentication", "token", "tokens"):
        out.update({"token", "tokens"})
    return out


class CleanRoomRuntime:
    """Data-driven ProtocolAutomaton HTTP & GraphQL runtime."""

    def __init__(self, contract: dict[str, Any], db: CleanRoomDatabase, limiter: TokenBucketLimiter) -> None:
        self.contract = contract
        self.db = db
        self.limiter = limiter
        self.entities: dict[str, dict[str, Any]] = dict(contract.get("entities") or {})
        self.operations: list[dict[str, Any]] = list(contract.get("operations") or [])
        self.auth_schemes: list[dict[str, Any]] = [
            s for s in (contract.get("auth_schemes") or []) if s.get("scheme_type") != "none"
        ]
        self.webhook_contract: dict[str, Any] = dict(contract.get("webhook_contract") or {})
        self.rate_limit_contract: dict[str, Any] = dict(contract.get("rate_limit_contract") or {})
        self.base_path: str = self._norm_base_path(contract.get("base_path") or "")
        self.creatable_entities: set[str] = self._build_creatable_entities()
        self.entity_alias_map: dict[str, str] = self._build_entity_alias_map()
        self.routes_by_method, self.all_routes = self._compile_routes()
        self.has_graphql = contract.get("spec_format") == "graphql" or any(
            op.get("kind") == "graphql" or op.get("path_template", "").split("?")[0].rstrip("/") == "/graphql"
            for op in self.operations
        )
        self.graphql_ops = self._index_graphql_ops()

    @staticmethod
    def _norm_base_path(bp: str) -> str:
        s = bp.strip()
        if not s or s == "/":
            return ""
        return "/" + s.strip("/")

    @staticmethod
    def _norm_path(path: str) -> str:
        clean = path.split("?")[0].strip()
        if not clean.startswith("/"):
            clean = "/" + clean
        if len(clean) > 1 and clean.endswith("/"):
            clean = clean.rstrip("/")
        return clean

    def _build_creatable_entities(self) -> set[str]:
        creatable: set[str] = set()
        for op in self.operations:
            if op.get("kind") == "create":
                ename = op.get("entity_name", "")
                if ename:
                    creatable.add(ename)
                    for part in ename.split("_"):
                        if part in self.entities:
                            creatable.add(part)
                    for v in _singular_variants(ename):
                        if v in self.entities:
                            creatable.add(v)
        return creatable

    def _build_entity_alias_map(self) -> dict[str, str]:
        alias_map: dict[str, str] = {}
        for ename in self.entities:
            for variant in _singular_variants(ename):
                alias_map.setdefault(variant, ename)
            alias_map[ename.lower()] = ename
        return alias_map

    def _resolve_entity_name(self, candidate: str) -> str | None:
        if not candidate:
            return None
        if candidate in self.entities:
            return candidate
        low = candidate.strip().lower().replace("-", "_")
        if low in self.entity_alias_map:
            return self.entity_alias_map[low]
        for variant in _singular_variants(low):
            if variant in self.entity_alias_map:
                return self.entity_alias_map[variant]
        return None

    def _entity_family(self, entity_name: str) -> list[str]:
        """Return `[entity_name]` plus any subtype entities (e.g., `monitor_http` under `monitor`)."""
        fam = [entity_name]
        for cand in self.entities:
            if cand != entity_name and (
                cand.startswith(f"{entity_name}_") or entity_name.startswith(f"{cand}_")
            ):
                fam.append(cand)
        return fam

    def _is_entity_creatable(self, name: str) -> bool:
        resolved = self._resolve_entity_name(name) or name
        if resolved in self.creatable_entities:
            return True
        for cand in self.creatable_entities:
            if cand.startswith(f"{resolved}_") or resolved.startswith(f"{cand}_"):
                return True
        return False

    def _compile_routes(self) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
        by_method: dict[str, list[dict[str, Any]]] = {}
        all_routes: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        for op in self.operations:
            if op.get("kind") == "graphql" and self._norm_path(op.get("path_template", "")) != "/graphql":
                continue
            method = str(op.get("method", "GET")).upper()
            raw_tpl = self._norm_path(op.get("path_template", "/"))
            mount_paths = [raw_tpl]
            if self.base_path:
                if raw_tpl.startswith(self.base_path + "/"):
                    mount_paths.append(self._norm_path(raw_tpl[len(self.base_path) :]))
                elif raw_tpl == self.base_path:
                    mount_paths.append("/")
                else:
                    mount_paths.append(self._norm_path(self.base_path + ("" if raw_tpl == "/" else raw_tpl)))

            for mp in mount_paths:
                if (method, mp) in seen:
                    continue
                seen.add((method, mp))
                segs = [s for s in mp.strip("/").split("/") if s]
                parsed_segs: list[tuple[bool, str]] = []
                static_count = 0
                param_mask: list[int] = []
                for s in segs:
                    if s.startswith("{") and s.endswith("}") and len(s) > 2:
                        parsed_segs.append((True, s[1:-1]))
                        param_mask.append(1)
                    else:
                        parsed_segs.append((False, s))
                        static_count += 1
                        param_mask.append(0)
                sort_key = (-len(segs), -static_count, tuple(param_mask), mp)
                route_entry = {
                    "method": method,
                    "path": mp,
                    "segs": parsed_segs,
                    "sort_key": sort_key,
                    "op": op,
                }
                by_method.setdefault(method, []).append(route_entry)
                all_routes.append(route_entry)

        for method_routes in by_method.values():
            method_routes.sort(key=lambda r: r["sort_key"])
        all_routes.sort(key=lambda r: r["sort_key"])
        return by_method, all_routes

    def _index_graphql_ops(self) -> dict[str, dict[str, Any]]:
        gops: dict[str, dict[str, Any]] = {}
        for op in self.operations:
            if op.get("kind") == "graphql":
                for key in (op.get("action_name"), op.get("op_id")):
                    if key:
                        gops[str(key)] = op
        return gops

    @staticmethod
    def _match_segs(parsed_segs: list[tuple[bool, str]], req_segs: list[str]) -> dict[str, str] | None:
        if len(parsed_segs) != len(req_segs):
            return None
        params: dict[str, str] = {}
        for (is_param, name_or_lit), req_seg in zip(parsed_segs, req_segs):
            if is_param:
                params[name_or_lit] = urllib.parse.unquote(req_seg)
            elif name_or_lit != req_seg:
                return None
        return params

    def match_route(self, method: str, path: str) -> tuple[dict[str, Any] | None, dict[str, str], list[str]]:
        norm = self._norm_path(path)
        req_segs = [s for s in norm.strip("/").split("/") if s]
        m_upper = method.upper()
        for route in self.routes_by_method.get(m_upper, []):
            params = self._match_segs(route["segs"], req_segs)
            if params is not None:
                return route["op"], params, []
        if m_upper == "HEAD":
            for route in self.routes_by_method.get("GET", []):
                params = self._match_segs(route["segs"], req_segs)
                if params is not None:
                    return route["op"], params, []

        # Check GraphQL synthetic routes
        if self.has_graphql and norm in ("/graphql", self.base_path + "/graphql"):
            if m_upper in ("POST", "GET"):
                g_op = {
                    "op_id": "graphql_dispatch",
                    "method": m_upper,
                    "path_template": norm,
                    "kind": "graphql",
                    "entity_name": next(iter(self.entities), "resource"),
                    "requires_auth": bool(self.auth_schemes),
                    "envelope_mode": "flat",
                    "success_status": 200,
                    "error_statuses": [400, 401, 422, 429],
                    "path_params": [],
                    "query_params": [],
                    "header_params": [],
                    "response_schemas": {},
                    "pagination": {"style": "none"},
                }
                return g_op, {}, []
            return None, {}, ["GET", "POST"]

        allowed: list[str] = []
        for route in self.all_routes:
            if self._match_segs(route["segs"], req_segs) is not None:
                if route["method"] not in allowed:
                    allowed.append(route["method"])
                if route["method"] == "GET" and "HEAD" not in allowed:
                    allowed.append("HEAD")
        return None, {}, allowed

    def _error_status_for_validation(self, op: dict[str, Any]) -> int:
        errs = set(op.get("error_statuses") or [400, 422])
        if 422 in errs and 400 not in errs:
            return 422
        if 400 in errs and 422 not in errs:
            return 400
        return 422 if 422 in errs else 400

    def _format_error(
        self,
        op: dict[str, Any] | None,
        status: int,
        code: str,
        message: str,
        details: list[dict[str, Any]] | None = None,
    ) -> bytes:
        envelope = (op or {}).get("envelope_mode", "flat")
        content_type = (op or {}).get("content_type", "application/json")
        if envelope == "jsonapi" or "vnd.api+json" in content_type:
            errs = []
            if details:
                for d in details:
                    ptr = "/" + str(d.get("path", "")).lstrip("$.").replace(".", "/")
                    errs.append(
                        {
                            "title": code.replace("_", " ").title(),
                            "detail": d.get("message", message),
                            "code": d.get("code", code),
                            "source": {"pointer": ptr if ptr != "/" else "/data"},
                        }
                    )
            else:
                errs.append({"title": code.replace("_", " ").title(), "detail": message, "code": code})
            return canonical_json_bytes({"errors": errs})

        payload: dict[str, Any] = {"code": code, "message": message}
        if details is not None:
            payload["detail"] = details
            payload["errors"] = details
        else:
            payload["detail"] = message
        return canonical_json_bytes(payload)

    def _authenticate(self, headers: dict[str, str], query: dict[str, list[str]]) -> bool:
        if not self.auth_schemes:
            return True

        auth_header = headers.get("authorization", "")
        for scheme in self.auth_schemes:
            stype = scheme.get("scheme_type")
            if stype in ("bearer", "oauth2"):
                if auth_header.lower().startswith("bearer "):
                    token = auth_header[7:].strip()
                    if self.db.verify_api_key(token):
                        return True
            elif stype == "basic":
                if auth_header.lower().startswith("basic "):
                    b64_part = auth_header[6:].strip()
                    try:
                        decoded = base64.b64decode(b64_part).decode("utf-8")
                    except Exception:
                        decoded = ""
                    if ":" in decoded:
                        user, pwd = decoded.split(":", 1)
                        if (
                            self.db.verify_api_key(pwd)
                            or self.db.verify_api_key(user)
                            or self.db.verify_api_key(decoded)
                        ):
                            return True
                        if self._verify_user_basic(user, pwd):
                            return True
            elif stype == "apiKey":
                loc = scheme.get("location", "header")
                pname = str(scheme.get("param_name") or "X-API-Key")
                if loc == "header":
                    val = headers.get(pname.lower(), "").strip()
                    if self.db.verify_api_key(val):
                        return True
                elif loc == "query":
                    vals = query.get(pname) or []
                    if vals and self.db.verify_api_key(vals[-1].strip()):
                        return True
                elif loc == "cookie":
                    cookie_hdr = headers.get("cookie", "")
                    for part in cookie_hdr.split(";"):
                        if "=" in part:
                            ck, cv = part.strip().split("=", 1)
                            if ck == pname and self.db.verify_api_key(cv.strip()):
                                return True
        return False

    def _verify_user_basic(self, user: str, pwd: str) -> bool:
        if not user or not pwd:
            return False
        with self.db.lock:
            rows = self.db.conn.execute("SELECT data_json FROM resources").fetchall()
            for row in rows:
                try:
                    data = json.loads(row["data_json"])
                except Exception:
                    continue
                attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else data
                email = attrs.get("email") or attrs.get("username")
                pwd_hash = attrs.get("_password_hash")
                if email == user and isinstance(pwd_hash, str) and hmac.compare_digest(pwd_hash, sha256_hex(pwd)):
                    return True
        return False

    def _unwrap_data(self, raw_data: dict[str, Any], envelope_mode: str) -> dict[str, Any]:
        if envelope_mode == "jsonapi" and isinstance(raw_data.get("attributes"), dict):
            merged = dict(raw_data["attributes"])
            if "id" in raw_data:
                merged["id"] = raw_data["id"]
            if isinstance(raw_data.get("relationships"), dict):
                merged["_relationships"] = raw_data["relationships"]
            return merged
        return dict(raw_data)

    def _row_to_payload(self, row: sqlite3.Row, op: dict[str, Any] | None = None) -> dict[str, Any]:
        obj = json.loads(row["data_json"])
        if isinstance(obj, dict):
            obj.pop("_password_hash", None)
        return obj

    def _find_resource(self, entity_name: str, res_id: str, parent_id: str | None = None) -> sqlite3.Row | None:
        family = self._entity_family(entity_name)
        placeholders = ",".join("?" for _ in family)
        sql = f"SELECT * FROM resources WHERE entity_name IN ({placeholders}) AND id = ?"
        params: list[Any] = [*family, res_id]
        if parent_id is not None:
            sql += " AND (parent_id = ? OR parent_id IS NULL)"
            params.append(parent_id)
        row = self.db.conn.execute(sql, params).fetchone()
        if row is not None:
            return row

        # Fallback match on `uid` unique identifier (e.g., Svix app_id/endpoint_id can be uid or id)
        rows = self.db.conn.execute(
            f"SELECT * FROM resources WHERE entity_name IN ({placeholders})",
            family,
        ).fetchall()
        for cand in rows:
            if parent_id is not None and cand["parent_id"] not in (None, parent_id):
                continue
            try:
                data = json.loads(cand["data_json"])
            except Exception:
                continue
            attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else data
            if attrs.get("uid") == res_id:
                return cand
        return None

    def _infer_path_entity_params(self, op: dict[str, Any], path_params: dict[str, str]) -> list[tuple[str, str, str]]:
        """Return ordered `[(param_name, param_value, inferred_entity_name)]` for path segments."""
        tpl = self._norm_path(op.get("path_template", "/"))
        segs = [s for s in tpl.strip("/").split("/") if s]
        skip_words = {"v1", "v2", "v3", "api", "actions", "action", "auth"}
        out: list[tuple[str, str, str]] = []
        for idx, seg in enumerate(segs):
            if not (seg.startswith("{") and seg.endswith("}")):
                continue
            pname = seg[1:-1]
            pval = path_params.get(pname, "")
            inferred: str | None = None
            if idx > 0 and not segs[idx - 1].startswith("{"):
                prev = segs[idx - 1].lower()
                if prev not in skip_words:
                    inferred = self._resolve_entity_name(prev) or prev
            if inferred is None:
                stem = re.sub(r"(_id|Id)$", "", pname)
                inferred = self._resolve_entity_name(stem) or stem
            out.append((pname, pval, inferred))
        return out

    def _check_parent_fk(
        self, op: dict[str, Any], path_params: dict[str, str]
    ) -> tuple[bool, str | None, str | None, str]:
        """Validate all ancestor entity IDs in path; return `(ok, immediate_parent_entity, immediate_parent_id, err_msg)`."""
        ordered = self._infer_path_entity_params(op, path_params)
        if not ordered:
            return True, None, None, ""

        kind = op.get("kind", "action")
        op_entity = op.get("entity_name", "")
        # Determine which trailing param (if any) is the leaf resource itself rather than a parent
        ancestors = list(ordered)
        if kind in ("retrieve", "update", "delete"):
            ancestors = ordered[:-1]
        elif kind == "action" and ordered:
            last_pname, _last_val, last_ent = ordered[-1]
            res_op = self._resolve_entity_name(op_entity) or op_entity
            res_last = self._resolve_entity_name(last_ent) or last_ent
            if res_last == res_op or last_pname in ("id", res_op, f"{res_op}_id"):
                ancestors = ordered[:-1]

        parent_ent_out: str | None = None
        parent_id_out: str | None = None
        prev_parent_id: str | None = None

        for _pname, pval, ent_guess in ancestors:
            canonical_ent = self._resolve_entity_name(ent_guess) or ent_guess
            if self._is_entity_creatable(canonical_ent):
                row = self._find_resource(canonical_ent, pval, prev_parent_id)
                if row is None:
                    return False, canonical_ent, pval, f"Parent {canonical_ent} '{pval}' not found"
                parent_ent_out = row["entity_name"]
                parent_id_out = row["id"]
                prev_parent_id = row["id"]
            else:
                # Non-creatable root namespace (e.g. /accounts/{account}) acts as tenant scope
                parent_ent_out = canonical_ent
                parent_id_out = pval
                prev_parent_id = pval

        return True, parent_ent_out, parent_id_out, ""

    def _generate_id(self, entity_name: str, entity_meta: dict[str, Any], op: dict[str, Any]) -> Any:
        schema = entity_meta.get("json_schema") or {}
        props = schema.get("properties") or {}
        id_schema = props.get("id") or {}
        if not id_schema and op.get("response_schemas"):
            for sc in ("201", "200"):
                rs = op["response_schemas"].get(sc) or {}
                r_props = (rs.get("properties") or {})
                if "data" in r_props and isinstance(r_props["data"], dict):
                    r_props = r_props["data"].get("properties") or r_props
                if "id" in r_props:
                    id_schema = r_props["id"]
                    break

        id_type = id_schema.get("type")
        if isinstance(id_type, list):
            id_type = [t for t in id_type if t != "null"][0] if [t for t in id_type if t != "null"] else "string"

        if id_type in ("integer", "number"):
            rows = self.db.conn.execute(
                "SELECT id FROM resources WHERE entity_name IN ({})".format(
                    ",".join("?" for _ in self._entity_family(entity_name))
                ),
                self._entity_family(entity_name),
            ).fetchall()
            max_id = 0
            for r in rows:
                try:
                    max_id = max(max_id, int(r["id"]))
                except ValueError:
                    pass
            return max_id + 1

        if id_schema.get("format") == "uuid":
            return str(uuid.uuid4())

        prefix = str(entity_meta.get("id_prefix") or entity_name[:3] or "res")
        rand_part = "".join(secrets.choice(_ALNUM) for _ in range(27))
        return f"{prefix}_{rand_part}"

    def _build_schema_defaults(
        self,
        attrs: dict[str, Any],
        entity_meta: dict[str, Any],
        op: dict[str, Any],
        res_id: Any,
        now_iso: str,
    ) -> dict[str, Any]:
        out = dict(attrs)
        schema = entity_meta.get("json_schema") or {}
        props = schema.get("properties") or {}
        req_fields = set(schema.get("required") or [])
        if (
            op.get("envelope_mode") == "jsonapi"
            and isinstance(props.get("attributes"), dict)
            and isinstance(props["attributes"].get("properties"), dict)
        ):
            attr_schema = props["attributes"]
            props = dict(attr_schema.get("properties") or {})
            req_fields = set(attr_schema.get("required") or [])

        # Also inspect response schema properties for Out fields like createdAt/updatedAt/metadata
        for sc in ("201", "200"):
            rs = (op.get("response_schemas") or {}).get(sc) or {}
            if not isinstance(rs, dict):
                continue
            rprops = rs.get("properties") or {}
            if "data" in rprops and isinstance(rprops["data"], dict):
                data_obj = rprops["data"]
                if "attributes" in (data_obj.get("properties") or {}):
                    attr_obj = data_obj["properties"]["attributes"]
                    rprops = attr_obj.get("properties") or {}
                    req_fields.update(attr_obj.get("required") or [])
                else:
                    rprops = data_obj.get("properties") or rprops
                    req_fields.update(data_obj.get("required") or [])
            else:
                req_fields.update(rs.get("required") or [])
            merged_props = dict(props)
            merged_props.update(rprops)
            props = merged_props
            break

        for ts_field in ("createdAt", "created_at", "created"):
            if ts_field in props or ts_field in req_fields:
                out.setdefault(ts_field, now_iso)
        for ts_field in ("updatedAt", "updated_at", "updated"):
            if ts_field in props or ts_field in req_fields:
                out.setdefault(ts_field, now_iso)

        future_iso = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for fname, fschema in props.items():
            if fname in out or fname == "id":
                continue
            if not isinstance(fschema, dict):
                continue
            if "default" in fschema:
                out[fname] = fschema["default"]
            elif fname in req_fields:
                raw_ft = fschema.get("type")
                is_nullable = fschema.get("nullable") is True or (isinstance(raw_ft, list) and "null" in raw_ft)
                if is_nullable:
                    out[fname] = None
                    continue
                ft = raw_ft
                if isinstance(ft, list):
                    ft = [t for t in ft if t != "null"][0] if [t for t in ft if t != "null"] else "string"
                if ft == "object":
                    out[fname] = {}
                elif ft == "array":
                    out[fname] = []
                elif ft == "boolean":
                    out[fname] = False
                elif ft == "integer":
                    if fname.lower().startswith("max"):
                        continue
                    out[fname] = int(fschema.get("minimum", 0))
                elif ft == "number":
                    if fname.lower().startswith("max"):
                        continue
                    out[fname] = float(fschema.get("minimum", 0.0))
                elif ft == "string":
                    if isinstance(fschema.get("enum"), list) and fschema["enum"]:
                        out[fname] = fschema["enum"][0]
                    elif fschema.get("format") == "date-time":
                        out[fname] = future_iso if "expir" in fname.lower() else now_iso
                    else:
                        out[fname] = ""

        # Sensitive secret fields & license key defaults
        for sec_field in entity_meta.get("sensitive_secret_fields") or []:
            if not out.get(sec_field):
                if "secret" in sec_field or "whsec" in str(props.get(sec_field, {})):
                    raw_b64 = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
                    out[sec_field] = f"whsec_{raw_b64}"
                else:
                    out[sec_field] = f"tok_{secrets.token_hex(16)}"

        if "key" in props and not out.get("key") and ("license" in entity_meta.get("name", "").lower()):
            out["key"] = f"KEY-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"

        if "secret" not in out and ("endpoint" in entity_meta.get("name", "").lower() or "webhook" in entity_meta.get("name", "").lower()):
            raw_b64 = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
            out["secret"] = f"whsec_{raw_b64}"

        sm = entity_meta.get("state_machine")
        if sm and isinstance(sm, dict):
            sfield = sm.get("field_name", "status")
            if not out.get(sfield):
                out[sfield] = sm.get("initial_state", "active")

        return out

    def _wrap_resource(
        self,
        res_id: Any,
        attrs: dict[str, Any],
        entity_name: str,
        entity_meta: dict[str, Any],
        envelope_mode: str,
        relationships: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if envelope_mode == "jsonapi":
            jtype = entity_meta.get("jsonapi_type") or entity_name
            clean_attrs = {k: v for k, v in attrs.items() if k not in ("id", "_relationships", "_password_hash")}
            res_obj: dict[str, Any] = {
                "id": str(res_id),
                "type": jtype,
                "attributes": clean_attrs,
            }
            rels = relationships or attrs.get("_relationships")
            if rels:
                res_obj["relationships"] = rels
            return res_obj

        flat = {k: v for k, v in attrs.items() if k not in ("_relationships", "_password_hash")}
        flat["id"] = res_id
        return flat

    def _extract_parent_ref_from_body(
        self,
        body: dict[str, Any],
        envelope_mode: str,
        parent_entity: str,
        fk_field: str | None,
    ) -> str | None:
        if envelope_mode == "jsonapi":
            rels = ((body.get("data") or {}).get("relationships") or {})
            for rkey in (parent_entity, parent_entity.rstrip("s"), f"{parent_entity}s"):
                rel = rels.get(rkey)
                if isinstance(rel, dict):
                    rdata = rel.get("data")
                    if isinstance(rdata, dict) and rdata.get("id"):
                        return str(rdata["id"])
        attrs = ((body.get("data") or {}).get("attributes") or {}) if envelope_mode == "jsonapi" else body
        for cand in (fk_field, f"{parent_entity}_id", f"{parent_entity}Id", parent_entity):
            if cand and attrs.get(cand):
                return str(attrs[cand])
        return None

    def _check_unique_fields(
        self,
        entity_name: str,
        unique_fields: list[str],
        attrs: dict[str, Any],
        parent_id: str | None,
        exclude_id: str | None = None,
    ) -> str | None:
        if not unique_fields:
            return None
        family = self._entity_family(entity_name)
        placeholders = ",".join("?" for _ in family)
        rows = self.db.conn.execute(
            f"SELECT id, parent_id, data_json FROM resources WHERE entity_name IN ({placeholders})",
            family,
        ).fetchall()
        for uf in unique_fields:
            new_val = attrs.get(uf)
            if new_val is None or new_val == "":
                continue
            for row in rows:
                if exclude_id is not None and row["id"] == exclude_id:
                    continue
                if parent_id is not None and row["parent_id"] not in (None, parent_id):
                    continue
                try:
                    rdata = json.loads(row["data_json"])
                except Exception:
                    continue
                rattrs = rdata.get("attributes") if isinstance(rdata.get("attributes"), dict) else rdata
                if rattrs.get(uf) == new_val:
                    return uf
        return None

    def _check_state_transition(
        self,
        entity_meta: dict[str, Any],
        current_state: str | None,
        target_state: str | None,
        is_explicit_action: bool = False,
    ) -> tuple[bool, str]:
        sm = entity_meta.get("state_machine")
        if not sm or not target_state:
            return True, ""
        raw_states = [str(s) for s in (sm.get("states") or [])]
        states_ci = {s.lower(): s for s in raw_states}
        norm_target = states_ci.get(str(target_state).lower(), str(target_state))
        if raw_states and norm_target not in raw_states:
            return False, f"Invalid state '{target_state}'; allowed states: {sorted(raw_states)}"
        if not current_state:
            return True, ""
        norm_cur = states_ci.get(str(current_state).lower(), str(current_state))
        terminal_ci = {str(s).lower() for s in (sm.get("terminal_states") or [])}
        allowed_map: dict[str, list[str]] = sm.get("allowed_transitions") or {}
        allowed_map_ci = {str(k).lower(): [str(v).lower() for v in vals] for k, vals in allowed_map.items()}
        if norm_cur.lower() in terminal_ci:
            if norm_target.lower() != norm_cur.lower() or is_explicit_action:
                return False, f"Cannot transition out of terminal state '{current_state}' to '{target_state}'"
            return True, ""
        if norm_target.lower() == norm_cur.lower():
            return True, ""
        allowed_next = allowed_map_ci.get(norm_cur.lower())
        if allowed_next is not None and norm_target.lower() not in allowed_next:
            return False, f"Illegal transition '{current_state}' -> '{target_state}' (allowed: {allowed_map.get(norm_cur, allowed_next)})"
        return True, ""

    def _check_quotas(
        self,
        entity_name: str,
        entity_meta: dict[str, Any],
        body: dict[str, Any],
        envelope_mode: str,
        path_parent_id: str | None,
    ) -> tuple[bool, int, str, str]:
        constraints = list(entity_meta.get("quota_constraints") or [])
        for p_ent in self.entities.values():
            for qc in p_ent.get("quota_constraints") or []:
                if qc.get("child_entity") == entity_name and qc not in constraints:
                    constraints.append(qc)

        for qc in constraints:
            if qc.get("child_entity") != entity_name:
                continue
            parent_ent = qc.get("parent_entity") or ""
            limit_field = qc.get("limit_field") or "max_machines"
            default_limit = qc.get("default_limit")
            overflow_status = int(qc.get("overflow_status", 409))
            overflow_code = str(qc.get("overflow_code", "QUOTA_EXCEEDED"))

            parent_ref = self._extract_parent_ref_from_body(body, envelope_mode, parent_ent, None) or path_parent_id
            if not parent_ref:
                continue
            parent_row = self._find_resource(parent_ent, parent_ref)
            if parent_row is None:
                continue
            pdata = json.loads(parent_row["data_json"])
            pattrs = pdata.get("attributes") if isinstance(pdata.get("attributes"), dict) else pdata
            limit_val = pattrs.get(limit_field)
            if limit_val is None:
                camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), limit_field)
                snake = re.sub(r"([A-Z])", lambda m: "_" + m.group(1).lower(), limit_field).lstrip("_")
                limit_val = pattrs.get(camel) if pattrs.get(camel) is not None else pattrs.get(snake)
            if limit_val is None and isinstance(pdata.get("relationships"), dict):
                pol_rel = ((pdata["relationships"].get("policy") or {}).get("data") or {})
                if isinstance(pol_rel, dict) and pol_rel.get("id"):
                    pol_row = self._find_resource("policy", str(pol_rel["id"]))
                    if pol_row is not None:
                        pol_data = json.loads(pol_row["data_json"])
                        pol_attrs = pol_data.get("attributes") if isinstance(pol_data.get("attributes"), dict) else pol_data
                        camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), limit_field)
                        snake = re.sub(r"([A-Z])", lambda m: "_" + m.group(1).lower(), limit_field).lstrip("_")
                        for cand_k in (limit_field, camel, snake):
                            if pol_attrs.get(cand_k) is not None:
                                limit_val = pol_attrs[cand_k]
                                break
            if limit_val is None:
                limit_val = default_limit
            if limit_val is None:
                continue

            # Count active children linked to parent_row["id"]
            child_rows = self.db.conn.execute(
                "SELECT parent_id, data_json FROM resources WHERE entity_name = ?",
                (entity_name,),
            ).fetchall()
            count = 0
            for cr in child_rows:
                if cr["parent_id"] == parent_row["id"]:
                    count += 1
                    continue
                try:
                    cd = json.loads(cr["data_json"])
                except Exception:
                    continue
                rels = cd.get("relationships") or {}
                rel_match = False
                for rkey in (parent_ent, parent_ent.rstrip("s"), f"{parent_ent}s"):
                    rd = (rels.get(rkey) or {}).get("data")
                    if isinstance(rd, dict) and str(rd.get("id")) == parent_row["id"]:
                        rel_match = True
                        break
                if rel_match:
                    count += 1
            if count >= int(limit_val):
                return False, overflow_status, overflow_code, f"Quota '{limit_field}' ({limit_val}) exceeded for {parent_ent} '{parent_row['id']}'"
        return True, 200, "", ""

    def _queue_webhook_delivery(
        self,
        event_type: str,
        payload: dict[str, Any],
        endpoint_id: str | None = None,
        app_id: str | None = None,
        secret: str | None = None,
        target_url: str | None = None,
    ) -> dict[str, Any]:
        ts = int(time.time())
        secret_str = secret or "whsec_cleanroom_default_signing_secret"
        payload_bytes = canonical_json_bytes(payload)
        msg_to_sign = f"{ts}.".encode("utf-8") + payload_bytes
        sig_hex = hmac.new(secret_str.encode("utf-8"), msg_to_sign, hashlib.sha256).hexdigest()
        sig_header = f"t={ts},v1={sig_hex}"
        deliv_id = f"whd_{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()
        max_attempts = int(self.webhook_contract.get("max_retry_attempts", 5))
        self.db.conn.execute(
            """
            INSERT INTO webhook_deliveries(
                id, endpoint_id, app_id, event_type, target_url, payload_json,
                signature_header, status, attempt_count, max_attempts, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)
            """,
            (deliv_id, endpoint_id, app_id, event_type, target_url, payload_bytes.decode("utf-8"), sig_header, max_attempts, now, now),
        )
        return {
            "delivery_id": deliv_id,
            "status": "pending",
            "signature_header": sig_header,
            "timestamp": ts,
        }

    def _deliver_webhook(self, delivery_id: str | None, simulate_status: int | None, target_url: str | None, deliver_live: bool) -> tuple[int, dict[str, Any]]:
        with self.db.lock:
            self.db.conn.execute("BEGIN IMMEDIATE")
            try:
                if delivery_id:
                    row = self.db.conn.execute("SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)).fetchone()
                else:
                    row = self.db.conn.execute(
                        "SELECT * FROM webhook_deliveries WHERE status IN ('pending', 'retrying') ORDER BY created_at ASC LIMIT 1"
                    ).fetchone()
                if row is None:
                    self.db.conn.execute("ROLLBACK")
                    return 404, {"code": "NOT_FOUND", "message": "No matching webhook delivery found"}

                eff_url = target_url or row["target_url"]
                http_code = simulate_status
                err_msg = ""

                if http_code is None and deliver_live and eff_url:
                    parsed = urllib.parse.urlparse(eff_url)
                    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                        self.db.conn.execute("ROLLBACK")
                        return 400, {"code": "SSRF_BLOCKED", "message": "Live delivery restricted to loopback test receivers"}
                    req = urllib.request.Request(
                        eff_url,
                        data=row["payload_json"].encode("utf-8"),
                        method="POST",
                        headers={
                            "Content-Type": "application/json",
                            self.webhook_contract.get("signature_header", "X-Webhook-Signature"): row["signature_header"],
                            self.webhook_contract.get("id_header", "X-Webhook-Id"): row["id"],
                        },
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=3.0) as resp:
                            http_code = resp.status
                    except urllib.error.HTTPError as exc:
                        http_code = exc.code
                        err_msg = str(exc)
                    except Exception as exc:
                        http_code = 502
                        err_msg = str(exc)

                if http_code is None:
                    http_code = 200

                attempts = int(row["attempt_count"]) + 1
                max_attempts = int(row["max_attempts"])
                now_dt = dt.datetime.now(dt.timezone.utc)
                now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                next_retry_at = None

                if 200 <= int(http_code) < 300:
                    new_status = "delivered"
                    err_msg = ""
                elif attempts >= max_attempts:
                    new_status = "dlq"
                    err_msg = err_msg or f"HTTP {http_code} exceeded max_attempts={max_attempts}"
                else:
                    new_status = "retrying"
                    backoffs = self.webhook_contract.get("backoff_seconds") or [5, 30, 120, 600, 3600]
                    delay = int(backoffs[min(attempts - 1, len(backoffs) - 1)])
                    next_retry_at = (now_dt + dt.timedelta(seconds=delay)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    err_msg = err_msg or f"HTTP {http_code} scheduled retry in {delay}s"

                self.db.conn.execute(
                    """
                    UPDATE webhook_deliveries
                    SET status = ?, attempt_count = ?, next_retry_at = ?, last_error = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_status, attempts, next_retry_at, err_msg, now_iso, row["id"]),
                )
                self.db.conn.execute("COMMIT")
                return 200, {
                    "id": row["id"],
                    "status": new_status,
                    "attempt_count": attempts,
                    "max_attempts": max_attempts,
                    "http_status": int(http_code),
                    "signature_header": row["signature_header"],
                    "next_retry_at": next_retry_at,
                    "last_error": err_msg,
                }
            except Exception:
                self.db.conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # GraphQL Minimal Parser & SQLite Execution Engine
    # ------------------------------------------------------------------
    def _parse_gql_value(self, token_stream: list[str], pos: int, variables: dict[str, Any]) -> tuple[Any, int]:
        tok = token_stream[pos]
        if tok == "{":
            obj: dict[str, Any] = {}
            pos += 1
            while pos < len(token_stream) and token_stream[pos] != "}":
                key = token_stream[pos]
                pos += 1
                if pos >= len(token_stream) or token_stream[pos] != ":":
                    raise ValueError(f"Expected ':' after key '{key}' in GraphQL input object")
                pos += 1
                val, pos = self._parse_gql_value(token_stream, pos, variables)
                obj[key] = val
            if pos >= len(token_stream) or token_stream[pos] != "}":
                raise ValueError("Unclosed '{' in GraphQL input object")
            return obj, pos + 1
        if tok == "[":
            arr: list[Any] = []
            pos += 1
            while pos < len(token_stream) and token_stream[pos] != "]":
                val, pos = self._parse_gql_value(token_stream, pos, variables)
                arr.append(val)
            if pos >= len(token_stream) or token_stream[pos] != "]":
                raise ValueError("Unclosed '[' in GraphQL list")
            return arr, pos + 1
        if tok.startswith("$"):
            return variables.get(tok[1:]), pos + 1
        if tok.startswith('"') and tok.endswith('"'):
            return json.loads(tok), pos + 1
        if tok == "true":
            return True, pos + 1
        if tok == "false":
            return False, pos + 1
        if tok == "null":
            return None, pos + 1
        if re.fullmatch(r"-?\d+", tok):
            return int(tok), pos + 1
        if re.fullmatch(r"-?\d+\.\d+", tok):
            return float(tok), pos + 1
        return tok, pos + 1

    @staticmethod
    def _tokenize_graphql(query: str) -> list[str]:
        clean = re.sub(r"#[^\n]*", " ", query)
        pattern = re.compile(r'"(?:\\.|[^"\\])*"|\.\.\.|[{}():\[\],!@=]|[^\s{}():\[\],!@=]+')
        return [m.group(0) for m in pattern.finditer(clean) if m.group(0) != ","]

    def _parse_graphql_document(self, query: str, variables: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        tokens = self._tokenize_graphql(query)
        if not tokens:
            raise ValueError("Empty GraphQL query")
        # Check brace balance
        depth = 0
        for t in tokens:
            if t == "{":
                depth += 1
            elif t == "}":
                depth -= 1
                if depth < 0:
                    raise ValueError("Unbalanced '}' in GraphQL query")
        if depth != 0:
            raise ValueError("Unbalanced '{' in GraphQL query")

        idx = 0
        op_type = "query"
        if tokens[idx] in ("query", "mutation", "subscription"):
            op_type = tokens[idx]
            idx += 1
            if idx < len(tokens) and tokens[idx] not in ("(", "{"):
                idx += 1  # operationName
            if idx < len(tokens) and tokens[idx] == "(":
                p_depth = 1
                idx += 1
                while idx < len(tokens) and p_depth > 0:
                    if tokens[idx] == "(":
                        p_depth += 1
                    elif tokens[idx] == ")":
                        p_depth -= 1
                    idx += 1

        if idx >= len(tokens) or tokens[idx] != "{":
            raise ValueError("Expected '{' starting GraphQL selection set")
        idx += 1

        selections: list[dict[str, Any]] = []
        while idx < len(tokens) and tokens[idx] != "}":
            name_or_alias = tokens[idx]
            idx += 1
            field_name = name_or_alias
            alias = name_or_alias
            if idx < len(tokens) and tokens[idx] == ":":
                idx += 1
                if idx >= len(tokens):
                    raise ValueError("Expected field name after ':'")
                field_name = tokens[idx]
                idx += 1

            args: dict[str, Any] = {}
            if idx < len(tokens) and tokens[idx] == "(":
                idx += 1
                while idx < len(tokens) and tokens[idx] != ")":
                    ak = tokens[idx]
                    idx += 1
                    if idx >= len(tokens) or tokens[idx] != ":":
                        raise ValueError(f"Expected ':' after argument '{ak}'")
                    idx += 1
                    av, idx = self._parse_gql_value(tokens, idx, variables)
                    args[ak] = av
                if idx >= len(tokens) or tokens[idx] != ")":
                    raise ValueError("Unclosed '(' in GraphQL field arguments")
                idx += 1

            sub_fields: list[str] = []
            if idx < len(tokens) and tokens[idx] == "{":
                idx += 1
                sub_depth = 1
                while idx < len(tokens) and sub_depth > 0:
                    st = tokens[idx]
                    idx += 1
                    if st == "{":
                        sub_depth += 1
                    elif st == "}":
                        sub_depth -= 1
                    elif sub_depth == 1 and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", st):
                        sub_fields.append(st)

            selections.append({"alias": alias, "field": field_name, "args": args, "sub_fields": sub_fields})

        if not selections:
            raise ValueError("GraphQL query contains no fields")
        return op_type, selections

    def _project_fields(self, item: Any, sub_fields: list[str]) -> Any:
        if not sub_fields:
            return item
        if isinstance(item, list):
            return [self._project_fields(x, sub_fields) for x in item]
        if isinstance(item, dict):
            return {k: item.get(k) for k in sub_fields if k in item}
        return item

    def _execute_graphql(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        query = body.get("query")
        if not isinstance(query, str) or not query.strip():
            return 400, {"errors": [{"message": "Missing or empty GraphQL 'query' string"}]}
        variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}
        try:
            _op_type, selections = self._parse_graphql_document(query, variables)
        except ValueError as exc:
            return 400, {"errors": [{"message": str(exc), "extensions": {"code": "GRAPHQL_SYNTAX_ERROR"}}]}

        data_out: dict[str, Any] = {}
        errors_out: list[dict[str, Any]] = []

        for sel in selections:
            fname = sel["field"]
            alias = sel["alias"]
            args = sel["args"]
            sub_fields = sel["sub_fields"]

            g_op = self.graphql_ops.get(fname)
            # Determine matching operation or entity dynamically
            action_kind: str | None = None
            target_entity: str | None = None

            if g_op is not None:
                target_entity = g_op.get("entity_name")
                low_fn = fname.lower()
                ret_field_schema = (
                    ((g_op.get("response_schemas") or {}).get("200") or {})
                    .get("properties", {})
                    .get("data", {})
                    .get("properties", {})
                    .get(fname, {})
                )
                ret_type = ret_field_schema.get("type") if isinstance(ret_field_schema, dict) else None
                is_list_ret = ret_type == "array" or (isinstance(ret_type, list) and "array" in ret_type)
                if low_fn.startswith(("create", "add")):
                    action_kind = "create"
                elif low_fn.startswith("update"):
                    action_kind = "update"
                elif low_fn.startswith(("delete", "remove")):
                    action_kind = "delete"
                elif any(v in low_fn for v in ("suspend", "ban", "revoke", "reinstate", "unban", "activate", "resolve")):
                    action_kind = "state_action"
                elif is_list_ret or (low_fn.endswith("s") and "id" not in args):
                    action_kind = "list"
                elif "id" in args:
                    action_kind = "retrieve"
                else:
                    if g_op.get("response_schemas", {}).get("200", {}).get("type") == "array" or low_fn.endswith("s"):
                        action_kind = "list"
                    else:
                        action_kind = "retrieve" if "id" in args else "list"
            else:
                low_fn = fname.lower()
                for prefix, kind in (("create", "create"), ("add", "create"), ("update", "update"), ("delete", "delete"), ("remove", "delete")):
                    if low_fn.startswith(prefix):
                        rem = low_fn[len(prefix) :]
                        resolved = self._resolve_entity_name(rem)
                        if resolved:
                            action_kind = kind
                            target_entity = resolved
                            break
                if action_kind is None:
                    resolved = self._resolve_entity_name(fname)
                    if resolved:
                        target_entity = resolved
                        action_kind = "retrieve" if ("id" in args and not fname.endswith("s")) else "list"

            if target_entity is None or action_kind is None:
                errors_out.append({"message": f"Unknown GraphQL field '{fname}'", "extensions": {"code": "UNKNOWN_FIELD"}})
                return 400, {"data": None, "errors": errors_out}

            # Validate input payload against op request_schema if present (unwrap GraphQL SDL {query, variables} wrapper)
            payload_input = args.get("input") if isinstance(args.get("input"), dict) else args
            if g_op and g_op.get("request_schema"):
                req_schema = g_op["request_schema"]
                req_props = req_schema.get("properties") or {}
                is_gql_wrapper = "query" in req_props and isinstance(req_props.get("variables"), dict)
                if is_gql_wrapper:
                    req_schema = req_props["variables"]
                    req_props = req_schema.get("properties") or {}
                if (is_gql_wrapper or action_kind in ("create", "update")) and (req_props or req_schema.get("required")):
                    val_target = (
                        args
                        if (isinstance(args.get("input"), dict) or "input" in req_props or "id" in req_props or is_gql_wrapper)
                        else payload_input
                    )
                    val_errs = validate_json_schema(val_target, req_schema, f"$.{fname}")
                    if val_errs:
                        errors_out.append(
                            {"message": val_errs[0]["message"], "extensions": {"code": "BAD_USER_INPUT", "details": val_errs}}
                        )
                        return 400, {"data": None, "errors": errors_out}

            emeta = self.entities.get(target_entity) or {"name": target_entity, "id_prefix": target_entity[:3]}
            if action_kind == "create":
                now = utc_now_iso()
                res_id = payload_input.get("id") or self._generate_id(target_entity, emeta, g_op or {})
                dup_f = self._check_unique_fields(target_entity, emeta.get("unique_fields") or [], payload_input, None)
                if dup_f:
                    errors_out.append({"message": f"Duplicate value for unique field '{dup_f}'", "extensions": {"code": "CONFLICT"}})
                    data_out[alias] = None
                    continue
                attrs = self._build_schema_defaults(payload_input, emeta, g_op or {}, res_id, now)
                attrs["id"] = res_id
                etag = compute_etag(1, attrs)
                self.db.conn.execute(
                    """
                    INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                    VALUES (?, ?, NULL, NULL, ?, 1, ?, ?, ?, ?)
                    """,
                    (target_entity, str(res_id), attrs.get("status"), etag, canonical_json_bytes(attrs).decode("utf-8"), now, now),
                )
                data_out[alias] = self._project_fields(attrs, sub_fields)
            elif action_kind == "list":
                raw_lim = args.get("limit", 100)
                raw_off = args.get("offset", 0)
                if not _is_int(raw_lim) or not _is_int(raw_off) or int(raw_lim) < 0 or int(raw_off) < 0:
                    return 400, {"data": None, "errors": [{"message": "Invalid pagination limit/offset", "extensions": {"code": "BAD_USER_INPUT"}}]}
                rows = self.db.conn.execute(
                    "SELECT * FROM resources WHERE entity_name = ? ORDER BY seq ASC",
                    (target_entity,),
                ).fetchall()
                limit = int(raw_lim)
                offset = int(raw_off)
                items = [self._row_to_payload(r) for r in rows[offset : offset + limit]]
                data_out[alias] = self._project_fields(items, sub_fields)
            elif action_kind == "state_action":
                rid = str(args.get("id") or payload_input.get("id") or "")
                row = self._find_resource(target_entity, rid)
                if row is None:
                    errors_out.append({"message": f"{target_entity} '{rid}' not found", "extensions": {"code": "NOT_FOUND"}})
                    data_out[alias] = None
                else:
                    existing = self._row_to_payload(row)
                    state_verb_map = {
                        "suspend": "suspended",
                        "ban": "banned",
                        "revoke": "revoked",
                        "reinstate": "active",
                        "unban": "active",
                        "activate": "active",
                        "resolve": "resolved",
                    }
                    t_state = next((st for vb, st in state_verb_map.items() if vb in fname.lower()), "active")
                    sm = emeta.get("state_machine")
                    if sm:
                        sfield = sm.get("field_name", "status")
                        scase = {str(s).lower(): str(s) for s in (sm.get("states") or [])}
                        t_state = scase.get(t_state.lower(), t_state)
                        ok_sm, sm_err = self._check_state_transition(emeta, existing.get(sfield), t_state, is_explicit_action=True)
                        if not ok_sm:
                            errors_out.append({"message": sm_err, "extensions": {"code": "INVALID_TRANSITION"}})
                            data_out[alias] = None
                            continue
                        existing[sfield] = t_state
                    else:
                        existing["status"] = t_state
                    now = utc_now_iso()
                    new_ver = int(row["version"]) + 1
                    new_etag = compute_etag(new_ver, existing)
                    self.db.conn.execute(
                        "UPDATE resources SET status = ?, version = ?, etag = ?, data_json = ?, updated_at = ? WHERE entity_name = ? AND id = ?",
                        (existing.get("status"), new_ver, new_etag, canonical_json_bytes(existing).decode("utf-8"), now, row["entity_name"], row["id"]),
                    )
                    data_out[alias] = self._project_fields(existing, sub_fields)
            elif action_kind == "retrieve":
                rid = str(args.get("id", ""))
                row = self._find_resource(target_entity, rid)
                if row is None:
                    errors_out.append({"message": f"{target_entity} '{rid}' not found", "extensions": {"code": "NOT_FOUND"}})
                    data_out[alias] = None
                else:
                    data_out[alias] = self._project_fields(self._row_to_payload(row), sub_fields)
            elif action_kind == "update":
                rid = str(args.get("id") or payload_input.get("id") or "")
                row = self._find_resource(target_entity, rid)
                if row is None:
                    errors_out.append({"message": f"{target_entity} '{rid}' not found", "extensions": {"code": "NOT_FOUND"}})
                    data_out[alias] = None
                    continue
                existing = self._row_to_payload(row)
                patch_vals = {k: v for k, v in payload_input.items() if k != "id"}
                sm = emeta.get("state_machine")
                if sm:
                    sfield = sm.get("field_name", "status")
                    if sfield in patch_vals:
                        ok_sm, sm_err = self._check_state_transition(emeta, existing.get(sfield), patch_vals[sfield])
                        if not ok_sm:
                            errors_out.append({"message": sm_err, "extensions": {"code": "INVALID_TRANSITION"}})
                            data_out[alias] = None
                            continue
                existing.update(patch_vals)
                now = utc_now_iso()
                if "updatedAt" in existing:
                    existing["updatedAt"] = now
                new_ver = int(row["version"]) + 1
                new_etag = compute_etag(new_ver, existing)
                self.db.conn.execute(
                    "UPDATE resources SET status = ?, version = ?, etag = ?, data_json = ?, updated_at = ? WHERE entity_name = ? AND id = ?",
                    (existing.get("status"), new_ver, new_etag, canonical_json_bytes(existing).decode("utf-8"), now, row["entity_name"], row["id"]),
                )
                data_out[alias] = self._project_fields(existing, sub_fields)
            elif action_kind == "delete":
                rid = str(args.get("id", ""))
                row = self._find_resource(target_entity, rid)
                if row is None:
                    errors_out.append({"message": f"{target_entity} '{rid}' not found", "extensions": {"code": "NOT_FOUND"}})
                    data_out[alias] = False
                else:
                    self.db.conn.execute("DELETE FROM resources WHERE entity_name = ? AND id = ?", (row["entity_name"], row["id"]))
                    data_out[alias] = True

        resp: dict[str, Any] = {"data": data_out}
        if errors_out:
            resp["errors"] = errors_out
        return 200, resp

    # ------------------------------------------------------------------
    # Main Operation Execution (called inside SQLite transaction)
    # ------------------------------------------------------------------
    def _execute_op(
        self,
        op: dict[str, Any],
        path_params: dict[str, str],
        query_vals: dict[str, Any],
        headers: dict[str, str],
        body: Any,
    ) -> tuple[int, dict[str, str], bytes]:
        kind = op.get("kind", "action")
        envelope = op.get("envelope_mode", "flat")
        content_type = op.get("content_type", "application/json")
        entity_name = op.get("entity_name") or "resource"
        emeta = self.entities.get(entity_name) or {
            "name": entity_name,
            "id_prefix": entity_name[:3],
            "unique_fields": [],
            "json_schema": {},
            "quota_constraints": [],
            "sensitive_secret_fields": [],
        }

        if kind == "health":
            return 200, {"Content-Type": content_type}, canonical_json_bytes(
                {
                    "status": "ok",
                    "spec_id": self.contract.get("spec_id"),
                    "automaton_digest": self.contract.get("automaton_digest"),
                }
            )

        if kind == "graphql":
            if body is not None:
                if not isinstance(body, dict):
                    return 400, {"Content-Type": "application/json"}, canonical_json_bytes(
                        {"errors": [{"message": "GraphQL POST body must be a JSON object"}]}
                    )
                gql_body = body
            else:
                g_vars: dict[str, Any] = {}
                raw_vars = query_vals.get("variables")
                if isinstance(raw_vars, str) and raw_vars.strip():
                    try:
                        parsed_vars = strict_json_loads(raw_vars)
                        if not isinstance(parsed_vars, dict):
                            return 400, {"Content-Type": "application/json"}, canonical_json_bytes(
                                {"errors": [{"message": "GraphQL 'variables' query param must be a JSON object"}]}
                            )
                        g_vars = parsed_vars
                    except Exception as exc:
                        return 400, {"Content-Type": "application/json"}, canonical_json_bytes(
                            {"errors": [{"message": f"Invalid GraphQL 'variables' JSON: {exc}"}]}
                        )
                gql_body = {"query": query_vals.get("query", ""), "variables": g_vars}
            g_status, g_resp = self._execute_graphql(gql_body)
            return g_status, {"Content-Type": "application/json"}, canonical_json_bytes(g_resp)

        # Parent FK check
        ok_fk, parent_entity, parent_id, fk_err = self._check_parent_fk(op, path_params)
        if not ok_fk:
            return 404, {"Content-Type": content_type}, self._format_error(op, 404, "PARENT_NOT_FOUND", fk_err)

        # Token minting / authentication endpoint
        if kind == "auth_token":
            raw_tok = f"tok_{secrets.token_hex(24)}"
            self.db.register_api_key(raw_tok, label=f"op:{op.get('op_id', 'token')}")
            now = utc_now_iso()
            tok_id = f"tok_{secrets.token_hex(12)}"
            if envelope == "jsonapi":
                payload = {
                    "data": {
                        "id": tok_id,
                        "type": "tokens",
                        "attributes": {"token": raw_tok, "kind": "api-token", "created": now, "updated": now},
                    }
                }
            else:
                payload = {"id": tok_id, "token": raw_tok, "url": f"https://portal.cleanroom.local/{tok_id}", "createdAt": now}
            status_code = int(op.get("success_status", 201))
            if status_code < 200 or status_code >= 300:
                status_code = 201
            return status_code, {"Content-Type": content_type}, canonical_json_bytes(payload)

        # LIST
        if kind == "list":
            family = self._entity_family(entity_name)
            placeholders = ",".join("?" for _ in family)
            sql = f"SELECT * FROM resources WHERE entity_name IN ({placeholders})"
            sql_params: list[Any] = [*family]
            if parent_id is not None:
                sql += " AND parent_id = ?"
                sql_params.append(parent_id)

            pag = op.get("pagination") or {}
            pstyle = pag.get("style", "none")
            order_param = pag.get("order_param", "order")
            if order_param in query_vals:
                order_val = str(query_vals[order_param]).lower()
                if order_val not in ("ascending", "asc", "descending", "desc"):
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", f"Invalid sort order '{query_vals[order_param]}'"
                    )
            else:
                order_val = "ascending"
            desc = order_val in ("descending", "desc")
            sql_dir = "DESC" if desc else "ASC"

            all_matching = self.db.conn.execute(sql + f" ORDER BY seq {sql_dir}", sql_params).fetchall()
            total_count = len(all_matching)
            resp_headers = {"Content-Type": content_type, "X-Total-Count": str(total_count)}

            limit_param = pag.get("limit_param", "limit")
            default_limit = int(pag.get("default_limit", 20))
            max_limit = int(pag.get("max_limit", 100))
            raw_limit = query_vals.get(limit_param)
            if raw_limit is None and "page[size]" in query_vals:
                raw_limit = query_vals["page[size]"]
            if raw_limit is not None:
                try:
                    limit_val = int(raw_limit)
                except (ValueError, TypeError):
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", f"Invalid integer for '{limit_param}'"
                    )
                if limit_val < 1:
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", f"'{limit_param}' must be >= 1"
                    )
            else:
                limit_val = default_limit
            limit_val = max(1, min(limit_val, max(max_limit, 250)))

            if pstyle == "cursor_iterator":
                cursor_param = pag.get("cursor_param", "iterator")
                cursor_str = query_vals.get(cursor_param)
                filtered_rows = list(all_matching)
                cursor_seq: int | None = None
                if cursor_str is not None:
                    decoded = decode_cursor(str(cursor_str))
                    if decoded is None:
                        return 400, {"Content-Type": content_type}, self._format_error(
                            op, 400, "INVALID_CURSOR", f"Invalid pagination cursor '{cursor_str}'"
                        )
                    cursor_seq = int(decoded["seq"])
                    if decoded.get("prev"):
                        # Reverse step before cursor_seq
                        if desc:
                            filtered_rows = [r for r in all_matching if r["seq"] > cursor_seq]
                            filtered_rows = filtered_rows[-limit_val:]
                        else:
                            filtered_rows = [r for r in all_matching if r["seq"] < cursor_seq]
                            filtered_rows = filtered_rows[-limit_val:]
                    else:
                        if desc:
                            filtered_rows = [r for r in all_matching if r["seq"] < cursor_seq]
                        else:
                            filtered_rows = [r for r in all_matching if r["seq"] > cursor_seq]

                page_rows = filtered_rows[:limit_val]
                has_more = len(filtered_rows) > limit_val
                next_iter = encode_cursor({"seq": page_rows[-1]["seq"], "order": order_val}) if (has_more and page_rows) else None
                prev_iter = encode_cursor({"seq": page_rows[0]["seq"], "order": order_val, "prev": True}) if (cursor_seq is not None and page_rows) else None
                items = [self._row_to_payload(r, op) for r in page_rows]
                if envelope == "raw_array":
                    return 200, resp_headers, canonical_json_bytes(items)
                if envelope == "jsonapi":
                    return 200, resp_headers, canonical_json_bytes(
                        {"data": items, "meta": {"total": total_count, "iterator": next_iter, "done": not has_more}}
                    )
                return 200, resp_headers, canonical_json_bytes(
                    {
                        pag.get("items_field") or "data": items,
                        pag.get("cursor_field") or "iterator": next_iter,
                        pag.get("prev_cursor_field") or "prevIterator": prev_iter,
                        pag.get("done_field") or "done": not has_more,
                    }
                )

            if pstyle == "offset_limit":
                raw_offset = query_vals.get(pag.get("offset_param", "offset"), 0)
                try:
                    offset_val = int(raw_offset if raw_offset is not None else 0)
                except (ValueError, TypeError):
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", "Invalid integer for 'offset'"
                    )
                if offset_val < 0:
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", "'offset' must be >= 0"
                    )
                page_rows = all_matching[offset_val : offset_val + limit_val]
                has_more = (offset_val + len(page_rows)) < total_count
                items = [self._row_to_payload(r, op) for r in page_rows]
                if envelope == "raw_array":
                    return 200, resp_headers, canonical_json_bytes(items)
                if envelope == "jsonapi":
                    return 200, resp_headers, canonical_json_bytes(
                        {"data": items, "meta": {"total": total_count, "offset": offset_val, "limit": limit_val, "has_more": has_more}}
                    )
                return 200, resp_headers, canonical_json_bytes(
                    {"data": items, "total": total_count, "offset": offset_val, "limit": limit_val, "has_more": has_more}
                )

            if pstyle == "page_per_page":
                raw_page = query_vals.get(pag.get("page_param", "page"))
                if raw_page is None and "page[number]" in query_vals:
                    raw_page = query_vals["page[number]"]
                try:
                    page_num = int(raw_page if raw_page is not None else 1)
                except (ValueError, TypeError):
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", "Invalid integer for 'page'"
                    )
                if page_num < 1:
                    est = self._error_status_for_validation(op)
                    return est, {"Content-Type": content_type}, self._format_error(
                        op, est, "INVALID_QUERY_PARAM", "'page' must be >= 1"
                    )
                raw_pp = query_vals.get("per_page") or query_vals.get("page[size]") or query_vals.get(limit_param)
                if raw_pp is not None:
                    try:
                        per_page = int(raw_pp)
                    except (ValueError, TypeError):
                        est = self._error_status_for_validation(op)
                        return est, {"Content-Type": content_type}, self._format_error(
                            op, est, "INVALID_QUERY_PARAM", "Invalid integer for 'per_page'"
                        )
                else:
                    per_page = default_limit
                per_page = max(1, min(per_page, max(max_limit, 250)))
                start = (page_num - 1) * per_page
                page_rows = all_matching[start : start + per_page]
                items = [self._row_to_payload(r, op) for r in page_rows]
                has_more = (start + len(page_rows)) < total_count
                if envelope == "raw_array":
                    return 200, resp_headers, canonical_json_bytes(items)
                if envelope == "jsonapi":
                    return 200, resp_headers, canonical_json_bytes(
                        {"data": items, "meta": {"page": page_num, "per_page": per_page, "total": total_count, "has_more": has_more}}
                    )
                return 200, resp_headers, canonical_json_bytes(
                    {
                        "data": items,
                        "page": page_num,
                        "per_page": per_page,
                        "total": total_count,
                        "has_more": has_more,
                    }
                )

            items = [self._row_to_payload(r, op) for r in all_matching[:limit_val]]
            if envelope == "raw_array" or pstyle == "array":
                return 200, resp_headers, canonical_json_bytes(items)
            if envelope == "list_data":
                return 200, resp_headers, canonical_json_bytes(
                    {"data": items, "iterator": None, "prevIterator": None, "done": True}
                )
            return 200, resp_headers, canonical_json_bytes({"data": items})

        # CREATE
        if kind == "create":
            raw_body = body if isinstance(body, dict) else {}
            if envelope == "jsonapi":
                data_section = raw_body.get("data") if isinstance(raw_body.get("data"), dict) else raw_body
                attrs_in = dict(data_section.get("attributes") or {})
                rels_in = data_section.get("relationships") if isinstance(data_section.get("relationships"), dict) else None
                explicit_id = data_section.get("id")
            else:
                attrs_in = dict(raw_body)
                rels_in = None
                explicit_id = raw_body.get("id")

            # Verify JSON:API relationships point to existing creatable parents if specified
            if rels_in:
                for rel_key, rel_val in rels_in.items():
                    if not isinstance(rel_val, dict):
                        continue
                    rel_data = rel_val.get("data")
                    if isinstance(rel_data, dict) and rel_data.get("id"):
                        rel_ent = self._resolve_entity_name(str(rel_data.get("type") or rel_key)) or rel_key
                        if self._is_entity_creatable(rel_ent):
                            if self._find_resource(rel_ent, str(rel_data["id"])) is None:
                                return 404, {"Content-Type": content_type}, self._format_error(
                                    op, 404, "RELATIONSHIP_NOT_FOUND", f"Related {rel_ent} '{rel_data['id']}' not found"
                                )
                            if parent_id is None and emeta.get("parent_entity") == rel_ent:
                                parent_entity = rel_ent
                                parent_id = str(rel_data["id"])

            # Quota constraint check (e.g. max_machines)
            ok_q, q_status, q_code, q_msg = self._check_quotas(entity_name, emeta, raw_body, envelope, parent_id)
            if not ok_q:
                return q_status, {"Content-Type": content_type}, self._format_error(op, q_status, q_code, q_msg)

            # Unique field check
            dup_field = self._check_unique_fields(entity_name, emeta.get("unique_fields") or [], attrs_in, parent_id)
            if dup_field:
                return 409, {"Content-Type": content_type}, self._format_error(
                    op, 409, "CONFLICT", f"Duplicate value for unique field '{dup_field}'"
                )

            # State machine initial validation
            sm = emeta.get("state_machine")
            if sm:
                sfield = sm.get("field_name", "status")
                if sfield in attrs_in and attrs_in[sfield] is not None:
                    allowed_states = set(sm.get("states") or [])
                    if allowed_states and attrs_in[sfield] not in allowed_states:
                        est = self._error_status_for_validation(op)
                        return est, {"Content-Type": content_type}, self._format_error(
                            op, est, "INVALID_STATE", f"Invalid initial state '{attrs_in[sfield]}'"
                        )

            now = utc_now_iso()
            res_id = explicit_id if explicit_id is not None else self._generate_id(entity_name, emeta, op)
            # Check duplicate explicit ID
            if explicit_id is not None and self._find_resource(entity_name, str(res_id), parent_id) is not None:
                return 409, {"Content-Type": content_type}, self._format_error(
                    op, 409, "CONFLICT", f"{entity_name} '{res_id}' already exists"
                )

            full_attrs = self._build_schema_defaults(attrs_in, emeta, op, res_id, now)
            wrapped = self._wrap_resource(res_id, full_attrs, entity_name, emeta, envelope, rels_in)
            etag = compute_etag(1, wrapped)
            status_val = full_attrs.get(sm.get("field_name", "status") if sm else "status")

            self.db.conn.execute(
                """
                INSERT INTO resources(
                    entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    entity_name,
                    str(res_id),
                    parent_entity,
                    parent_id,
                    str(status_val) if status_val is not None else None,
                    etag,
                    canonical_json_bytes(wrapped).decode("utf-8"),
                    now,
                    now,
                ),
            )

            # Queue signed webhook if creating message / event / status update
            if any(tok in entity_name.lower() for tok in ("message", "msg", "event", "update")) or any(
                tok in op.get("path_template", "").lower() for tok in ("/msg", "/messages", "/events")
            ):
                ep_id, ep_url, ep_secret = self._lookup_endpoint_info(parent_id)
                self._queue_webhook_delivery(
                    event_type=str(full_attrs.get("eventType") or f"{entity_name}.created"),
                    payload=wrapped,
                    endpoint_id=ep_id,
                    app_id=parent_id,
                    secret=ep_secret,
                    target_url=ep_url,
                )

            success_status = int(op.get("success_status", 201))
            if success_status not in (200, 201, 202):
                success_status = 201
            resp_body = {"data": wrapped} if envelope == "jsonapi" else wrapped
            return (
                success_status,
                {"Content-Type": content_type, "ETag": etag},
                canonical_json_bytes(resp_body),
            )

        # Helper for target ID extraction on retrieve/update/delete/action
        target_id: str | None = None
        ordered_params = self._infer_path_entity_params(op, path_params)
        if ordered_params:
            target_id = ordered_params[-1][1]

        # RETRIEVE
        if kind == "retrieve":
            # Special sub-resource retrieve: endpoint secret (e.g., /endpoint/{endpoint_id}/secret)
            tpl_low = op.get("path_template", "").lower()
            if tpl_low.endswith("/secret") and len(ordered_params) >= 1:
                ep_param_val = ordered_params[-1][1]
                ep_ent = self._resolve_entity_name(ordered_params[-1][2]) or "endpoint"
                row = self._find_resource(ep_ent, ep_param_val, parent_id)
                if row is None:
                    return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Endpoint not found")
                pdata = self._row_to_payload(row, op)
                sec_val = pdata.get("secret") or pdata.get("key") or f"whsec_{base64.b64encode(secrets.token_bytes(24)).decode('ascii')}"
                return 200, {"Content-Type": content_type, "ETag": row["etag"]}, canonical_json_bytes({"key": sec_val})

            if target_id is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Missing resource ID")
            row = self._find_resource(entity_name, target_id, parent_id)
            if row is None:
                return 404, {"Content-Type": content_type}, self._format_error(
                    op, 404, "NOT_FOUND", f"{entity_name} '{target_id}' not found"
                )
            payload_obj = self._row_to_payload(row, op)
            resp_body = {"data": payload_obj} if envelope == "jsonapi" else payload_obj
            return 200, {"Content-Type": content_type, "ETag": row["etag"]}, canonical_json_bytes(resp_body)

        # UPDATE (PUT / PATCH)
        if kind == "update":
            if target_id is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Missing resource ID")
            row = self._find_resource(entity_name, target_id, parent_id)
            if row is None:
                return 404, {"Content-Type": content_type}, self._format_error(
                    op, 404, "NOT_FOUND", f"{entity_name} '{target_id}' not found"
                )

            if_match = headers.get("if-match")
            if if_match is not None and not _etag_matches(if_match, row["etag"]):
                return 412, {"Content-Type": content_type}, self._format_error(
                    op, 412, "PRECONDITION_FAILED", f"ETag mismatch: expected {row['etag']}"
                )

            stored = json.loads(row["data_json"])
            cur_attrs = self._unwrap_data(stored, envelope)
            raw_body = body if isinstance(body, dict) else {}
            if envelope == "jsonapi":
                dsec = raw_body.get("data") if isinstance(raw_body.get("data"), dict) else raw_body
                new_attrs = dict(dsec.get("attributes") or {})
                new_rels = dsec.get("relationships") if isinstance(dsec.get("relationships"), dict) else cur_attrs.get("_relationships")
            else:
                new_attrs = dict(raw_body)
                new_rels = None

            if sm := emeta.get("state_machine"):
                sfield = sm.get("field_name", "status")
                if sfield in new_attrs and new_attrs[sfield] is not None:
                    ok_sm, sm_err = self._check_state_transition(emeta, cur_attrs.get(sfield), new_attrs[sfield])
                    if not ok_sm:
                        return 409, {"Content-Type": content_type}, self._format_error(op, 409, "INVALID_TRANSITION", sm_err)

            dup_field = self._check_unique_fields(entity_name, emeta.get("unique_fields") or [], new_attrs, parent_id, exclude_id=row["id"])
            if dup_field:
                return 409, {"Content-Type": content_type}, self._format_error(
                    op, 409, "CONFLICT", f"Duplicate value for unique field '{dup_field}'"
                )

            now = utc_now_iso()
            if op.get("method") == "PUT":
                merged = dict(new_attrs)
                for keep in ("createdAt", "created_at", "created", "secret"):
                    if keep in cur_attrs and keep not in merged:
                        merged[keep] = cur_attrs[keep]
                if sm:
                    sfield = sm.get("field_name", "status")
                    if sfield not in merged and sfield in cur_attrs:
                        merged[sfield] = cur_attrs[sfield]
            else:
                merged = dict(cur_attrs)
                merged.update(new_attrs)

            for ts_f in ("updatedAt", "updated_at", "updated"):
                if ts_f in cur_attrs or ts_f in merged:
                    merged[ts_f] = now

            final_id: Any = stored.get("id", row["id"])
            wrapped = self._wrap_resource(final_id, merged, row["entity_name"], emeta, envelope, new_rels)
            new_ver = int(row["version"]) + 1
            new_etag = compute_etag(new_ver, wrapped)
            status_val = merged.get(sm.get("field_name", "status") if sm else "status")

            self.db.conn.execute(
                """
                UPDATE resources
                SET status = ?, version = ?, etag = ?, data_json = ?, updated_at = ?
                WHERE entity_name = ? AND id = ?
                """,
                (
                    str(status_val) if status_val is not None else None,
                    new_ver,
                    new_etag,
                    canonical_json_bytes(wrapped).decode("utf-8"),
                    now,
                    row["entity_name"],
                    row["id"],
                ),
            )
            resp_body = {"data": wrapped} if envelope == "jsonapi" else wrapped
            return 200, {"Content-Type": content_type, "ETag": new_etag}, canonical_json_bytes(resp_body)

        # DELETE
        if kind == "delete":
            if target_id is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Missing resource ID")
            row = self._find_resource(entity_name, target_id, parent_id)
            if row is None:
                return 404, {"Content-Type": content_type}, self._format_error(
                    op, 404, "NOT_FOUND", f"{entity_name} '{target_id}' not found"
                )
            if_match = headers.get("if-match")
            if if_match is not None and not _etag_matches(if_match, row["etag"]):
                return 412, {"Content-Type": content_type}, self._format_error(
                    op, 412, "PRECONDITION_FAILED", f"ETag mismatch: expected {row['etag']}"
                )
            self._cascade_delete(row["entity_name"], row["id"])
            success_status = int(op.get("success_status", 204))
            if success_status == 204:
                return 204, {}, b""
            return 200, {"Content-Type": content_type}, canonical_json_bytes({"id": row["id"], "deleted": True})

        # ACTION
        return self._execute_action(op, emeta, path_params, ordered_params, parent_id, body)

    def _cascade_delete(self, entity_name: str, res_id: str) -> None:
        children = self.db.conn.execute(
            "SELECT entity_name, id FROM resources WHERE parent_entity = ? AND parent_id = ?",
            (entity_name, res_id),
        ).fetchall()
        for ch in children:
            self._cascade_delete(ch["entity_name"], ch["id"])
        self.db.conn.execute("DELETE FROM resources WHERE entity_name = ? AND id = ?", (entity_name, res_id))

    def _lookup_endpoint_info(self, app_id: str | None) -> tuple[str | None, str | None, str | None]:
        rows = self.db.conn.execute("SELECT id, parent_id, data_json FROM resources WHERE entity_name LIKE '%endpoint%'").fetchall()
        for r in rows:
            if app_id and r["parent_id"] not in (None, app_id):
                continue
            try:
                d = json.loads(r["data_json"])
            except Exception:
                continue
            attrs = d.get("attributes") if isinstance(d.get("attributes"), dict) else d
            sec = None
            if isinstance(attrs.get("secret"), str) and attrs["secret"]:
                sec = attrs["secret"]
            elif isinstance(attrs.get("key"), str) and attrs["key"]:
                sec = attrs["key"]
            url = attrs.get("url") if isinstance(attrs.get("url"), str) else None
            return str(r["id"]), url, sec
        return None, None, None

    def _execute_action(
        self,
        op: dict[str, Any],
        emeta: dict[str, Any],
        path_params: dict[str, str],
        ordered_params: list[tuple[str, str, str]],
        parent_id: str | None,
        body: Any,
    ) -> tuple[int, dict[str, str], bytes]:
        envelope = op.get("envelope_mode", "flat")
        content_type = op.get("content_type", "application/json")
        entity_name = op.get("entity_name") or "resource"
        tpl_low = op.get("path_template", "").lower()
        action_name = (op.get("action_name") or tpl_low.strip("/").split("/")[-1]).lower()
        raw_body = body if isinstance(body, dict) else {}

        # 1. Validate / Validate-Key
        if "validate" in action_name or "validate-key" in tpl_low:
            return self._handle_validate_license(op, entity_name, ordered_params, parent_id, raw_body)

        # 2. Secret / Token Rotation
        if "rotate" in action_name or tpl_low.endswith("/rotate"):
            target_row = self._find_action_target_row(entity_name, ordered_params, parent_id)
            if target_row is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Target resource not found")
            stored = json.loads(target_row["data_json"])
            cur_attrs = self._unwrap_data(stored, envelope)
            if "secret" in tpl_low:
                new_sec = f"whsec_{base64.b64encode(secrets.token_bytes(24)).decode('ascii')}"
                sec_key = "secret"
            else:
                new_sec = f"tok_{secrets.token_hex(16)}"
                sec_key = "token"
            cur_attrs[sec_key] = new_sec
            if "key" in cur_attrs:
                cur_attrs["key"] = new_sec
            now = utc_now_iso()
            if "updatedAt" in cur_attrs:
                cur_attrs["updatedAt"] = now
            wrapped = self._wrap_resource(stored.get("id", target_row["id"]), cur_attrs, target_row["entity_name"], emeta, envelope)
            new_ver = int(target_row["version"]) + 1
            new_etag = compute_etag(new_ver, wrapped)
            self.db.conn.execute(
                "UPDATE resources SET version = ?, etag = ?, data_json = ?, updated_at = ? WHERE entity_name = ? AND id = ?",
                (new_ver, new_etag, canonical_json_bytes(wrapped).decode("utf-8"), now, target_row["entity_name"], target_row["id"]),
            )
            if int(op.get("success_status", 200)) == 204:
                return 204, {"ETag": new_etag}, b""
            # Match Svix EndpointSecretOut (`{"key": ...}`) or token response
            rs200 = (op.get("response_schemas") or {}).get("200") or {}
            rprops = rs200.get("properties") or {}
            if "key" in rprops or "secret" in tpl_low:
                return 200, {"Content-Type": content_type, "ETag": new_etag}, canonical_json_bytes({"key": new_sec})
            return 200, {"Content-Type": content_type, "ETag": new_etag}, canonical_json_bytes({"token": new_sec})

        # 3. State transition verbs (suspend / ban / revoke / reinstate / unban / activate / resolve)
        state_verb_map = {
            "suspend": "suspended",
            "ban": "banned",
            "revoke": "revoked",
            "reinstate": "active",
            "unban": "active",
            "activate": "active",
            "resolve": "resolved",
        }
        target_state = op.get("state_transition_target")
        if not target_state:
            for verb, st in state_verb_map.items():
                if verb in action_name:
                    target_state = st
                    break

        if target_state is not None:
            target_row = self._find_action_target_row(entity_name, ordered_params, parent_id)
            if target_row is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "Target resource not found")
            target_emeta = self.entities.get(target_row["entity_name"]) or emeta
            stored = json.loads(target_row["data_json"])
            cur_attrs = self._unwrap_data(stored, envelope)
            sm = target_emeta.get("state_machine") or {
                "field_name": "status",
                "states": ["active", "suspended", "revoked", "banned", "resolved"],
                "allowed_transitions": {
                    "active": ["suspended", "revoked", "banned", "resolved"],
                    "suspended": ["active", "revoked", "banned"],
                    "banned": ["active", "revoked"],
                    "revoked": [],
                    "resolved": [],
                },
                "terminal_states": ["revoked", "resolved"],
            }
            sfield = sm.get("field_name", "status")
            cur_state = cur_attrs.get(sfield) or target_row["status"]
            state_case_map = {str(s).lower(): str(s) for s in (sm.get("states") or [])}
            if target_state.lower() in state_case_map:
                target_state = state_case_map[target_state.lower()]
            tmp_meta = dict(target_emeta, state_machine=sm)
            ok_sm, sm_err = self._check_state_transition(tmp_meta, cur_state, target_state, is_explicit_action=True)
            if not ok_sm:
                return 409, {"Content-Type": content_type}, self._format_error(op, 409, "INVALID_TRANSITION", sm_err)
            cur_attrs[sfield] = target_state
            now = utc_now_iso()
            for ts_f in ("updatedAt", "updated_at", "updated"):
                if ts_f in cur_attrs:
                    cur_attrs[ts_f] = now
            wrapped = self._wrap_resource(stored.get("id", target_row["id"]), cur_attrs, target_row["entity_name"], target_emeta, envelope)
            new_ver = int(target_row["version"]) + 1
            new_etag = compute_etag(new_ver, wrapped)
            self.db.conn.execute(
                "UPDATE resources SET status = ?, version = ?, etag = ?, data_json = ?, updated_at = ? WHERE entity_name = ? AND id = ?",
                (target_state, new_ver, new_etag, canonical_json_bytes(wrapped).decode("utf-8"), now, target_row["entity_name"], target_row["id"]),
            )
            resp_body = {"data": wrapped} if envelope == "jsonapi" else wrapped
            return 200, {"Content-Type": content_type, "ETag": new_etag}, canonical_json_bytes(resp_body)

        # 4. Trigger / Run / Update / Resend / Replay actions
        target_row = self._find_action_target_row(entity_name, ordered_params, parent_id)
        if ordered_params and target_row is None:
            # Verify whether the path had an entity-identifying param (other than non-creatable tenant account)
            last_pname, last_pval, last_ent = ordered_params[-1]
            resolved_last = self._resolve_entity_name(last_ent) or last_ent
            if self._is_entity_creatable(resolved_last):
                return 404, {"Content-Type": content_type}, self._format_error(
                    op, 404, "NOT_FOUND", f"{resolved_last} '{last_pval}' not found"
                )

        if any(tok in action_name for tok in ("trigger", "run", "update", "resend", "replay")) or any(
            tok in tpl_low for tok in ("/trigger", "/run", "/update", "/resend", "/replay")
        ):
            now = utc_now_iso()
            run_id = f"run_{uuid.uuid4().hex[:12]}"
            parent_ref_id = target_row["id"] if target_row is not None else parent_id
            parent_ref_ent = target_row["entity_name"] if target_row is not None else entity_name

            # If status update is present (e.g. /status_report/{id}/update), enforce parent state machine!
            if target_row is not None and isinstance(raw_body.get("status"), str):
                p_emeta = self.entities.get(target_row["entity_name"]) or emeta
                p_stored = json.loads(target_row["data_json"])
                p_attrs = self._unwrap_data(p_stored, envelope)
                if p_emeta.get("state_machine"):
                    ok_sm, sm_err = self._check_state_transition(p_emeta, target_row["status"], raw_body["status"])
                    if not ok_sm:
                        return 409, {"Content-Type": content_type}, self._format_error(op, 409, "INVALID_TRANSITION", sm_err)
                p_attrs["status"] = raw_body["status"]
                p_wrapped = self._wrap_resource(p_stored.get("id", target_row["id"]), p_attrs, target_row["entity_name"], p_emeta, envelope)
                p_ver = int(target_row["version"]) + 1
                self.db.conn.execute(
                    "UPDATE resources SET status = ?, version = ?, etag = ?, data_json = ?, updated_at = ? WHERE entity_name = ? AND id = ?",
                    (raw_body["status"], p_ver, compute_etag(p_ver, p_wrapped), canonical_json_bytes(p_wrapped).decode("utf-8"), now, target_row["entity_name"], target_row["id"]),
                )

            # Record child run/update record
            child_entity = entity_name if target_row is None or entity_name != target_row["entity_name"] else f"{entity_name}_event"
            child_record = dict(raw_body)
            child_record.update({"id": run_id, "parentId": parent_ref_id, "action": action_name, "createdAt": now})
            self.db.conn.execute(
                """
                INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    child_entity,
                    run_id,
                    parent_ref_ent,
                    parent_ref_id,
                    str(raw_body.get("status") or "triggered"),
                    compute_etag(1, child_record),
                    canonical_json_bytes(child_record).decode("utf-8"),
                    now,
                    now,
                ),
            )

            ep_id, ep_url, ep_secret = self._lookup_endpoint_info(parent_id or parent_ref_id)
            wh_info = self._queue_webhook_delivery(
                event_type=f"{parent_ref_ent}.{action_name}",
                payload=child_record,
                endpoint_id=ep_id or parent_ref_id,
                app_id=parent_id,
                secret=ep_secret,
                target_url=ep_url,
            )
            child_record["webhook"] = wh_info
            success_status = int(op.get("success_status", 200))
            if success_status == 204:
                return 204, {}, b""
            return success_status, {"Content-Type": content_type}, canonical_json_bytes(child_record)

        # Generic action fallback
        success_status = int(op.get("success_status", 200))
        if success_status == 204:
            return 204, {}, b""
        if target_row is not None:
            return success_status, {"Content-Type": content_type, "ETag": target_row["etag"]}, canonical_json_bytes(
                self._row_to_payload(target_row, op)
            )
        return success_status, {"Content-Type": content_type}, canonical_json_bytes({"ok": True, "action": action_name})

    def _find_action_target_row(
        self, entity_name: str, ordered_params: list[tuple[str, str, str]], parent_id: str | None
    ) -> sqlite3.Row | None:
        if not ordered_params:
            return None
        # Try most specific param matching entity_name, else last creatable param
        for _pname, pval, ent_guess in reversed(ordered_params):
            resolved = self._resolve_entity_name(ent_guess) or ent_guess
            if resolved == entity_name or resolved.startswith(entity_name) or entity_name.startswith(resolved):
                row = self._find_resource(resolved, pval)
                if row is not None:
                    return row
        for _pname, pval, ent_guess in reversed(ordered_params):
            resolved = self._resolve_entity_name(ent_guess) or ent_guess
            if self._is_entity_creatable(resolved):
                row = self._find_resource(resolved, pval)
                if row is not None:
                    return row
        return None

    def _handle_validate_license(
        self,
        op: dict[str, Any],
        entity_name: str,
        ordered_params: list[tuple[str, str, str]],
        parent_id: str | None,
        raw_body: dict[str, Any],
    ) -> tuple[int, dict[str, str], bytes]:
        envelope = op.get("envelope_mode", "flat")
        content_type = op.get("content_type", "application/json")
        meta_in = raw_body.get("meta") if isinstance(raw_body.get("meta"), dict) else raw_body
        nonce = meta_in.get("nonce")
        now_iso = utc_now_iso()

        lic_row: sqlite3.Row | None = None
        if ordered_params and any("license" in p[0].lower() or "license" in p[2].lower() for p in ordered_params):
            # Path-targeted /licenses/{license}/actions/validate
            for pname, pval, ent_guess in reversed(ordered_params):
                if "license" in pname.lower() or "license" in ent_guess.lower() or pname == "id":
                    lic_row = self._find_resource("license", pval, parent_id) or self._find_resource(entity_name, pval, parent_id)
                    break
            if lic_row is None:
                return 404, {"Content-Type": content_type}, self._format_error(op, 404, "NOT_FOUND", "License not found")
        else:
            # Key-targeted /licenses/actions/validate-key
            key_val = meta_in.get("key") or raw_body.get("key")
            if not key_val:
                est = self._error_status_for_validation(op)
                return est, {"Content-Type": content_type}, self._format_error(op, est, "MISSING_KEY", "License key is required")
            rows = self.db.conn.execute(
                "SELECT * FROM resources WHERE entity_name LIKE '%license%'"
            ).fetchall()
            for r in rows:
                if parent_id is not None and r["parent_id"] not in (None, parent_id):
                    continue
                d = json.loads(r["data_json"])
                attrs = d.get("attributes") if isinstance(d.get("attributes"), dict) else d
                if attrs.get("key") == key_val:
                    lic_row = r
                    break

        if lic_row is None:
            meta_resp: dict[str, Any] = {"ts": now_iso, "valid": False, "code": "NOT_FOUND", "detail": "is not found"}
            if nonce is not None:
                meta_resp["nonce"] = nonce
            if envelope == "jsonapi":
                return 200, {"Content-Type": content_type}, canonical_json_bytes({"meta": meta_resp, "data": None})
            return 200, {"Content-Type": content_type}, canonical_json_bytes(meta_resp)

        lic_data = json.loads(lic_row["data_json"])
        attrs = lic_data.get("attributes") if isinstance(lic_data.get("attributes"), dict) else lic_data
        status = str(attrs.get("status") or lic_row["status"] or "active").lower()
        expiry = attrs.get("expiry") or attrs.get("expires_at") or attrs.get("expiresAt")

        valid = True
        code = "VALID"
        detail = "is valid"
        if status in ("suspended", "revoked", "banned", "inactive"):
            valid = False
            code = status.upper()
            detail = f"is {status}"
        elif isinstance(expiry, str) and expiry and expiry <= now_iso:
            valid = False
            code = "EXPIRED"
            detail = "is expired"

        meta_resp = {"ts": now_iso, "valid": valid, "code": code, "detail": detail}
        if nonce is not None:
            meta_resp["nonce"] = nonce
        if envelope == "jsonapi":
            return 200, {"Content-Type": content_type}, canonical_json_bytes({"meta": meta_resp, "data": lic_data})
        flat_resp = dict(meta_resp)
        flat_resp["license"] = lic_data
        return 200, {"Content-Type": content_type}, canonical_json_bytes(flat_resp)

    # ------------------------------------------------------------------
    # Full HTTP Request Dispatch (Rate Limit -> Auth -> Validation -> Idempotency)
    # ------------------------------------------------------------------
    def handle_request(
        self,
        method: str,
        raw_target: str,
        raw_headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        headers = {k.lower(): v for k, v in raw_headers.items()}
        parsed = urllib.parse.urlsplit(raw_target)
        path = self._norm_path(parsed.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        # 1. Built-in health & OpenAPI discovery
        m_upper = method.upper()
        if path in ("/healthz", "/openapi.json") and m_upper == "OPTIONS":
            return 204, {"Allow": "GET, HEAD, OPTIONS"}, b""
        if m_upper in ("GET", "HEAD") and path == "/healthz":
            return 200, {"Content-Type": "application/json"}, canonical_json_bytes(
                {
                    "status": "ok",
                    "spec_id": self.contract.get("spec_id"),
                    "title": self.contract.get("title"),
                    "version": self.contract.get("version"),
                    "automaton_digest": self.contract.get("automaton_digest"),
                }
            )

        if m_upper in ("GET", "HEAD") and path == "/openapi.json":
            paths_obj: dict[str, Any] = {}
            for op in self.operations:
                p = op.get("path_template", "/")
                m = op.get("method", "GET").lower()
                paths_obj.setdefault(p, {})[m] = {
                    "operationId": op.get("op_id"),
                    "summary": op.get("summary") or op.get("op_id"),
                    "responses": {str(op.get("success_status", 200)): {"description": "Success"}},
                }
            doc = {
                "openapi": "3.1.0",
                "info": {"title": self.contract.get("title", "Cleanroom API"), "version": self.contract.get("version", "1.0.0")},
                "x-spec-id": self.contract.get("spec_id"),
                "x-automaton-digest": self.contract.get("automaton_digest"),
                "paths": paths_obj,
            }
            return 200, {"Content-Type": "application/json"}, canonical_json_bytes(doc)

        # 2. Internal cleanroom webhook inspection / delivery trigger endpoints
        if path in ("/_cleanroom/webhooks", "/_cleanroom/webhooks/deliver"):
            if not self._authenticate(headers, query):
                return 401, {"Content-Type": "application/json"}, self._format_error(None, 401, "UNAUTHORIZED", "Missing or invalid credentials")
            if path == "/_cleanroom/webhooks" and method.upper() == "GET":
                with self.db.lock:
                    rows = self.db.conn.execute("SELECT * FROM webhook_deliveries ORDER BY created_at ASC").fetchall()
                return 200, {"Content-Type": "application/json"}, canonical_json_bytes({"data": [dict(r) for r in rows]})
            if path == "/_cleanroom/webhooks/deliver" and method.upper() == "POST":
                try:
                    req_obj = strict_json_loads(raw_body.decode("utf-8")) if raw_body else {}
                except Exception:
                    return 400, {"Content-Type": "application/json"}, self._format_error(None, 400, "INVALID_JSON", "Malformed JSON body")
                if not isinstance(req_obj, dict):
                    return 400, {"Content-Type": "application/json"}, self._format_error(None, 400, "INVALID_JSON", "Expected JSON object body")
                d_status, d_payload = self._deliver_webhook(
                    delivery_id=req_obj.get("delivery_id"),
                    simulate_status=req_obj.get("simulate_status"),
                    target_url=req_obj.get("target_url"),
                    deliver_live=bool(req_obj.get("deliver_live", False)),
                )
                return d_status, {"Content-Type": "application/json"}, canonical_json_bytes(d_payload)
            return 405, {"Content-Type": "application/json"}, self._format_error(None, 405, "METHOD_NOT_ALLOWED", "Method not allowed")

        # 3. Route match
        op, path_params, allowed_methods = self.match_route(method, path)
        if op is None:
            if allowed_methods:
                if method.upper() == "OPTIONS":
                    return 204, {"Allow": ", ".join(allowed_methods)}, b""
                return 405, {"Content-Type": "application/json", "Allow": ", ".join(allowed_methods)}, self._format_error(
                    None, 405, "METHOD_NOT_ALLOWED", f"Method {method} not allowed for {path}"
                )
            return 404, {"Content-Type": "application/json"}, self._format_error(
                None, 404, "ROUTE_NOT_FOUND", f"No route matches {method} {path}"
            )

        # 4. Rate limiter
        rl_headers: dict[str, str] = {}
        if op.get("kind") != "health":
            allowed, lim, rem, retry_after = self.limiter.consume()
            lim_hdr = self.rate_limit_contract.get("limit_header", "X-RateLimit-Limit")
            rem_hdr = self.rate_limit_contract.get("remaining_header", "X-RateLimit-Remaining")
            rst_hdr = self.rate_limit_contract.get("reset_header", "X-RateLimit-Reset")
            rl_headers = {
                lim_hdr: str(lim),
                rem_hdr: str(rem),
                rst_hdr: str(int(time.time()) + 60),
            }
            if not allowed:
                rl_headers["Retry-After"] = str(retry_after)
                rl_headers["Content-Type"] = op.get("content_type", "application/json")
                return 429, rl_headers, self._format_error(op, 429, "RATE_LIMIT_EXCEEDED", "Too many requests")

        # 5. Fail-closed Auth
        if op.get("requires_auth", True) and not self._authenticate(headers, query):
            err_hdrs = dict(rl_headers)
            err_hdrs["Content-Type"] = op.get("content_type", "application/json")
            err_hdrs["WWW-Authenticate"] = 'Bearer realm="cleanroom"'
            return 401, err_hdrs, self._format_error(op, 401, "UNAUTHORIZED", "Authentication required or invalid credentials")

        # 6. Path & query parameter validation
        coerced_query: dict[str, Any] = {}
        val_status = self._error_status_for_validation(op)
        pag = op.get("pagination") or {}
        cursor_param = pag.get("cursor_param") if pag.get("style") == "cursor_iterator" else None

        for pspec in op.get("path_params") or []:
            pname = pspec.get("name", "")
            if pname in path_params:
                ok_p, pval, perr = coerce_param_value([path_params[pname]], pspec.get("schema_def"))
                if not ok_p:
                    eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                    return val_status, eh, self._format_error(op, val_status, "INVALID_PATH_PARAM", perr, [{"path": f"$.path.{pname}", "code": "INVALID_PARAM", "message": perr}])
                path_params[pname] = str(pval)

        for qspec in op.get("query_params") or []:
            qname = qspec.get("name", "")
            raw_vals = query.get(qname)
            if not raw_vals:
                if qspec.get("required"):
                    eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                    return val_status, eh, self._format_error(op, val_status, "MISSING_QUERY_PARAM", f"Missing required query param '{qname}'", [{"path": f"$.query.{qname}", "code": "REQUIRED_PARAM", "message": f"Missing '{qname}'"}])
                continue
            if cursor_param and qname == cursor_param:
                # Allow valid opaque base64 cursors (or nullable empty) directly; invalid tokens are checked in list handler
                coerced_query[qname] = raw_vals[-1]
                continue
            ok_q, qval, qerr = coerce_param_value(raw_vals, qspec.get("schema_def"))
            if not ok_q:
                eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                return val_status, eh, self._format_error(op, val_status, "INVALID_QUERY_PARAM", qerr, [{"path": f"$.query.{qname}", "code": "INVALID_PARAM", "message": qerr}])
            coerced_query[qname] = qval

        for qk, qv in query.items():
            if qk not in coerced_query and qv:
                coerced_query[qk] = qv[-1]

        # 7. Request Body Parsing & Strict JSON Schema Validation
        parsed_body: Any = None
        if raw_body:
            try:
                parsed_body = strict_json_loads(raw_body.decode("utf-8"))
            except Exception as exc:
                eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                return 400, eh, self._format_error(op, 400, "INVALID_JSON", f"Malformed JSON payload: {exc}")

        if op.get("kind") != "graphql" and op.get("method") in ("POST", "PUT", "PATCH"):
            req_schema = op.get("request_schema")
            if req_schema:
                body_to_validate = parsed_body if raw_body else {}
                if not raw_body and not (req_schema.get("required") or []):
                    body_to_validate = {}
                schema_errs = validate_json_schema(body_to_validate, req_schema, "$")
                if schema_errs:
                    eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                    return val_status, eh, self._format_error(
                        op, val_status, "VALIDATION_ERROR", schema_errs[0]["message"], schema_errs
                    )
            elif raw_body and not isinstance(parsed_body, dict):
                eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                return val_status, eh, self._format_error(
                    op, val_status, "VALIDATION_ERROR", f"Expected JSON object payload, got {type(parsed_body).__name__}"
                )

        # 8. Atomic Idempotency-Key & SQLite Execution
        idem_key = headers.get("idempotency-key", "").strip()
        is_mutating = op.get("method") in ("POST", "PUT", "PATCH", "DELETE")
        body_hash = sha256_hex(canonical_json_bytes(parsed_body) if parsed_body is not None else b"")

        with self.db.lock:
            self.db.conn.execute("BEGIN IMMEDIATE")
            try:
                if idem_key and is_mutating:
                    existing = self.db.conn.execute(
                        "SELECT body_hash, status_code, headers_json, response_body FROM idempotency_records WHERE idempotency_key = ? AND method = ? AND path = ?",
                        (idem_key, method.upper(), path),
                    ).fetchone()
                    if existing is not None:
                        self.db.conn.execute("ROLLBACK")
                        if existing["body_hash"] != body_hash:
                            eh = dict(rl_headers, **{"Content-Type": op.get("content_type", "application/json")})
                            return 409, eh, self._format_error(
                                op, 409, "IDEMPOTENCY_CONFLICT", "Idempotency-Key reused with a different request payload"
                            )
                        replayed_hdrs = json.loads(existing["headers_json"])
                        replayed_hdrs.update(rl_headers)
                        replayed_hdrs["Idempotent-Replayed"] = "true"
                        return int(existing["status_code"]), replayed_hdrs, bytes(existing["response_body"])

                status_code, resp_hdrs, resp_bytes = self._execute_op(op, path_params, coerced_query, headers, parsed_body)

                if idem_key and is_mutating and 200 <= status_code < 300:
                    self.db.conn.execute(
                        """
                        INSERT INTO idempotency_records(
                            idempotency_key, method, path, body_hash, status_code, headers_json, response_body, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            idem_key,
                            method.upper(),
                            path,
                            body_hash,
                            status_code,
                            json.dumps(resp_hdrs, sort_keys=True),
                            sqlite3.Binary(resp_bytes),
                            utc_now_iso(),
                        ),
                    )
                self.db.conn.execute("COMMIT")
            except Exception as exc:
                self.db.conn.execute("ROLLBACK")
                eh = dict(rl_headers, **{"Content-Type": "application/json"})
                return 500, eh, self._format_error(op, 500, "INTERNAL_ERROR", f"Internal server error: {exc}")

        merged_hdrs = dict(rl_headers)
        merged_hdrs.update(resp_hdrs)
        return status_code, merged_hdrs, resp_bytes


class CleanRoomHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], runtime: CleanRoomRuntime) -> None:
        self.runtime = runtime
        super().__init__(server_address, CleanRoomRequestHandler)


class CleanRoomRequestHandler(http.server.BaseHTTPRequestHandler):
    server: CleanRoomHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _dispatch(self) -> None:
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is not None:
            try:
                content_len = int(raw_cl)
            except ValueError:
                content_len = -1
            if content_len < 0:
                payload = canonical_json_bytes({"code": "INVALID_CONTENT_LENGTH", "message": "Invalid Content-Length header"})
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)
                return
        else:
            content_len = 0
        if content_len > 10 * 1024 * 1024:
            payload = canonical_json_bytes({"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds 10MB"})
            self.send_response(413)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            return

        raw_body = self.rfile.read(content_len) if content_len > 0 else b""
        hdr_dict = {k: v for k, v in self.headers.items()}
        status, resp_hdrs, resp_bytes = self.server.runtime.handle_request(self.command, self.path, hdr_dict, raw_body)

        self.send_response(status)
        for hk, hv in resp_hdrs.items():
            self.send_header(hk, hv)
        if status != 204 and "Content-Length" not in resp_hdrs:
            self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()
        if status != 204 and self.command != "HEAD" and resp_bytes:
            self.wfile.write(resp_bytes)

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    db_path: Path | None = None,
    api_key: str | None = None,
    rate_limit_rpm: int = 6000,
    rate_limit_burst: int | None = None,
    contract_path: Path | None = None,
) -> tuple[CleanRoomHTTPServer, CleanRoomDatabase]:
    cpath = contract_path or CONTRACT_PATH
    contract = json.loads(cpath.read_text(encoding="utf-8"))
    eff_key = api_key or os.environ.get("CLEANROOM_API_KEY") or "dev-cleanroom-key"
    eff_db = db_path or (ROOT_DIR / "cleanroom.db")

    env_burst = os.environ.get("CLEANROOM_RATE_LIMIT_BURST")
    if rate_limit_burst is not None:
        eff_burst = rate_limit_burst
    elif env_burst and env_burst.isdigit():
        eff_burst = int(env_burst)
    else:
        eff_burst = max(int((contract.get("rate_limit_contract") or {}).get("burst", 120)), 120)

    db = CleanRoomDatabase(eff_db, eff_key)
    limiter = TokenBucketLimiter(rpm=rate_limit_rpm, burst=eff_burst)
    runtime = CleanRoomRuntime(contract, db, limiter)
    srv = CleanRoomHTTPServer((host, port), runtime)
    return srv, db


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Clean-room zero-dependency EFSM API server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default=str(ROOT_DIR / "cleanroom.db"))
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--rate-limit-rpm", type=int, default=6000)
    parser.add_argument("--rate-limit-burst", type=int, default=None)
    parser.add_argument("--contract", default=str(CONTRACT_PATH))
    args = parser.parse_args(argv)

    srv, db = create_server(
        host=args.host,
        port=args.port,
        db_path=Path(args.db),
        api_key=args.api_key,
        rate_limit_rpm=args.rate_limit_rpm,
        rate_limit_burst=args.rate_limit_burst,
        contract_path=Path(args.contract),
    )
    actual_port = srv.server_address[1]
    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::", "") else args.host
    if threading.current_thread() is threading.main_thread():
        def _handle_sigterm(_signum: int, _frame: Any) -> None:
            threading.Thread(target=srv.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, _handle_sigterm)
    print(f"LISTENING http://{display_host}:{actual_port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
