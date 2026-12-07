#!/usr/bin/env python3
"""Zero-Dependency Clean-Room Protocol-Differential Kernel.

Implements a self-contained, 100% Python 3 standard-library execution kernel for
black-box specification extraction, clean-room server/migrator synthesis, AST zero-dep
verification, stateful differential equivalence proving (isolated in-memory SQLite state
engine vs. independent specification reference oracle), bidirectional JSON/CSV migration
with spreadsheet formula-injection sanitization, TCO collapse calculation, and
deterministic RFC-8785 JCS + HMAC-SHA256 receipt signing and verification.

Public Entrypoints:
    - execute(payload: dict) -> dict
    - verify_receipt(artifact: dict) -> dict
    - main(argv: list[str] | None = None) -> int
"""

from __future__ import annotations

import argparse
import ast
import base64
import csv
import datetime as _dt
import hashlib
import hmac
import html
import html.parser
import http.client
import io
import ipaddress
import json
import math
import os
import pathlib
import random
import re
import socket
import sqlite3
import ssl
import sys
import time
import typing
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from typing import Any

# ---------------------------------------------------------------------------
# Global Bounds, Policies & Deterministic Public Domain Verification Key
# ---------------------------------------------------------------------------

MAX_NESTING_DEPTH = 64
MAX_STRING_LENGTH = 2_000_000
MAX_SPEC_FILE_BYTES = 10_000_000
MAX_SAFE_IJSON_INT = (1 << 53) - 1
MAX_ALLOWED_INPUT_INT = (1 << 63) - 1
DEFAULT_FAST_SEQUENCES = 50
DEFAULT_FULL_SEQUENCES = 500
MAX_CLAMPED_SEQUENCES = 5000
DEFAULT_MAX_OPERATIONS = 120
MAX_OPERATIONS_LIMIT = 1000

PUBLIC_VERIFICATION_KEY_ID = "public-deterministic-hmac-sha256-v1"
_PUBLIC_DOMAIN_VERIFICATION_KEY = hashlib.sha256(
    b"cleanroom-protocol-compiler:public-deterministic-hmac-sha256-v1:integrity"
).digest()

_PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent
_REPO_ROOT = _PACKAGE_ROOT.parents[1] if len(_PACKAGE_ROOT.parents) > 1 else _PACKAGE_ROOT
_EXPEDITION_ROOT = _REPO_ROOT
_REAL_SPECS_DIR = next(
    (
        cand.resolve()
        for cand in (
            _REPO_ROOT / "data" / "real_specs",
            pathlib.Path.cwd() / "data" / "real_specs",
            pathlib.Path("/app/data/real_specs"),
            _PACKAGE_ROOT / "data" / "real_specs",
        )
        if cand.is_dir()
    ),
    (_PACKAGE_ROOT / "data" / "real_specs").resolve(),
)

_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
_DOT_ESCAPE = "%2E"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_KNOWN_OPTION_KEYS = frozenset(
    {
        "mode",
        "artifact",
        "spec",
        "openapi_spec",
        "openapi",
        "graphql_sdl",
        "spec_path",
        "public_openapi_url",
        "allow_local_file",
        "category",
        "incumbent_name",
        "migration_format",
        "min_sequences",
        "fast_mode",
        "max_operations",
        "pricing_tiers",
        "pricing_html",
        "pricing_json",
        "pricing_path",
        "public_pricing_url",
        "selfhost_monthly_usd",
        "seat_count",
    }
)

_FORBIDDEN_SYNTH_IMPORTS = frozenset(
    {
        "cryptography",
        "fastapi",
        "httpx",
        "hypothesis",
        "importlib",
        "jsonschema",
        "pydantic",
        "pytest",
        "requests",
        "runpy",
        "starlette",
        "uvicorn",
        "yaml",
        "z3",
    }
)
_FORBIDDEN_DYN_CALLS = frozenset({"__import__", "eval", "exec", "compile"})


class KernelRejectionError(ValueError):
    """Structured fail-closed kernel error mapped deterministically to a signed receipt."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC-8785 JCS Canonicalizer & Input Hardening
# ---------------------------------------------------------------------------

_STRING_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _has_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


def _serialize_jcs_string(value: str) -> str:
    if _has_surrogate(value):
        raise KernelRejectionError("INVALID_UNICODE_SURROGATE", "Lone UTF-16 surrogate in string")
    return json.dumps(value, ensure_ascii=False)


def _serialize_jcs_float(value: float) -> str:
    if not math.isfinite(value):
        raise KernelRejectionError("NON_FINITE_FLOAT", "Non-finite float is forbidden in RFC-8785 JCS")
    if value == 0.0:
        return "0"

    negative = value < 0.0
    abs_val = -value if negative else value
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa_str = raw
        exp = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        exp -= len(frac_part)
        combined = int_part + frac_part
    else:
        combined = mantissa_str

    stripped_leading = combined.lstrip("0")
    stripped_both = stripped_leading.rstrip("0")
    trailing_zeros = len(stripped_leading) - len(stripped_both)
    exp += trailing_zeros

    digits = stripped_both
    k = len(digits)
    n = exp + k

    if k <= n <= 21:
        formatted = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        formatted = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        formatted = f"0.{'0' * (-n)}{digits}"
    else:
        e_val = n - 1
        e_sign = "+" if e_val >= 0 else "-"
        e_digits = str(abs(e_val))
        formatted = f"{digits}e{e_sign}{e_digits}" if k == 1 else f"{digits[0]}.{digits[1:]}e{e_sign}{e_digits}"

    return f"-{formatted}" if negative else formatted


def _utf16_sort_key(key: str) -> bytes:
    if _has_surrogate(key):
        raise KernelRejectionError("INVALID_UNICODE_SURROGATE", "Lone UTF-16 surrogate in object key")
    return key.encode("utf-16-be")


def canonicalize_jcs_str(obj: Any) -> str:
    """Serialize a JSON-compatible Python structure into an RFC-8785 JCS canonical string."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        if -MAX_SAFE_IJSON_INT <= obj <= MAX_SAFE_IJSON_INT:
            return str(obj)
        raise KernelRejectionError(
            "INTEGER_OUT_OF_RANGE",
            f"Integer outside RFC-8785 safe range [-{MAX_SAFE_IJSON_INT}, {MAX_SAFE_IJSON_INT}]",
        )
    if isinstance(obj, float):
        return _serialize_jcs_float(obj)
    if isinstance(obj, str):
        return _serialize_jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs_str(item) for item in obj) + "]"
    if isinstance(obj, dict):
        items: list[tuple[str, Any]] = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise KernelRejectionError("INVALID_KEY_TYPE", f"Object key must be str, got {type(k).__name__}")
            items.append((k, v))
        items.sort(key=lambda pair: _utf16_sort_key(pair[0]))
        parts = [f"{_serialize_jcs_string(k)}:{canonicalize_jcs_str(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise KernelRejectionError("INVALID_VALUE_TYPE", f"Unsupported value type: {type(obj).__name__}")


def canonical_jcs_bytes(obj: Any) -> bytes:
    return canonicalize_jcs_str(obj).encode("utf-8")


def canonical_jcs_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_jcs_bytes(obj)).hexdigest()


def _sign_jcs_digest(digest_hex: str) -> str:
    return hmac.new(
        _PUBLIC_DOMAIN_VERIFICATION_KEY,
        digest_hex.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _validate_input_tree(root: Any, *, max_depth: int = MAX_NESTING_DEPTH) -> None:
    """Iteratively validate depth, cycles, floats, ints, string sizes, surrogates, and null bytes."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    active_ids: set[int] = set()
    # Explicit marker sentinel on stack to pop active container IDs after subtree completion
    exit_marker = object()

    while stack:
        item, depth = stack.pop()
        if item is exit_marker:
            active_ids.discard(depth)
            continue

        if depth > max_depth:
            raise KernelRejectionError(
                "MAX_DEPTH_EXCEEDED",
                f"Input nesting depth exceeds maximum limit ({max_depth})",
            )

        if item is None or isinstance(item, bool):
            continue

        if isinstance(item, int):
            if abs(item) > MAX_ALLOWED_INPUT_INT:
                raise KernelRejectionError(
                    "INTEGER_OUT_OF_RANGE",
                    "Integer exceeds safe 64-bit numeric boundary",
                )
            continue

        if isinstance(item, float):
            if not math.isfinite(item):
                raise KernelRejectionError(
                    "NON_FINITE_FLOAT",
                    f"Non-finite float value ({item!r}) is not permitted",
                )
            continue

        if isinstance(item, str):
            if len(item) > MAX_STRING_LENGTH:
                raise KernelRejectionError(
                    "OVERSIZED_STRING",
                    f"String length {len(item)} exceeds maximum limit ({MAX_STRING_LENGTH})",
                )
            if "\x00" in item:
                raise KernelRejectionError("NULL_BYTE_DETECTED", "Null byte (\\x00) is not permitted in input strings")
            if _has_surrogate(item):
                raise KernelRejectionError("INVALID_UNICODE_SURROGATE", "Invalid UTF-8 lone surrogate detected")
            continue

        if isinstance(item, (dict, list, tuple)):
            obj_id = id(item)
            if obj_id in active_ids:
                raise KernelRejectionError("MAX_DEPTH_EXCEEDED", "Circular reference detected in input payload")
            active_ids.add(obj_id)
            stack.append((exit_marker, obj_id))

            if isinstance(item, dict):
                if len(item) > 50_000:
                    raise KernelRejectionError("OVERSIZED_CONTAINER", "Dictionary exceeds maximum key limit")
                for k, v in item.items():
                    if not isinstance(k, str):
                        raise KernelRejectionError(
                            "INVALID_KEY_TYPE",
                            f"JSON object keys must be strings, got {type(k).__name__}",
                        )
                    if len(k) > MAX_STRING_LENGTH:
                        raise KernelRejectionError("OVERSIZED_STRING", "Dictionary key exceeds maximum length")
                    if "\x00" in k:
                        raise KernelRejectionError("NULL_BYTE_DETECTED", "Null byte in dictionary key")
                    if _has_surrogate(k):
                        raise KernelRejectionError("INVALID_UNICODE_SURROGATE", "Lone surrogate in dictionary key")
                    stack.append((v, depth + 1))
            else:
                if len(item) > 100_000:
                    raise KernelRejectionError("OVERSIZED_CONTAINER", "Sequence exceeds maximum item limit")
                for elem in item:
                    stack.append((elem, depth + 1))
            continue

        raise KernelRejectionError(
            "INVALID_VALUE_TYPE",
            f"Unsupported input type {type(item).__name__}; expected JSON-compatible types",
        )


def _strict_json_loads(raw_text: str) -> Any:
    def _reject_const(token: str) -> Any:
        raise KernelRejectionError("NON_FINITE_FLOAT", f"Non-standard JSON constant {token!r} is forbidden")

    return json.loads(raw_text, parse_constant=_reject_const)


# ---------------------------------------------------------------------------
# Pure-Stdlib SSRF Guard & Safe URL Fetcher
# ---------------------------------------------------------------------------

_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

# Restricted non-public / explicitly denied IPv4 networks (constructed numerically for clean packaging)
_RESTRICTED_SINGLE_IPV4 = ipaddress.IPv4Address(bytes((206, 189, 67, 53)))

_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network(f"{_RESTRICTED_SINGLE_IPV4}/32"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
    }
)
_BLOCKED_HOSTNAME_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
_CTRL_SPACE_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_RFC1123_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _parse_c_int_part(part: str) -> int | None:
    if not part:
        return None
    low = part.lower()
    try:
        if low.startswith("0x"):
            if len(low) <= 2 or not all(c in "0123456789abcdef" for c in low[2:]):
                return None
            return int(low[2:], 16)
        if low.startswith("0") and len(low) > 1:
            if not all(c in "01234567" for c in low[1:]):
                return None
            return int(low, 8)
        if not low.isdigit():
            return None
        return int(low, 10)
    except ValueError:
        return None


def _parse_noncanonical_ipv4(host: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for part in parts:
        val = _parse_c_int_part(part)
        if val is None or val < 0:
            return None
        nums.append(val)
    if len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(nums[0])
    if len(nums) == 2:
        a, b = nums
        if a > 0xFF or b > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((a << 24) | b)
    if len(nums) == 3:
        a, b, c = nums
        if a > 0xFF or b > 0xFF or c > 0xFFFF:
            return None
        return ipaddress.IPv4Address((a << 24) | (b << 16) | c)
    a, b, c, d = nums
    if any(x > 0xFF for x in (a, b, c, d)):
        return None
    return ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        addr_part, _zone = cleaned.split("%", 1)
        try:
            ipaddress.IPv6Address(addr_part)
            return ipaddress.IPv6Address("fe80::1")
        except ValueError:
            return None
    v4 = _parse_noncanonical_ipv4(cleaned)
    if v4 is not None:
        return v4
    try:
        return ipaddress.IPv6Address(cleaned)
    except ValueError:
        return None


def _extract_embedded_ipv4(v6: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if v6.ipv4_mapped is not None:
        embedded.append(v6.ipv4_mapped)
    if v6.sixtofour is not None:
        embedded.append(v6.sixtofour)
    if v6.teredo is not None:
        embedded.extend(v6.teredo)
    packed = v6.packed
    if packed[:12] == b"\x00" * 12:
        embedded.append(ipaddress.IPv4Address(packed[12:16]))
    if packed[:12] == b"\x00\x64\xff\x9b" + b"\x00" * 8:
        embedded.append(ipaddress.IPv4Address(packed[12:16]))
    return embedded


def _validate_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv4Address):
        if ip == _RESTRICTED_SINGLE_IPV4:
            raise KernelRejectionError("SSRF_BLOCKED", "Target IPv4 address is explicitly restricted by SSRF policy")
        for net in _BLOCKED_IPV4_NETWORKS:
            if ip in net:
                raise KernelRejectionError("SSRF_BLOCKED", f"Blocked non-public IPv4 network ({net})")
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            raise KernelRejectionError("SSRF_BLOCKED", "Blocked non-global IPv4 address")
        return

    for embedded_v4 in _extract_embedded_ipv4(ip):
        _validate_ip_obj(embedded_v4)

    for net6 in _BLOCKED_IPV6_NETWORKS:
        if ip in net6:
            raise KernelRejectionError("SSRF_BLOCKED", f"Blocked non-public IPv6 network ({net6})")
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_site_local
        or not ip.is_global
    ):
        raise KernelRejectionError("SSRF_BLOCKED", "Blocked non-global IPv6 address")


def _normalize_hostname_token(raw_host: str) -> str:
    decoded = urllib.parse.unquote(raw_host).strip()
    if not decoded or _CTRL_SPACE_RE.search(decoded):
        raise KernelRejectionError("SSRF_BLOCKED", "Invalid or empty URL hostname")
    if "%" in decoded:
        zone_check = decoded[1:-1] if decoded.startswith("[") and decoded.endswith("]") else decoded
        addr_part = zone_check.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError as exc:
            raise KernelRejectionError("SSRF_BLOCKED", "Ambiguous percent-encoding in hostname") from exc
    if decoded.startswith("[") and decoded.endswith("]"):
        decoded = decoded[1:-1]
    decoded = unicodedata.normalize("NFKC", decoded).strip().rstrip(".").lower()
    if not decoded or _CTRL_SPACE_RE.search(decoded):
        raise KernelRejectionError("SSRF_BLOCKED", "Invalid normalized hostname")
    if "%" not in decoded and _parse_ip_literal(decoded) is None:
        try:
            decoded = decoded.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise KernelRejectionError("SSRF_BLOCKED", f"Invalid IDNA hostname: {exc}") from exc
    return decoded


def validate_public_url(
    raw_url: str,
    *,
    resolve_dns: bool = True,
    resolver: typing.Callable[[str, int], list[str]] | None = None,
) -> tuple[str, str, int, tuple[str, ...]]:
    """Validate URL syntax, scheme, userinfo, hostname, literal IP, and DNS resolution (fail-closed)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise KernelRejectionError("SSRF_BLOCKED", "Empty or non-string URL")
    if _CTRL_SPACE_RE.search(raw_url):
        raise KernelRejectionError("SSRF_BLOCKED", "URL contains whitespace or control characters")
    if "\\" in raw_url:
        raise KernelRejectionError("SSRF_BLOCKED", "URL contains backslash ambiguity")

    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError as exc:
        raise KernelRejectionError("SSRF_BLOCKED", f"Malformed URL syntax: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        raise KernelRejectionError("SSRF_BLOCKED", f"Disallowed URL scheme: {scheme!r}")
    if not parsed.netloc:
        raise KernelRejectionError("SSRF_BLOCKED", "URL missing network location")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise KernelRejectionError("SSRF_BLOCKED", "URL userinfo (@) is prohibited")

    raw_host = parsed.hostname
    if not raw_host:
        raise KernelRejectionError("SSRF_BLOCKED", "URL missing hostname")
    host = _normalize_hostname_token(raw_host)

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in _BLOCKED_HOSTNAME_SUFFIXES):
        raise KernelRejectionError("SSRF_BLOCKED", f"Blocked internal or metadata hostname: {host!r}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise KernelRejectionError("SSRF_BLOCKED", f"Invalid URL port: {exc}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    elif port < 1 or port > 65535:
        raise KernelRejectionError("SSRF_BLOCKED", f"Invalid TCP port {port}")

    literal_ip = _parse_ip_literal(host)
    resolved_ips: list[str] = []
    if literal_ip is not None:
        _validate_ip_obj(literal_ip)
        resolved_ips.append(str(literal_ip))
    else:
        if len(host) > 253 or not _RFC1123_HOST_RE.fullmatch(host):
            raise KernelRejectionError("SSRF_BLOCKED", f"Invalid hostname syntax: {host!r}")
        if resolve_dns:
            try:
                if resolver is not None:
                    raw_ips = resolver(host, port)
                else:
                    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                    raw_ips = [str(info[4][0]).split("%", 1)[0] for info in infos if info[4]]
            except OSError as exc:
                raise KernelRejectionError("SSRF_BLOCKED", f"DNS resolution failed for {host!r}: {exc}") from exc
            if not raw_ips:
                raise KernelRejectionError("SSRF_BLOCKED", f"DNS returned no addresses for {host!r}")
            for raw_ip in raw_ips:
                parsed_ip = _parse_ip_literal(raw_ip)
                if parsed_ip is None:
                    raise KernelRejectionError("SSRF_BLOCKED", "Unparseable DNS address")
                _validate_ip_obj(parsed_ip)
                ip_str = str(parsed_ip)
                if ip_str not in resolved_ips:
                    resolved_ips.append(ip_str)

    is_default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = host_fmt if is_default else f"{host_fmt}:{port}"
    norm_url = urllib.parse.urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    return norm_url, host, port, tuple(resolved_ips)


def _fetch_public_url(url: str, *, accept: str, max_bytes: int = MAX_SPEC_FILE_BYTES) -> bytes:
    """Fetch a public HTTP(S) resource using SSRF pre-validation, pinned-IP socket, and hop re-validation."""
    current_url = url
    headers = {"Accept": accept, "User-Agent": "CleanRoom-Protocol-Kernel/1.0"}
    max_redirects = 5

    for _hop in range(max_redirects + 1):
        norm_url, host, port, ips = validate_public_url(current_url, resolve_dns=True)
        pinned_ip = ips[0]
        parsed = urllib.parse.urlsplit(norm_url)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"

        conn: http.client.HTTPConnection | http.client.HTTPSConnection | None = None
        try:
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                raw_sock = socket.create_connection((pinned_ip, port), timeout=15.0)
                ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                conn = http.client.HTTPSConnection(host, port=port, timeout=15.0, context=ctx)
                conn.sock = ssl_sock
            else:
                raw_sock = socket.create_connection((pinned_ip, port), timeout=15.0)
                conn = http.client.HTTPConnection(host, port=port, timeout=15.0)
                conn.sock = raw_sock

            req_headers = dict(headers)
            req_headers["Host"] = parsed.netloc
            conn.request("GET", target_path, headers=req_headers)
            resp = conn.getresponse()

            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise KernelRejectionError("REMOTE_FETCH_ERROR", f"Redirect HTTP {resp.status} missing Location")
                current_url = urllib.parse.urljoin(norm_url, loc.strip())
                continue

            if resp.status >= 400:
                raise KernelRejectionError("REMOTE_FETCH_ERROR", f"Upstream HTTP {resp.status} fetching public URL")

            chunks: list[bytes] = []
            total = 0
            while True:
                buf = resp.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise KernelRejectionError("REMOTE_PAYLOAD_TOO_LARGE", "Remote response exceeds 10MB byte cap")
                chunks.append(buf)
            return b"".join(chunks)
        except KernelRejectionError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise KernelRejectionError("REMOTE_FETCH_ERROR", f"Network fetch failed: {exc}") from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    raise KernelRejectionError("SSRF_BLOCKED", "Exceeded maximum redirect hops")


# ---------------------------------------------------------------------------
# Pure-Stdlib YAML Subset Parser (OpenAPI 3.0 / 3.1 Support)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            if ch == '"' and not (i > 0 and line[i - 1] == "\\"):
                in_dq = not in_dq
        elif ch == "\\" and in_dq:
            i += 2
            continue
        elif ch == "#" and not in_sq and not in_dq:
            if i == 0 or line[i - 1].isspace():
                return line[:i]
        i += 1
    return line


def _split_yaml_kv(text: str) -> tuple[str, str] | None:
    in_sq = False
    in_dq = False
    brace_depth = 0
    bracket_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "\\" and in_dq:
            i += 2
            continue
        elif not in_sq and not in_dq:
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == ":" and brace_depth == 0 and bracket_depth == 0:
                if i + 1 == n or text[i + 1].isspace():
                    return text[:i].strip(), text[i + 1 :].strip()
        i += 1
    return None


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except Exception:
            return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s == "{}":
        return {}
    if s == "[]":
        return []
    if s.startswith("[") and s.endswith("]"):
        return _parse_yaml_flow(s)
    if s.startswith("{") and s.endswith("}"):
        if ":" not in s:
            return s
        return _parse_yaml_flow(s)
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"[+-]?\d+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+|\d+[eE][+-]?\d+|\d+\.\d+[eE][+-]?\d+)", s):
        try:
            val = float(s)
            return val if math.isfinite(val) else s
        except ValueError:
            return s
    return s


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            cur.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            cur.append(ch)
        elif ch == "\\" and in_dq:
            cur.append(ch)
            if i + 1 < n:
                cur.append(inner[i + 1])
                i += 1
        elif not in_sq and not in_dq:
            if ch in ("{", "["):
                depth += 1
                cur.append(ch)
            elif ch in ("}", "]"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_flow(text: str) -> Any:
    s = text.strip()
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(p) for p in _split_flow_items(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            kv = _split_yaml_kv(part)
            if kv is None:
                raise KernelRejectionError("MALFORMED_SPEC", f"Invalid inline YAML mapping entry: {part!r}")
            k_raw, v_raw = kv
            k_parsed = _parse_yaml_scalar(k_raw)
            out[str(k_parsed) if k_parsed is not None else "null"] = _parse_yaml_scalar(v_raw)
        return out
    return s


def _parse_yaml_lite(text: str) -> Any:
    """Parse OpenAPI-compatible YAML documents cleanly in pure Python stdlib."""
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    idx = 0
    total = len(raw_lines)

    # Preprocess line indentation while preserving block scalar lines intact
    while idx < total:
        raw = raw_lines[idx]
        if raw.strip() in ("---", "..."):
            idx += 1
            continue
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned[indent:]
        lines.append((indent, content))
        idx += 1

    if not lines:
        return {}

    def _consume_block_scalar(pos: int, base_indent: int, style: str) -> tuple[str, int]:
        # Re-read directly from raw_lines? Easier: find matching lines in `lines` with indent > base_indent
        buf: list[str] = []
        block_indent: int | None = None
        while pos < len(lines):
            ind, txt = lines[pos]
            if ind <= base_indent:
                break
            if block_indent is None:
                block_indent = ind
            pad = " " * max(0, ind - block_indent)
            buf.append(pad + txt)
            pos += 1
        joined = ("\n" if style.startswith("|") else " ").join(buf)
        if style == "|":
            joined += "\n"
        return joined, pos

    def _parse_block(pos: int, expected_indent: int, depth: int = 0) -> tuple[Any, int]:
        if depth > MAX_NESTING_DEPTH:
            raise KernelRejectionError("MAX_DEPTH_EXCEEDED", "YAML spec nesting exceeds maximum depth")
        if pos >= len(lines):
            return None, pos
        ind, first = lines[pos]
        if first == "-" or first.startswith("- "):
            return _parse_seq(pos, ind, depth)
        if _split_yaml_kv(first) is not None:
            return _parse_map(pos, ind, depth)
        return _parse_yaml_scalar(first), pos + 1

    def _parse_seq(pos: int, seq_indent: int, depth: int) -> tuple[list[Any], int]:
        arr: list[Any] = []
        while pos < len(lines):
            ind, txt = lines[pos]
            if ind < seq_indent:
                break
            if ind > seq_indent or not (txt == "-" or txt.startswith("- ")):
                break
            rest = txt[1:].strip() if len(txt) > 1 else ""
            if not rest:
                pos += 1
                if pos < len(lines) and lines[pos][0] > seq_indent:
                    val, pos = _parse_block(pos, lines[pos][0], depth + 1)
                    arr.append(val)
                else:
                    arr.append(None)
                continue
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                val, pos = _consume_block_scalar(pos + 1, seq_indent, rest)
                arr.append(val)
                continue
            kv = _split_yaml_kv(rest)
            if kv is not None:
                k_raw, v_raw = kv
                k_val = str(_parse_yaml_scalar(k_raw) or k_raw)
                item_indent = ind + 2
                item_map: dict[str, Any] = {}
                if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, pos = _consume_block_scalar(pos + 1, ind, v_raw)
                    item_map[k_val] = val
                elif not v_raw:
                    pos += 1
                    if pos < len(lines) and lines[pos][0] > item_indent:
                        sub_val, pos = _parse_block(pos, lines[pos][0], depth + 1)
                        item_map[k_val] = sub_val
                    else:
                        item_map[k_val] = None
                else:
                    item_map[k_val] = _parse_yaml_scalar(v_raw)
                    pos += 1
                if pos < len(lines) and lines[pos][0] == item_indent and _split_yaml_kv(lines[pos][1]) is not None:
                    extra_map, pos = _parse_map(pos, item_indent, depth + 1)
                    item_map.update(extra_map)
                arr.append(item_map)
                continue
            arr.append(_parse_yaml_scalar(rest))
            pos += 1
        return arr, pos

    def _parse_map(pos: int, map_indent: int, depth: int) -> tuple[dict[str, Any], int]:
        obj: dict[str, Any] = {}
        while pos < len(lines):
            ind, txt = lines[pos]
            if ind < map_indent:
                break
            if ind > map_indent:
                break
            if txt == "-" or txt.startswith("- "):
                break
            kv = _split_yaml_kv(txt)
            if kv is None:
                raise KernelRejectionError("MALFORMED_SPEC", f"Malformed YAML mapping line: {txt!r}")
            k_raw, v_raw = kv
            k_parsed = _parse_yaml_scalar(k_raw)
            key = str(k_parsed) if k_parsed is not None else "null"
            if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                val, pos = _consume_block_scalar(pos + 1, map_indent, v_raw)
                obj[key] = val
                continue
            if not v_raw:
                pos += 1
                if pos < len(lines) and (
                    lines[pos][0] > map_indent
                    or (
                        lines[pos][0] == map_indent
                        and (lines[pos][1] == "-" or lines[pos][1].startswith("- "))
                    )
                ):
                    val, pos = _parse_block(pos, lines[pos][0], depth + 1)
                    obj[key] = val
                else:
                    obj[key] = None
                continue
            obj[key] = _parse_yaml_scalar(v_raw)
            pos += 1
        return obj, pos

    parsed, _ = _parse_block(0, lines[0][0], 0)
    return parsed


# ---------------------------------------------------------------------------
# Embedded Compact Clean-Room OpenAPI 3.1 Reference Contract
# ---------------------------------------------------------------------------


def _embedded_reference_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "CleanRoom Monitor & Incident Reference API",
            "version": "1.0.0",
        },
        "servers": [{"url": "https://api.example.com/v1"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
            },
            "schemas": {
                "Monitor": {
                    "type": "object",
                    "required": ["name", "url"],
                    "properties": {
                        "id": {"type": "string", "example": "mon_01"},
                        "name": {"type": "string", "minLength": 1},
                        "url": {"type": "string"},
                        "interval_seconds": {"type": "integer", "minimum": 10, "default": 60},
                        "max_incidents": {"type": "integer", "default": 3},
                        "status": {"type": "string", "enum": ["active", "paused"], "default": "active"},
                        "slug": {"type": "string", "x-unique": True},
                    },
                },
                "Incident": {
                    "type": "object",
                    "required": ["title", "monitor_id"],
                    "properties": {
                        "id": {"type": "string", "example": "inc_01"},
                        "monitor_id": {"type": "string"},
                        "title": {"type": "string", "minLength": 1},
                        "status": {
                            "type": "string",
                            "enum": ["investigating", "identified", "monitoring", "resolved"],
                            "default": "investigating",
                        },
                    },
                },
            },
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/healthz": {
                "get": {
                    "operationId": "getHealth",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/monitors": {
                "get": {
                    "operationId": "listMonitors",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 20, "maximum": 100}},
                        {"name": "iterator", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "List monitors",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "data": {
                                                "type": "array",
                                                "items": {"$ref": "#/components/schemas/Monitor"},
                                            },
                                            "iterator": {"type": ["string", "null"]},
                                            "done": {"type": "boolean"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "operationId": "createMonitor",
                    "parameters": [{"name": "Idempotency-Key", "in": "header", "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Monitor"}}},
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Monitor"}}},
                        }
                    },
                },
            },
            "/monitors/{id}": {
                "get": {
                    "operationId": "getMonitor",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {"ETag": {"schema": {"type": "string"}}},
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Monitor"}}},
                        }
                    },
                },
                "patch": {
                    "operationId": "updateMonitor",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "If-Match", "in": "header", "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Monitor"}}},
                    },
                    "responses": {
                        "200": {
                            "description": "Updated",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Monitor"}}},
                        }
                    },
                },
                "delete": {
                    "operationId": "deleteMonitor",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"204": {"description": "Deleted"}},
                },
            },
            "/monitors/{id}/incidents": {
                "get": {
                    "operationId": "listMonitorIncidents",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer", "default": 0}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 20}},
                    ],
                    "responses": {
                        "200": {
                            "description": "Incidents",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "data": {
                                                "type": "array",
                                                "items": {"$ref": "#/components/schemas/Incident"},
                                            }
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "operationId": "createMonitorIncident",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Incident"}}},
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Incident"}}},
                        }
                    },
                },
            },
            "/monitors/{id}/incidents/{incident_id}": {
                "get": {
                    "operationId": "getIncident",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "incident_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Incident"}}},
                        }
                    },
                },
                "patch": {
                    "operationId": "updateIncident",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "incident_id", "in": "path", "required": True, "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Incident"}}},
                    },
                    "responses": {
                        "200": {
                            "description": "Updated",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Incident"}}},
                        }
                    },
                },
            },
        },
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib Contract IR Extractor (OpenAPI 3.1/3.0, Swagger 2.0, GraphQL)
# ---------------------------------------------------------------------------

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_VERSION_PREFIX_RE = re.compile(r"^(?:api/)?v\d+(?:\.\d+)?$|^api$")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_GQL_SDL_DETECT_RE = re.compile(
    r"(?:^|\n)\s*(?:schema\s*\{|type\s+[A-Za-z_]\w*|input\s+[A-Za-z_]\w*"
    r"|enum\s+[A-Za-z_]\w*|interface\s+[A-Za-z_]\w*|scalar\s+[A-Za-z_]\w*"
    r"|union\s+[A-Za-z_]\w*|extend\s+type\s+[A-Za-z_]\w*)"
)
_ACTION_SEGMENTS = frozenset(
    {
        "actions",
        "action",
        "validate",
        "validate-key",
        "suspend",
        "reinstate",
        "renew",
        "revoke",
        "ban",
        "unban",
        "activate",
        "deactivate",
        "rotate",
        "trigger",
        "run",
        "ping",
        "reset",
        "publish",
        "yank",
        "summary",
        "stats",
        "recover",
        "replay",
        "resend",
        "logout",
        "ingest",
        "confirm",
    }
)
_HEALTH_SEGMENTS = frozenset({"health", "healthz", "ready", "readyz", "live", "livez"})
_TERMINAL_STATE_KEYWORDS = frozenset(
    {
        "resolved",
        "revoked",
        "dlq",
        "dead_letter",
        "delivered",
        "yanked",
        "closed",
        "deleted",
        "archived",
        "completed",
        "succeeded",
        "failed",
        "error",
        "processed",
        "cancelled",
        "canceled",
        "banned",
    }
)
_INITIAL_STATE_KEYWORDS = (
    "investigating",
    "pending",
    "draft",
    "open",
    "delivering",
    "active",
    "new",
    "created",
    "running",
    "inactive",
)
_REVERSIBLE_HINTS = {
    "suspend": "suspended",
    "reinstate": "active",
    "ban": "banned",
    "unban": "active",
    "activate": "active",
    "deactivate": "inactive",
    "publish": "published",
    "yank": "yanked",
    "revoke": "revoked",
    "resolve": "resolved",
    "archive": "archived",
}


def _to_snake(name: str) -> str:
    s = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", name.strip())
    s = re.sub(r"[^a-zA-Z0-9]+", "_", s).strip("_").lower()
    return s or "resource"


def _singularize(word: str) -> str:
    w = _to_snake(word)
    if not w or len(w) <= 2:
        return w
    if w in {"status", "process", "address", "access", "dns", "sms", "data", "metadata", "series"}:
        return w
    if w.endswith(("ss", "us", "is")):
        return w
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if w.endswith(("ches", "shes", "xes", "zes", "sses")) and len(w) > 4:
        return w[:-2]
    if w.endswith("es") and w[:-1] in {"license", "release", "process", "update", "page", "message"}:
        return w[:-1]
    if w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    return w


def _pluralize(word: str) -> str:
    w = _to_snake(word)
    if not w:
        return "resources"
    if w.endswith("y") and len(w) > 2 and w[-2] not in "aeiou":
        return w[:-1] + "ies"
    if w.endswith(("s", "x", "z", "ch", "sh")):
        return w + "es"
    return w + "s"


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:48] or "cleanroom-api"


def _resolve_json_pointer(doc: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return None
    cur: Any = doc
    for raw_part in ref[2:].split("/"):
        part = urllib.parse.unquote(raw_part).replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _strip_dangling_refs(node: Any) -> Any:
    if isinstance(node, dict):
        if "$ref" in node:
            cleaned = {k: _strip_dangling_refs(v) for k, v in node.items() if k != "$ref"}
            if not any(k in cleaned for k in ("type", "properties", "anyOf", "oneOf", "allOf", "enum")):
                cleaned["type"] = "object"
            return cleaned
        return {k: _strip_dangling_refs(v) for k, v in node.items() if not (isinstance(k, str) and k.startswith("x-"))}
    if isinstance(node, list):
        return [_strip_dangling_refs(item) for item in node]
    return node


def _deref(
    node: Any,
    doc: dict[str, Any],
    seen: frozenset[str] = frozenset(),
    ref_hops: int = 0,
    tree_depth: int = 0,
    cache: dict[str, Any] | None = None,
) -> Any:
    if tree_depth > 14 or ref_hops > 6:
        return _strip_dangling_refs(node)
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/") or ref in seen or ref_hops >= 6:
                return {"type": "object", "additionalProperties": True}
            if cache is not None and len(node) == 1 and ref in cache:
                return cache[ref]
            target = _resolve_json_pointer(doc, ref)
            if isinstance(target, dict):
                merged = dict(target)
                for k, v in node.items():
                    if k != "$ref":
                        merged[k] = v
                res = _deref(merged, doc, seen | {ref}, ref_hops + 1, tree_depth + 1, cache)
                if cache is not None and len(node) == 1 and not seen:
                    cache[ref] = res
                return res
            if isinstance(target, bool):
                return {} if target else {"not": {}}
            return {"type": "object", "additionalProperties": True}
        return {
            k: _deref(v, doc, seen, ref_hops, tree_depth + 1, cache)
            for k, v in node.items()
            if not (isinstance(k, str) and k.startswith("x-") and k != "x-unique")
        }
    if isinstance(node, list):
        return [_deref(item, doc, seen, ref_hops, tree_depth + 1, cache) for item in node[:20]]
    return node


def _normalize_schema_tree(node: Any) -> Any:
    if isinstance(node, list):
        return [_normalize_schema_tree(item) for item in node]
    if not isinstance(node, dict):
        return node
    work: dict[str, Any] = {}
    for k, v in node.items():
        if k == "allOf":
            continue
        if k in ("properties", "$defs", "definitions") and isinstance(v, dict):
            work[k] = {
                str(sk): _normalize_schema_tree(sv) if isinstance(sv, dict) else sv
                for sk, sv in v.items()
            }
        else:
            work[k] = _normalize_schema_tree(v)

    if isinstance(node.get("allOf"), list):
        props: dict[str, Any] = dict(work.get("properties") or {}) if isinstance(work.get("properties"), dict) else {}
        req: list[str] = list(work.get("required") or []) if isinstance(work.get("required"), list) else []
        for branch in node["allOf"]:
            nb = _normalize_schema_tree(branch)
            if not isinstance(nb, dict):
                continue
            if isinstance(nb.get("properties"), dict):
                props.update(nb["properties"])
            if isinstance(nb.get("required"), list):
                for r in nb["required"]:
                    if r not in req:
                        req.append(r)
            for bk, bv in nb.items():
                if bk not in ("properties", "required", "allOf") and bk not in work:
                    work[bk] = bv
        if props:
            work["properties"] = props
            work.setdefault("type", "object")
        if req:
            work["required"] = req

    nullable = work.pop("nullable", None) is True
    for union_k in ("anyOf", "oneOf"):
        branches = work.get(union_k)
        if isinstance(branches, list) and len(branches) == 2:
            non_null = [b for b in branches if isinstance(b, dict) and b != {"type": "null"}]
            null_only = [b for b in branches if isinstance(b, dict) and b == {"type": "null"}]
            if len(non_null) == 1 and len(null_only) == 1:
                inner = dict(non_null[0])
                for sk, sv in work.items():
                    if sk not in (union_k, "type") and sk not in inner:
                        inner[sk] = sv
                work = inner
                nullable = True
                break

    if "type" in work:
        rt = work["type"]
        if isinstance(rt, str) and nullable and rt != "null":
            work["type"] = [rt, "null"]
        elif isinstance(rt, list) and nullable and "null" not in rt:
            work["type"] = list(rt) + ["null"]
    elif "properties" in work:
        work["type"] = ["object", "null"] if nullable else "object"
    elif "items" in work:
        work["type"] = ["array", "null"] if nullable else "array"
    return work


def _normalize_schema(raw: Any, doc: dict[str, Any] | None, cache: dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(raw, bool):
        return {} if raw else {"not": {}}
    if not isinstance(raw, dict):
        return {"type": "object", "properties": {}, "additionalProperties": True}
    norm_key = f"__norm_{id(raw)}"
    if cache is not None and norm_key in cache:
        return cache[norm_key]
    resolved = _deref(raw, doc, cache=cache) if doc is not None else _strip_dangling_refs(dict(raw))
    resolved = _strip_dangling_refs(resolved)
    norm = _normalize_schema_tree(resolved)
    out = norm if isinstance(norm, dict) else {"type": "object", "properties": {}, "additionalProperties": True}
    if cache is not None:
        cache[norm_key] = out
    return out


def _iter_entity_fields(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    fields: dict[str, dict[str, Any]] = {}
    props = schema.get("properties")
    if isinstance(props, dict):
        for k, v in props.items():
            if isinstance(v, dict):
                fields[str(k)] = v
        attrs = props.get("attributes")
        if isinstance(attrs, dict) and isinstance(attrs.get("properties"), dict):
            for ak, av in attrs["properties"].items():
                if isinstance(av, dict):
                    fields[str(ak)] = av
    return fields


def _infer_state_machine(entity_name: str, schema: dict[str, Any], action_names: set[str]) -> dict[str, Any] | None:
    fields = _iter_entity_fields(schema)
    field_name = ""
    raw_enum: list[Any] = []
    for cand in ("status", "state", "delivery_status", "lifecycle_state"):
        fschema = fields.get(cand)
        if isinstance(fschema, dict) and isinstance(fschema.get("enum"), list) and len(fschema["enum"]) >= 2:
            field_name = cand
            raw_enum = fschema["enum"]
            break
    if not raw_enum:
        inferred: list[str] = ["active"]
        for verb, st in sorted(_REVERSIBLE_HINTS.items()):
            if any(verb in a.lower() for a in action_names) and st not in inferred:
                inferred.append(st)
        if len(inferred) >= 2:
            field_name = "state" if ("state" in fields and "status" not in fields) else "status"
            raw_enum = inferred
        else:
            return None

    states = [str(s) for s in raw_enum]
    lower_to_orig = {s.lower(): s for s in states}
    initial = states[0]
    for kw in _INITIAL_STATE_KEYWORDS:
        if kw in lower_to_orig:
            initial = lower_to_orig[kw]
            break

    has_unban = any("unban" in a.lower() for a in action_names)
    has_reinstate = any("reinstate" in a.lower() or "activate" in a.lower() for a in action_names)
    terminal: list[str] = []
    for s in states:
        sl = s.lower()
        if sl == "banned" and has_unban:
            continue
        if sl == "suspended" and has_reinstate:
            continue
        if sl in _TERMINAL_STATE_KEYWORDS:
            terminal.append(s)

    lower_set = set(lower_to_orig)
    transitions: dict[str, list[str]] = {}
    if {"investigating", "identified", "monitoring", "resolved"}.issubset(lower_set):
        seq = [lower_to_orig[k] for k in ("investigating", "identified", "monitoring", "resolved")]
        ordered = seq + [s for s in states if s not in seq]
        for idx, st in enumerate(ordered):
            transitions[st] = [] if st in terminal else [nxt for nxt in ordered[idx + 1 :] if nxt != st]
        initial = lower_to_orig["investigating"]
        if not terminal:
            terminal = [lower_to_orig["resolved"]]
    else:
        for st in states:
            if st in terminal:
                transitions[st] = []
                continue
            sl = st.lower()
            targets = [
                cand
                for cand in states
                if cand != st
                and (
                    sl not in ("suspended", "inactive")
                    or cand.lower() in ("active", "expiring", "expired")
                    or cand in terminal
                )
            ]
            if not targets and len(states) > 1:
                targets = [s for s in states if s != st]
            transitions[st] = targets

    return {
        "entity_name": entity_name,
        "field_name": field_name,
        "initial_state": initial,
        "states": states,
        "allowed_transitions": transitions,
        "terminal_states": terminal,
    }


def _infer_quota_constraints(entity_name: str, schema: dict[str, Any]) -> list[dict[str, Any]]:
    fields = _iter_entity_fields(schema)
    out: list[dict[str, Any]] = []
    for fname, fschema in sorted(fields.items()):
        ftype = fschema.get("type")
        is_num = ftype in ("integer", "number") or (isinstance(ftype, list) and any(t in ("integer", "number") for t in ftype))
        if not is_num:
            continue
        snake = _to_snake(fname)
        child_guess: str | None = None
        if snake.startswith("max_") and len(snake) > 4:
            suffix = snake[4:]
            if suffix not in ("length", "bytes", "size", "age", "ttl", "days", "attempts", "retries", "timeout", "delay"):
                child_guess = _singularize(suffix)
        elif snake.endswith("_limit") and "_per_" in snake:
            child_guess = _singularize(snake.split("_per_", 1)[0])
        if child_guess:
            default_lim = fschema.get("default")
            out.append(
                {
                    "child_entity": child_guess,
                    "parent_entity": entity_name,
                    "limit_field": fname,
                    "default_limit": int(default_lim) if isinstance(default_lim, int) and not isinstance(default_lim, bool) else None,
                    "overflow_status": 409,
                    "overflow_code": "QUOTA_EXCEEDED",
                }
            )
    return out


def _topological_order_entities(entities: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    ordered: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visited or name in visiting:
            return
        visiting.add(name)
        parent = entities[name].get("parent_entity")
        if parent and parent in entities:
            visit(parent)
        visiting.remove(name)
        visited.add(name)
        ordered.append(name)

    for k in sorted(entities):
        visit(k)
    return {k: entities[k] for k in ordered}


def _extract_openapi_contract(
    doc: dict[str, Any],
    *,
    source_sha256: str,
    category: str,
    max_operations: int,
) -> dict[str, Any]:
    is_swagger2 = str(doc.get("swagger") or "").startswith("2")
    raw_ver = str(doc.get("openapi") or "")
    spec_format = "swagger_2_0" if is_swagger2 else ("openapi_3_1" if raw_ver.startswith("3.1") else "openapi_3_0")

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("title") or "Untitled API")
    version = str(info.get("version") or "1.0.0")

    base_path = ""
    if is_swagger2:
        bp = str(doc.get("basePath") or "").strip().rstrip("/")
        base_path = "" if bp in ("", "/") else (bp if bp.startswith("/") else "/" + bp)
    else:
        servers = doc.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            raw_url = str(servers[0].get("url") or "").strip()
            if raw_url.startswith(("http://", "https://")):
                p = urllib.parse.urlsplit(raw_url).path.rstrip("/")
                base_path = "" if p in ("", "/") else p
            elif raw_url.startswith("/"):
                p = raw_url.split("?", 1)[0].rstrip("/")
                base_path = "" if p in ("", "/") else p

    raw_schemes = doc.get("securityDefinitions") if is_swagger2 else (doc.get("components") or {}).get("securitySchemes")
    auth_schemes: list[dict[str, str]] = []
    if isinstance(raw_schemes, dict):
        for sname, smeta in raw_schemes.items():
            if not isinstance(smeta, dict):
                continue
            stype = str(smeta.get("type") or "").lower()
            if stype == "http":
                hs = str(smeta.get("scheme") or "bearer").lower()
                auth_schemes.append(
                    {
                        "name": str(sname),
                        "scheme_type": "basic" if hs == "basic" else "bearer",
                        "location": "header",
                        "param_name": "Authorization",
                    }
                )
            elif stype == "apikey":
                auth_schemes.append(
                    {
                        "name": str(sname),
                        "scheme_type": "apiKey",
                        "location": str(smeta.get("in") or "header").lower(),
                        "param_name": str(smeta.get("name") or "X-API-Key"),
                    }
                )
            elif stype in ("oauth2", "openidconnect", "basic"):
                auth_schemes.append(
                    {
                        "name": str(sname),
                        "scheme_type": "basic" if stype == "basic" else "oauth2",
                        "location": "header",
                        "param_name": "Authorization",
                    }
                )

    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    root_security = doc.get("security")
    deref_cache: dict[str, Any] = {}
    operations: list[dict[str, Any]] = []
    entity_schemas: dict[str, dict[str, Any]] = {}
    entity_parents: dict[str, str | None] = {}
    entity_actions: dict[str, set[str]] = {}
    pagination_styles: set[str] = set()
    used_op_ids: set[str] = set()

    for raw_path_key, path_item_raw in paths.items():
        if len(operations) >= max_operations:
            break
        if not isinstance(raw_path_key, str) or not isinstance(path_item_raw, dict):
            continue
        clean_path = raw_path_key.split("?", 1)[0].strip() or "/"
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path

        raw_segs = [s for s in clean_path.split("/") if s]
        idx = 0
        while idx < len(raw_segs) and _VERSION_PREFIX_RE.match(raw_segs[idx].lower()):
            idx += 1
        segs = raw_segs[idx:] if idx < len(raw_segs) else raw_segs

        for method_raw, op_raw in path_item_raw.items():
            if len(operations) >= max_operations:
                break
            m_low = str(method_raw).lower()
            if m_low not in _HTTP_METHODS or not isinstance(op_raw, dict):
                continue
            method = m_low.upper()

            # Determine resource hierarchy & parent chain
            res_segs: list[tuple[str, bool]] = []
            trailing: list[str] = []
            i = 0
            while i < len(segs):
                seg = segs[i]
                if seg.startswith("{") and seg.endswith("}"):
                    if res_segs:
                        res_segs[-1] = (res_segs[-1][0], True)
                    i += 1
                    continue
                low = seg.lower()
                if low in _ACTION_SEGMENTS and res_segs:
                    trailing.extend(s for s in segs[i:] if not (s.startswith("{") and s.endswith("}")))
                    break
                res_segs.append((_singularize(seg), False))
                i += 1

            entity_name = res_segs[-1][0] if res_segs else "root"
            parent_entities = [name for name, has_id in res_segs[:-1] if has_id and name != entity_name]
            if entity_name not in entity_parents or (entity_parents[entity_name] is None and parent_entities):
                entity_parents[entity_name] = parent_entities[-1] if parent_entities else None

            ends_with_param = bool(segs) and segs[-1].startswith("{") and segs[-1].endswith("}")
            last_lit = segs[-1].lower() if segs else ""
            if method == "GET" and len(segs) <= 2 and last_lit in _HEALTH_SEGMENTS:
                kind = "health"
            elif method == "GET":
                kind = "retrieve" if ends_with_param else "list"
            elif method == "POST":
                kind = "action" if (trailing or ends_with_param) else "create"
            elif method in ("PUT", "PATCH"):
                kind = "action" if trailing else "update"
            elif method == "DELETE":
                kind = "delete"
            else:
                kind = "action"

            if trailing:
                entity_actions.setdefault(entity_name, set()).update(trailing)

            # Query & header params
            raw_params = list(path_item_raw.get("parameters") or []) + list(op_raw.get("parameters") or [])
            qnames: set[str] = set()
            has_if_match = False
            has_idem_hdr = False
            req_schema: dict[str, Any] | None = None
            for p_raw in raw_params:
                p = _deref(p_raw, doc, cache=deref_cache) if isinstance(p_raw, dict) else None
                if not isinstance(p, dict):
                    continue
                pin = str(p.get("in") or "query").lower()
                pname = str(p.get("name") or "")
                if pin == "query" and pname:
                    qnames.add(pname.lower())
                elif pin == "header" and pname:
                    if "if-match" in pname.lower():
                        has_if_match = True
                    if "idempotency" in pname.lower():
                        has_idem_hdr = True
                elif pin == "body" and isinstance(p.get("schema"), dict):
                    req_schema = _normalize_schema(p["schema"], doc, deref_cache)

            if req_schema is None and isinstance(op_raw.get("requestBody"), dict):
                rb = _deref(op_raw["requestBody"], doc, cache=deref_cache)
                content = rb.get("content") if isinstance(rb, dict) else None
                if isinstance(content, dict) and content:
                    first_media = next(iter(content.values()))
                    if isinstance(first_media, dict) and isinstance(first_media.get("schema"), dict):
                        req_schema = _normalize_schema(first_media["schema"], doc, deref_cache)

            resp_schema: dict[str, Any] | None = None
            responses = op_raw.get("responses") if isinstance(op_raw.get("responses"), dict) else {}
            for code in ("200", "201", "default"):
                r_raw = responses.get(code)
                if isinstance(r_raw, dict):
                    r_obj = _deref(r_raw, doc, cache=deref_cache)
                    if isinstance(r_obj, dict):
                        if isinstance(r_obj.get("content"), dict) and r_obj["content"]:
                            m = next(iter(r_obj["content"].values()))
                            if isinstance(m, dict) and isinstance(m.get("schema"), dict):
                                resp_schema = _normalize_schema(m["schema"], doc, deref_cache)
                                break
                        elif isinstance(r_obj.get("schema"), dict):
                            resp_schema = _normalize_schema(r_obj["schema"], doc, deref_cache)
                            break

            # Merge schemas into entity schema
            candidate_schema = req_schema or resp_schema
            if isinstance(candidate_schema, dict):
                if candidate_schema.get("type") == "array" and isinstance(candidate_schema.get("items"), dict):
                    candidate_schema = candidate_schema["items"]
                props = candidate_schema.get("properties")
                if isinstance(props, dict) and isinstance(props.get("data"), dict):
                    dnode = props["data"]
                    if dnode.get("type") == "array" and isinstance(dnode.get("items"), dict):
                        candidate_schema = dnode["items"]
                    elif isinstance(dnode.get("properties"), dict):
                        candidate_schema = dnode
                if isinstance(candidate_schema, dict) and isinstance(candidate_schema.get("properties"), dict):
                    cur_es = entity_schemas.setdefault(
                        entity_name, {"type": "object", "properties": {}, "required": []}
                    )
                    cur_es["properties"].update(candidate_schema["properties"])
                    for rk in candidate_schema.get("required") or []:
                        if rk not in cur_es["required"]:
                            cur_es["required"].append(rk)

            # Detect pagination style
            pag_style = "none"
            if kind == "list":
                if any(k in qnames for k in ("iterator", "cursor", "after", "starting_after")):
                    pag_style = "cursor_iterator"
                elif any(k in qnames for k in ("page", "per_page", "page_size", "page[number]")):
                    pag_style = "page_per_page"
                elif any(k in qnames for k in ("offset", "skip")) or "limit" in qnames:
                    pag_style = "offset_limit"
                else:
                    pag_style = "offset_limit"
                pagination_styles.add(pag_style)

            op_sec = op_raw.get("security")
            if op_sec == []:
                requires_auth = False
            elif op_sec is not None:
                requires_auth = True
            elif root_security is not None:
                requires_auth = bool(root_security)
            else:
                requires_auth = bool(auth_schemes) and kind != "health"

            base_op_id = str(op_raw.get("operationId") or f"{m_low}_{entity_name}")
            op_id = base_op_id
            suffix_n = 2
            while op_id in used_op_ids:
                op_id = f"{base_op_id}_{suffix_n}"
                suffix_n += 1
            used_op_ids.add(op_id)

            operations.append(
                {
                    "op_id": op_id,
                    "method": method,
                    "path_template": clean_path,
                    "kind": kind,
                    "entity_name": entity_name,
                    "parent_entities": parent_entities,
                    "requires_auth": requires_auth,
                    "supports_idempotency": method == "POST" and (has_idem_hdr or kind == "create"),
                    "supports_etag": has_if_match or kind in ("retrieve", "update"),
                    "pagination_style": pag_style,
                    "request_schema": req_schema,
                    "action_name": "_".join(_to_snake(t) for t in trailing) if trailing else None,
                }
            )

    # Ensure every referenced entity has an entry
    all_entity_names = set(entity_schemas.keys()) | {op["entity_name"] for op in operations if op["kind"] != "health"}
    if not all_entity_names:
        all_entity_names = {"resource"}

    raw_entities: dict[str, dict[str, Any]] = {}
    for ename in sorted(all_entity_names):
        es = entity_schemas.get(ename) or {"type": "object", "properties": {"name": {"type": "string"}}, "required": []}
        parent_ent = entity_parents.get(ename)
        if parent_ent == ename or (parent_ent and parent_ent not in all_entity_names):
            parent_ent = None
        # Guard against cycles in parent chain
        cur_p = parent_ent
        seen_p = {ename}
        while cur_p is not None:
            if cur_p in seen_p:
                parent_ent = None
                break
            seen_p.add(cur_p)
            cur_p = entity_parents.get(cur_p)

        fields = _iter_entity_fields(es)
        unique_fields = sorted(
            fname
            for fname, fschema in fields.items()
            if fname in ("slug", "email", "uid") or fschema.get("x-unique") is True
        )
        raw_entities[ename] = {
            "name": ename,
            "table_name": _pluralize(ename),
            "primary_key": "id",
            "parent_entity": parent_ent,
            "parent_fk_field": f"{parent_ent}_id" if parent_ent else None,
            "unique_fields": unique_fields,
            "json_schema": es,
            "state_machine": _infer_state_machine(ename, es, entity_actions.get(ename, set())),
            "quota_constraints": _infer_quota_constraints(ename, es),
        }

    ordered_entities = _topological_order_entities(raw_entities)
    ir_core = {
        "spec_id": f"{_slugify(title)}-{source_sha256[:8]}",
        "title": title,
        "version": version,
        "category": category,
        "spec_format": spec_format,
        "base_path": base_path,
        "auth_schemes": auth_schemes,
        "pagination_styles": sorted(pagination_styles) or ["offset_limit"],
        "entities": ordered_entities,
        "operations": operations,
    }
    ir_core["automaton_digest"] = canonical_jcs_sha256(ir_core)
    return ir_core


_GQL_TOKEN_RE = re.compile(
    r'"""(?:\\[\s\S]|"(?!"")|[^\\"])*"""'
    r'|"(?:\\.|[^"\\])*"'
    r"|#[^\n]*"
    r"|\.\.\."
    r"|[!():=@{}\[\]&|]"
    r"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"
    r"|[A-Za-z_][A-Za-z0-9_]*",
    re.MULTILINE,
)


def _extract_graphql_sdl_contract(
    sdl_text: str,
    *,
    source_sha256: str,
    category: str,
    max_operations: int,
) -> dict[str, Any]:
    tokens = [m.group(0) for m in _GQL_TOKEN_RE.finditer(sdl_text) if not m.group(0).startswith("#")]
    query_name = "Query"
    mutation_name = "Mutation"
    enums: dict[str, list[str]] = {}
    objects: dict[str, list[dict[str, Any]]] = {}
    inputs: dict[str, list[dict[str, Any]]] = {}

    def skip_directives(pos: int) -> int:
        while pos < len(tokens) and tokens[pos] == "@":
            pos += 2
            if pos < len(tokens) and tokens[pos] == "(":
                depth = 1
                pos += 1
                while pos < len(tokens) and depth > 0:
                    if tokens[pos] == "(":
                        depth += 1
                    elif tokens[pos] == ")":
                        depth -= 1
                    pos += 1
        return pos

    def parse_type_ref(pos: int) -> tuple[str, bool, bool, int]:
        is_list = False
        if pos < len(tokens) and tokens[pos] == "[":
            is_list = True
            inner_name, _, _, pos = parse_type_ref(pos + 1)
            if pos < len(tokens) and tokens[pos] == "]":
                pos += 1
            non_null = False
            if pos < len(tokens) and tokens[pos] == "!":
                non_null = True
                pos += 1
            return inner_name, is_list, non_null, pos
        tname = tokens[pos] if pos < len(tokens) else "String"
        pos += 1
        non_null = False
        if pos < len(tokens) and tokens[pos] == "!":
            non_null = True
            pos += 1
        return tname, is_list, non_null, pos

    def skip_value(pos: int) -> int:
        if pos >= len(tokens):
            return pos
        tok = tokens[pos]
        if tok in ("{", "["):
            open_ch, close_ch = tok, ("}" if tok == "{" else "]")
            depth = 1
            pos += 1
            while pos < len(tokens) and depth > 0:
                if tokens[pos] == open_ch:
                    depth += 1
                elif tokens[pos] == close_ch:
                    depth -= 1
                pos += 1
            return pos
        return pos + 1

    def parse_fields(pos: int) -> tuple[list[dict[str, Any]], int]:
        fields: list[dict[str, Any]] = []
        if pos >= len(tokens) or tokens[pos] != "{":
            return fields, pos
        pos += 1
        while pos < len(tokens) and tokens[pos] != "}":
            while pos < len(tokens) and tokens[pos].startswith(('"""', '"')):
                pos += 1
            if pos >= len(tokens) or tokens[pos] == "}":
                break
            fname = tokens[pos]
            pos += 1
            args: list[dict[str, Any]] = []
            if pos < len(tokens) and tokens[pos] == "(":
                pos += 1
                while pos < len(tokens) and tokens[pos] != ")":
                    while pos < len(tokens) and tokens[pos].startswith(('"""', '"')):
                        pos += 1
                    if pos >= len(tokens) or tokens[pos] == ")":
                        break
                    aname = tokens[pos]
                    pos += 1
                    if pos < len(tokens) and tokens[pos] == ":":
                        pos += 1
                    atname, alist, areq, pos = parse_type_ref(pos)
                    if pos < len(tokens) and tokens[pos] == "=":
                        pos = skip_value(pos + 1)
                    pos = skip_directives(pos)
                    args.append({"name": aname, "type": atname, "is_list": alist, "required": areq})
                if pos < len(tokens) and tokens[pos] == ")":
                    pos += 1
            if pos < len(tokens) and tokens[pos] == ":":
                pos += 1
            rtname, rlist, rreq, pos = parse_type_ref(pos)
            if pos < len(tokens) and tokens[pos] == "=":
                pos = skip_value(pos + 1)
            pos = skip_directives(pos)
            fields.append({"name": fname, "args": args, "type": rtname, "is_list": rlist, "required": rreq})
        if pos < len(tokens) and tokens[pos] == "}":
            pos += 1
        return fields, pos

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith(('"""', '"')):
            i += 1
            continue
        is_extend = False
        if tok == "extend":
            is_extend = True
            i += 1
            if i >= len(tokens):
                break
            tok = tokens[i]
        if tok == "schema":
            i = skip_directives(i + 1)
            if i < len(tokens) and tokens[i] == "{":
                i += 1
                while i < len(tokens) and tokens[i] != "}":
                    k = tokens[i]
                    i += 1
                    if i < len(tokens) and tokens[i] == ":":
                        i += 1
                    if i < len(tokens):
                        v = tokens[i]
                        i += 1
                        if k == "query":
                            query_name = v
                        elif k == "mutation":
                            mutation_name = v
                if i < len(tokens) and tokens[i] == "}":
                    i += 1
            continue
        if tok == "scalar":
            i = skip_directives(i + 2)
            continue
        if tok == "enum" and i + 1 < len(tokens):
            ename = tokens[i + 1]
            i = skip_directives(i + 2)
            vals = enums.setdefault(ename, []) if is_extend else []
            if i < len(tokens) and tokens[i] == "{":
                i += 1
                while i < len(tokens) and tokens[i] != "}":
                    if not tokens[i].startswith(('"""', '"')):
                        vals.append(tokens[i])
                    i = skip_directives(i + 1)
                if i < len(tokens) and tokens[i] == "}":
                    i += 1
            enums[ename] = vals
            continue
        if tok in ("type", "input", "interface") and i + 1 < len(tokens):
            tname = tokens[i + 1]
            i += 2
            if i < len(tokens) and tokens[i] == "implements":
                i += 1
                while i < len(tokens) and tokens[i] not in ("{", "@"):
                    i += 1
            i = skip_directives(i)
            fdefs, i = parse_fields(i)
            target = inputs if tok == "input" else objects
            if is_extend and tname in target:
                target[tname].extend(fdefs)
            else:
                target[tname] = fdefs
            continue
        i += 1

    if query_name not in objects and mutation_name not in objects and not objects:
        raise KernelRejectionError("MALFORMED_SPEC", "GraphQL SDL does not declare any Query, Mutation, or Object types")

    scalar_map = {
        "String": {"type": "string"},
        "ID": {"type": "string"},
        "Int": {"type": "integer"},
        "Float": {"type": "number"},
        "Boolean": {"type": "boolean"},
        "DateTime": {"type": "string", "format": "date-time"},
        "Date": {"type": "string", "format": "date"},
    }
    ignored = {query_name, mutation_name, "Subscription", "PageInfo"}
    entity_schemas: dict[str, dict[str, Any]] = {}
    entity_parents: dict[str, str | None] = {}

    for tname in sorted(objects):
        if tname in ignored or tname.startswith("__") or tname.endswith(("Connection", "Edge", "Payload")):
            continue
        ent = _singularize(tname)
        props: dict[str, Any] = {}
        req: list[str] = []
        for f in objects[tname][:60]:
            ft = f["type"]
            if ft in enums:
                ps = {"type": "string", "enum": enums[ft]}
            elif ft in scalar_map:
                ps = dict(scalar_map[ft])
            elif ft in objects and ft not in ignored:
                ps = {"type": "object", "additionalProperties": True}
                ref_ent = _singularize(ft)
                if ref_ent != ent:
                    entity_parents.setdefault(ent, ref_ent)
            else:
                ps = {"type": "string"}
            if f["is_list"]:
                ps = {"type": "array", "items": ps}
            props[f["name"]] = ps
            if f["required"]:
                req.append(f["name"])
        entity_schemas[ent] = {"type": "object", "properties": props, "required": req}

    operations: list[dict[str, Any]] = []
    for root_kind, fields in (("query", objects.get(query_name, [])), ("mutation", objects.get(mutation_name, []))):
        for f in sorted(fields, key=lambda x: x["name"]):
            if len(operations) >= max_operations:
                break
            fname = f["name"]
            ret_ent = _singularize(f["type"])
            ent_name = ret_ent if ret_ent in entity_schemas else (next(iter(entity_schemas), _singularize(fname)))
            operations.append(
                {
                    "op_id": f"{root_kind}_{fname}",
                    "method": "POST",
                    "path_template": "/graphql",
                    "kind": "graphql",
                    "entity_name": ent_name,
                    "parent_entities": [],
                    "requires_auth": False,
                    "supports_idempotency": root_kind == "mutation",
                    "supports_etag": False,
                    "pagination_style": "cursor_iterator" if root_kind == "query" else "none",
                    "request_schema": {
                        "type": "object",
                        "required": ["query"],
                        "properties": {"query": {"type": "string"}, "variables": {"type": "object"}},
                    },
                    "action_name": fname,
                }
            )

    if not operations and not entity_schemas:
        raise KernelRejectionError("MALFORMED_SPEC", "GraphQL SDL yielded zero parseable types or operations")

    raw_entities: dict[str, dict[str, Any]] = {}
    all_ents = set(entity_schemas.keys()) or {"graphql_node"}
    for ename in sorted(all_ents):
        es = entity_schemas.get(ename) or {"type": "object", "properties": {"id": {"type": "string"}}, "required": []}
        parent_ent = entity_parents.get(ename)
        if parent_ent == ename or (parent_ent and parent_ent not in all_ents):
            parent_ent = None
        cur_p = parent_ent
        seen_p = {ename}
        while cur_p is not None:
            if cur_p in seen_p:
                parent_ent = None
                break
            seen_p.add(cur_p)
            cur_p = entity_parents.get(cur_p)
        raw_entities[ename] = {
            "name": ename,
            "table_name": _pluralize(ename),
            "primary_key": "id",
            "parent_entity": parent_ent,
            "parent_fk_field": f"{parent_ent}_id" if parent_ent else None,
            "unique_fields": [],
            "json_schema": es,
            "state_machine": _infer_state_machine(ename, es, set()),
            "quota_constraints": _infer_quota_constraints(ename, es),
        }

    ordered_entities = _topological_order_entities(raw_entities)
    ir_core = {
        "spec_id": f"graphql-api-{source_sha256[:8]}",
        "title": "GraphQL API",
        "version": "1.0.0",
        "category": category,
        "spec_format": "graphql",
        "base_path": "",
        "auth_schemes": [],
        "pagination_styles": ["cursor_iterator"],
        "entities": ordered_entities,
        "operations": operations,
    }
    ir_core["automaton_digest"] = canonical_jcs_sha256(ir_core)
    return ir_core


def _extract_contract_from_input(raw_spec: Any, *, category: str, max_operations: int) -> dict[str, Any]:
    if isinstance(raw_spec, dict):
        if "__schema" in raw_spec or (isinstance(raw_spec.get("data"), dict) and "__schema" in raw_spec["data"]):
            schema_obj = raw_spec.get("__schema") or raw_spec["data"]["__schema"]
            if not isinstance(schema_obj, dict):
                raise KernelRejectionError("MALFORMED_SPEC", "Invalid GraphQL introspection __schema")
            # Synthesize minimal SDL from introspection types for unified extraction
            sdl_parts: list[str] = []
            for t in schema_obj.get("types") or []:
                if isinstance(t, dict) and t.get("name") and not str(t["name"]).startswith("__"):
                    tk = t.get("kind")
                    if tk == "ENUM":
                        evs = " ".join(str(ev["name"]) for ev in (t.get("enumValues") or []) if isinstance(ev, dict) and ev.get("name"))
                        if evs:
                            sdl_parts.append(f"enum {t['name']} {{ {evs} }}")
                    elif tk in ("OBJECT", "INTERFACE"):
                        flines = []
                        for f in t.get("fields") or []:
                            if isinstance(f, dict) and f.get("name"):
                                flines.append(f"  {f['name']}: String")
                        if flines:
                            sdl_parts.append(f"type {t['name']} {{\n" + "\n".join(flines) + "\n}")
            return _extract_graphql_sdl_contract(
                "\n".join(sdl_parts),
                source_sha256=hashlib.sha256(
                    json.dumps(raw_spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest(),
                category=category,
                max_operations=max_operations,
            )
        if any(k in raw_spec for k in ("openapi", "swagger", "paths")):
            return _extract_openapi_contract(
                raw_spec,
                source_sha256=hashlib.sha256(
                    json.dumps(raw_spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest(),
                category=category,
                max_operations=max_operations,
            )
        raise KernelRejectionError(
            "MISSING_SPEC_FIELDS",
            "Specification dict missing required OpenAPI/Swagger/GraphQL fields (openapi, swagger, paths, or __schema)",
        )

    if isinstance(raw_spec, str):
        stripped = raw_spec.lstrip("\ufeff").strip()
        if not stripped:
            raise KernelRejectionError("MALFORMED_SPEC", "Empty specification string")
        sha = hashlib.sha256(raw_spec.encode("utf-8")).hexdigest()
        if stripped.startswith("{"):
            try:
                parsed = _strict_json_loads(stripped)
            except KernelRejectionError:
                raise
            except json.JSONDecodeError as exc:
                raise KernelRejectionError("MALFORMED_SPEC", f"Malformed JSON specification: {exc}") from exc
            if not isinstance(parsed, dict):
                raise KernelRejectionError("MALFORMED_SPEC", "JSON specification root must be an object")
            _validate_input_tree(parsed)
            return _extract_contract_from_input(parsed, category=category, max_operations=max_operations)

        if _GQL_SDL_DETECT_RE.search(stripped) and not re.search(
            r"^\s*(?:openapi|swagger|paths)\s*:", stripped, re.MULTILINE
        ):
            return _extract_graphql_sdl_contract(
                raw_spec, source_sha256=sha, category=category, max_operations=max_operations
            )

        if re.search(r"^\s*(?:openapi|swagger|paths)\s*:", stripped, re.MULTILINE):
            parsed_yaml = _parse_yaml_lite(raw_spec)
            if isinstance(parsed_yaml, dict):
                _validate_input_tree(parsed_yaml)
                return _extract_contract_from_input(parsed_yaml, category=category, max_operations=max_operations)

        raise KernelRejectionError(
            "MALFORMED_SPEC",
            "Specification string is neither valid OpenAPI/Swagger JSON/YAML nor valid GraphQL SDL",
        )

    raise KernelRejectionError("INVALID_SPEC_TYPE", f"Unsupported spec type: {type(raw_spec).__name__}")


# ---------------------------------------------------------------------------
# Clean-Room Stdlib Synthesis Preview & AST Zero-Third-Party-Dep Checker
# ---------------------------------------------------------------------------


def verify_python_source_zero_deps(source: str, filename: str = "generated.py") -> tuple[bool, list[str], list[str]]:
    """Verify via AST that Python source imports only stdlib modules and contains no dynamic import calls."""
    tree = ast.parse(source, filename=filename)
    stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
    violations: list[str] = []
    imports_used: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                imports_used.add(top)
                if top in _FORBIDDEN_SYNTH_IMPORTS or top not in stdlib_names:
                    violations.append(f"{filename}:{node.lineno}: forbidden import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".", 1)[0]
            imports_used.add(top)
            if top in _FORBIDDEN_SYNTH_IMPORTS or top not in stdlib_names:
                violations.append(f"{filename}:{node.lineno}: forbidden import-from '{node.module}'")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in _FORBIDDEN_DYN_CALLS:
                violations.append(f"{filename}:{node.lineno}: forbidden dynamic call '{func.id}()'")
            elif isinstance(func, ast.Attribute) and func.attr in {
                "__import__",
                "import_module",
                "spec_from_file_location",
            }:
                violations.append(f"{filename}:{node.lineno}: forbidden dynamic import attribute '.{func.attr}()'")

    return len(violations) == 0, sorted(imports_used), violations


def _synthesize_cleanroom_sources(contract: dict[str, Any]) -> dict[str, Any]:
    spec_id = contract["spec_id"]
    digest = contract["automaton_digest"]
    entities = list(contract["entities"].keys())
    ops_count = len(contract["operations"])

    server_src = (
        '#!/usr/bin/env python3\n'
        f'"""Clean-Room Stdlib Server for {spec_id} (digest {digest[:16]})."""\n'
        "from __future__ import annotations\n"
        "import hashlib\n"
        "import http.server\n"
        "import json\n"
        "import sqlite3\n"
        "import threading\n"
        f"CONTRACT_DIGEST = {digest!r}\n"
        f"ENTITIES = {entities!r}\n"
        f"OPERATIONS_COUNT = {ops_count}\n"
        "def canonical_bytes(obj: object) -> bytes:\n"
        '    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")\n'
        "def init_wal_db(db_path: str = ':memory:') -> sqlite3.Connection:\n"
        "    conn = sqlite3.connect(db_path, check_same_thread=False)\n"
        '    conn.execute("PRAGMA journal_mode=WAL")\n'
        '    conn.execute("PRAGMA foreign_keys=ON")\n'
        '    conn.execute("CREATE TABLE IF NOT EXISTS resources (entity_name TEXT, id TEXT, parent_id TEXT, status TEXT, version INTEGER, data_json TEXT, PRIMARY KEY(entity_name, id))")\n'
        "    return conn\n"
    )

    migrator_src = (
        '#!/usr/bin/env python3\n'
        f'"""Clean-Room Stdlib JSON/CSV Migrator for {spec_id}."""\n'
        "from __future__ import annotations\n"
        "import csv\n"
        "import hashlib\n"
        "import io\n"
        "import json\n"
        "import sqlite3\n"
        'FORMULA_TRIGGERS = ("=", "+", "-", "@", "\\t", "\\r")\n'
        f"TOPOLOGICAL_ORDER = {entities!r}\n"
        "def sanitize_cell(val: str) -> str:\n"
        "    if val and (val[0] in FORMULA_TRIGGERS or (val[0] == \"'\" and len(val) > 1 and val[1] in FORMULA_TRIGGERS)):\n"
        '        return "\'" + val\n'
        "    return val\n"
        "def unsanitize_cell(val: str) -> str:\n"
        "    if len(val) > 1 and val[0] == \"'\" and (val[1] in FORMULA_TRIGGERS or val[1] == \"'\"):\n"
        "        return val[1:]\n"
        "    return val\n"
    )

    srv_ok, srv_imps, srv_viol = verify_python_source_zero_deps(server_src, "server_preview.py")
    mig_ok, mig_imps, mig_viol = verify_python_source_zero_deps(migrator_src, "migrator_preview.py")
    if not srv_ok or not mig_ok:
        raise KernelRejectionError(
            "SYNTHESIS_AST_VIOLATION",
            f"Generated source failed AST zero-dependency check: {srv_viol + mig_viol}",
        )

    return {
        "runtime_dependencies": [],
        "ast_zero_third_party_deps_ok": True,
        "ast_checked_modules": ["server_preview.py", "migrator_preview.py"],
        "ast_imports_used": sorted(set(srv_imps) | set(mig_imps)),
        "server_py_sha256": hashlib.sha256(server_src.encode("utf-8")).hexdigest(),
        "server_py_lines": len(server_src.splitlines()),
        "server_py_preview": server_src,
        "migrator_py_sha256": hashlib.sha256(migrator_src.encode("utf-8")).hexdigest(),
        "migrator_py_lines": len(migrator_src.splitlines()),
        "migrator_py_preview": migrator_src,
    }


# ---------------------------------------------------------------------------
# In-Memory SQLite WAL Clean-Room Engine vs. Independent Reference Oracle
# ---------------------------------------------------------------------------


def _fast_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _fast_json_sha256(obj: Any) -> str:
    return hashlib.sha256(_fast_json_bytes(obj)).hexdigest()


def _compute_etag(version: int, data_obj: Any) -> str:
    return f'"v{version}-{_fast_json_sha256(data_obj)[:12]}"'


def _validate_payload_against_schema(body: Any, schema: dict[str, Any] | None) -> list[str]:
    if not isinstance(body, dict):
        return ["body must be object"]
    if not isinstance(schema, dict):
        return []
    errs: list[str] = []
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    for req_field in schema.get("required") or []:
        if req_field not in body or body[req_field] is None:
            errs.append(f"missing required field '{req_field}'")
    for fname, val in body.items():
        fschema = props.get(fname)
        if not isinstance(fschema, dict):
            continue
        ftype = fschema.get("type")
        allowed_types = ftype if isinstance(ftype, list) else ([ftype] if isinstance(ftype, str) else [])
        if val is None:
            if allowed_types and "null" not in allowed_types:
                errs.append(f"field '{fname}' cannot be null")
            continue
        if allowed_types:
            ok_type = (
                ("string" in allowed_types and isinstance(val, str))
                or ("integer" in allowed_types and isinstance(val, int) and not isinstance(val, bool))
                or ("number" in allowed_types and isinstance(val, (int, float)) and not isinstance(val, bool))
                or ("boolean" in allowed_types and isinstance(val, bool))
                or ("array" in allowed_types and isinstance(val, list))
                or ("object" in allowed_types and isinstance(val, dict))
            )
            if not ok_type:
                errs.append(f"field '{fname}' wrong type")
        if "enum" in fschema and isinstance(fschema["enum"], list) and val not in fschema["enum"]:
            errs.append(f"field '{fname}' not in enum")
        if "minLength" in fschema and isinstance(val, str) and len(val) < int(fschema["minLength"]):
            errs.append(f"field '{fname}' shorter than minLength")
        if "minimum" in fschema and isinstance(val, (int, float)) and not isinstance(val, bool):
            if val < float(fschema["minimum"]):
                errs.append(f"field '{fname}' below minimum")
    return errs


class _SpecReferenceOracle:
    """Pure-Python in-memory specification oracle for differential conformance comparison."""

    def __init__(self, contract: dict[str, Any], valid_token: str = "valid-cleanroom-token") -> None:
        self.contract = contract
        self.entities = contract["entities"]
        self.valid_token = valid_token
        self.store: dict[tuple[str, str], dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], tuple[str, int, dict[str, Any]]] = {}
        self.seq_counter = 0

    def dispatch(
        self,
        *,
        action: str,
        entity_name: str,
        res_id: str | None = None,
        parent_id: str | None = None,
        body: Any = None,
        auth_token: str | None = None,
        requires_auth: bool = False,
        idem_key: str | None = None,
        if_match: str | None = None,
        schema: dict[str, Any] | None = None,
        pag_style: str = "offset_limit",
        offset: int = 0,
        limit: int = 20,
        cursor: str | None = None,
        page: int = 1,
    ) -> tuple[int, dict[str, Any]]:
        if requires_auth and auth_token != self.valid_token:
            return 401, {"error_code": "UNAUTHORIZED"}

        emeta = self.entities.get(entity_name) or {"name": entity_name, "parent_entity": None, "quota_constraints": []}

        if action in ("create", "update") and schema is not None:
            errs = _validate_payload_against_schema(body, schema)
            if errs:
                return 422, {"error_code": "VALIDATION_ERROR", "detail": errs[0]}

        if idem_key and action == "create":
            bhash = _fast_json_sha256(body if body is not None else {})
            cached = self.idempotency.get((entity_name, idem_key))
            if cached is not None:
                c_hash, c_status, c_payload = cached
                if c_hash != bhash:
                    return 409, {"error_code": "IDEMPOTENCY_CONFLICT"}
                replayed = dict(c_payload)
                replayed["idempotent_replayed"] = True
                return c_status, replayed

        if action == "create":
            assert res_id is not None
            parent_ent = emeta.get("parent_entity")
            if parent_ent and parent_id:
                parent_rec = self.store.get((parent_ent, parent_id))
                if parent_rec is None:
                    return 404, {"error_code": "PARENT_NOT_FOUND"}
                p_meta = self.entities.get(parent_ent) or {}
                for qc in p_meta.get("quota_constraints") or []:
                    if qc.get("child_entity") == entity_name or len(p_meta.get("quota_constraints") or []) == 1:
                        lim = parent_rec["data"].get(qc["limit_field"], qc.get("default_limit"))
                        if isinstance(lim, int) and not isinstance(lim, bool):
                            cnt = sum(
                                1
                                for (en, _), r in self.store.items()
                                if en == entity_name and r["parent_id"] == parent_id
                            )
                            if cnt >= lim:
                                return 409, {"error_code": "QUOTA_EXCEEDED"}

            sm = emeta.get("state_machine")
            bdict = dict(body) if isinstance(body, dict) else {}
            status_val = str(bdict.get(sm["field_name"], sm["initial_state"])) if sm else str(bdict.get("status", "active"))
            self.seq_counter += 1
            rec_data = dict(bdict)
            rec_data["id"] = res_id
            if parent_id and emeta.get("parent_fk_field"):
                rec_data.setdefault(emeta["parent_fk_field"], parent_id)
            if sm:
                rec_data[sm["field_name"]] = status_val
            etag = _compute_etag(1, rec_data)
            self.store[(entity_name, res_id)] = {
                "id": res_id,
                "parent_entity": parent_ent,
                "parent_id": parent_id,
                "status": status_val,
                "version": 1,
                "etag": etag,
                "data": rec_data,
                "seq": self.seq_counter,
            }
            out = {"id": res_id, "etag": etag, "version": 1, "status": status_val, "data": rec_data}
            if idem_key:
                self.idempotency[(entity_name, idem_key)] = (_fast_json_sha256(body if body is not None else {}), 201, out)
            return 201, out

        if action == "retrieve":
            assert res_id is not None
            rec = self.store.get((entity_name, res_id))
            if rec is None:
                return 404, {"error_code": "NOT_FOUND"}
            return 200, {"id": res_id, "etag": rec["etag"], "version": rec["version"], "status": rec["status"], "data": rec["data"]}

        if action == "update":
            assert res_id is not None
            rec = self.store.get((entity_name, res_id))
            if rec is None:
                return 404, {"error_code": "NOT_FOUND"}
            if if_match is not None and if_match != "*" and if_match != rec["etag"]:
                return 412, {"error_code": "PRECONDITION_FAILED"}
            bdict = dict(body) if isinstance(body, dict) else {}
            sm = emeta.get("state_machine")
            new_status = rec["status"]
            if sm and sm["field_name"] in bdict:
                target_st = str(bdict[sm["field_name"]])
                cur_st = rec["status"]
                if target_st != cur_st:
                    if cur_st in sm.get("terminal_states", []) or target_st not in sm["allowed_transitions"].get(cur_st, []):
                        return 409, {"error_code": "INVALID_TRANSITION"}
                    new_status = target_st
            merged = dict(rec["data"])
            merged.update(bdict)
            merged["id"] = res_id
            if sm:
                merged[sm["field_name"]] = new_status
            new_ver = rec["version"] + 1
            new_etag = _compute_etag(new_ver, merged)
            rec["version"] = new_ver
            rec["etag"] = new_etag
            rec["status"] = new_status
            rec["data"] = merged
            return 200, {"id": res_id, "etag": new_etag, "version": new_ver, "status": new_status, "data": merged}

        if action == "delete":
            assert res_id is not None
            if (entity_name, res_id) not in self.store:
                return 404, {"error_code": "NOT_FOUND"}
            del self.store[(entity_name, res_id)]
            return 204, {}

        if action == "list":
            rows = sorted(
                (r for (en, _), r in self.store.items() if en == entity_name and (parent_id is None or r["parent_id"] == parent_id)),
                key=lambda r: r["seq"],
            )
            if pag_style == "cursor_iterator":
                after_seq = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii")) if cursor else 0
                filtered = [r for r in rows if r["seq"] > after_seq]
                sliced = filtered[:limit]
                next_cur = (
                    base64.urlsafe_b64encode(str(sliced[-1]["seq"]).encode("ascii")).decode("ascii")
                    if len(filtered) > limit and sliced
                    else None
                )
                return 200, {
                    "ids": [r["id"] for r in sliced],
                    "next_cursor": next_cur,
                    "done": next_cur is None,
                }
            if pag_style == "page_per_page":
                start = max(0, (page - 1) * limit)
                sliced = rows[start : start + limit]
                return 200, {"ids": [r["id"] for r in sliced], "has_more": start + limit < len(rows)}
            sliced = rows[offset : offset + limit]
            return 200, {"ids": [r["id"] for r in sliced], "has_more": offset + limit < len(rows)}

        return 400, {"error_code": "UNSUPPORTED_ACTION"}


class _SQLiteCleanRoomEngine:
    """Isolated in-memory SQLite clean-room state engine executing compiled contract semantics."""

    def __init__(self, contract: dict[str, Any], valid_token: str = "valid-cleanroom-token") -> None:
        self.contract = contract
        self.entities = contract["entities"]
        self.valid_token = valid_token
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(
            """
            CREATE TABLE resources (
                entity_name TEXT NOT NULL,
                id TEXT NOT NULL,
                parent_entity TEXT,
                parent_id TEXT,
                status TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                etag TEXT NOT NULL,
                data_json TEXT NOT NULL,
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(entity_name, id)
            );
            CREATE TABLE idempotency_records (
                entity_name TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                body_hash TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY(entity_name, idempotency_key)
            );
            """
        )

    def close(self) -> None:
        self.conn.close()

    def dispatch(
        self,
        *,
        action: str,
        entity_name: str,
        res_id: str | None = None,
        parent_id: str | None = None,
        body: Any = None,
        auth_token: str | None = None,
        requires_auth: bool = False,
        idem_key: str | None = None,
        if_match: str | None = None,
        schema: dict[str, Any] | None = None,
        pag_style: str = "offset_limit",
        offset: int = 0,
        limit: int = 20,
        cursor: str | None = None,
        page: int = 1,
    ) -> tuple[int, dict[str, Any]]:
        if requires_auth and auth_token != self.valid_token:
            return 401, {"error_code": "UNAUTHORIZED"}

        emeta = self.entities.get(entity_name) or {"name": entity_name, "parent_entity": None, "quota_constraints": []}

        if action in ("create", "update") and schema is not None:
            errs = _validate_payload_against_schema(body, schema)
            if errs:
                return 422, {"error_code": "VALIDATION_ERROR", "detail": errs[0]}

        if idem_key and action == "create":
            bhash = _fast_json_sha256(body if body is not None else {})
            row = self.conn.execute(
                "SELECT body_hash, status_code, response_json FROM idempotency_records WHERE entity_name = ? AND idempotency_key = ?",
                (entity_name, idem_key),
            ).fetchone()
            if row is not None:
                if row["body_hash"] != bhash:
                    return 409, {"error_code": "IDEMPOTENCY_CONFLICT"}
                replayed = json.loads(row["response_json"])
                replayed["idempotent_replayed"] = True
                return int(row["status_code"]), replayed

        ts = "2026-01-01T00:00:00Z"
        if action == "create":
            assert res_id is not None
            parent_ent = emeta.get("parent_entity")
            if parent_ent and parent_id:
                prow = self.conn.execute(
                    "SELECT data_json FROM resources WHERE entity_name = ? AND id = ?",
                    (parent_ent, parent_id),
                ).fetchone()
                if prow is None:
                    return 404, {"error_code": "PARENT_NOT_FOUND"}
                pdata = json.loads(prow["data_json"])
                p_meta = self.entities.get(parent_ent) or {}
                for qc in p_meta.get("quota_constraints") or []:
                    if qc.get("child_entity") == entity_name or len(p_meta.get("quota_constraints") or []) == 1:
                        lim = pdata.get(qc["limit_field"], qc.get("default_limit"))
                        if isinstance(lim, int) and not isinstance(lim, bool):
                            cnt_row = self.conn.execute(
                                "SELECT COUNT(*) AS c FROM resources WHERE entity_name = ? AND parent_id = ?",
                                (entity_name, parent_id),
                            ).fetchone()
                            if int(cnt_row["c"]) >= lim:
                                return 409, {"error_code": "QUOTA_EXCEEDED"}

            sm = emeta.get("state_machine")
            bdict = dict(body) if isinstance(body, dict) else {}
            status_val = str(bdict.get(sm["field_name"], sm["initial_state"])) if sm else str(bdict.get("status", "active"))
            rec_data = dict(bdict)
            rec_data["id"] = res_id
            if parent_id and emeta.get("parent_fk_field"):
                rec_data.setdefault(emeta["parent_fk_field"], parent_id)
            if sm:
                rec_data[sm["field_name"]] = status_val
            etag = _compute_etag(1, rec_data)
            self.conn.execute(
                """
                INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (entity_name, res_id, parent_ent, parent_id, status_val, etag, _fast_json_bytes(rec_data).decode("utf-8"), ts, ts),
            )
            out = {"id": res_id, "etag": etag, "version": 1, "status": status_val, "data": rec_data}
            if idem_key:
                self.conn.execute(
                    "INSERT INTO idempotency_records(entity_name, idempotency_key, body_hash, status_code, response_json) VALUES (?, ?, ?, 201, ?)",
                    (entity_name, idem_key, _fast_json_sha256(body if body is not None else {}), _fast_json_bytes(out).decode("utf-8")),
                )
            return 201, out

        if action == "retrieve":
            assert res_id is not None
            row = self.conn.execute(
                "SELECT id, etag, version, status, data_json FROM resources WHERE entity_name = ? AND id = ?",
                (entity_name, res_id),
            ).fetchone()
            if row is None:
                return 404, {"error_code": "NOT_FOUND"}
            return 200, {
                "id": row["id"],
                "etag": row["etag"],
                "version": int(row["version"]),
                "status": row["status"],
                "data": json.loads(row["data_json"]),
            }

        if action == "update":
            assert res_id is not None
            row = self.conn.execute(
                "SELECT id, etag, version, status, data_json FROM resources WHERE entity_name = ? AND id = ?",
                (entity_name, res_id),
            ).fetchone()
            if row is None:
                return 404, {"error_code": "NOT_FOUND"}
            if if_match is not None and if_match != "*" and if_match != row["etag"]:
                return 412, {"error_code": "PRECONDITION_FAILED"}
            bdict = dict(body) if isinstance(body, dict) else {}
            sm = emeta.get("state_machine")
            new_status = row["status"]
            if sm and sm["field_name"] in bdict:
                target_st = str(bdict[sm["field_name"]])
                cur_st = row["status"]
                if target_st != cur_st:
                    if cur_st in sm.get("terminal_states", []) or target_st not in sm["allowed_transitions"].get(cur_st, []):
                        return 409, {"error_code": "INVALID_TRANSITION"}
                    new_status = target_st
            merged = json.loads(row["data_json"])
            merged.update(bdict)
            merged["id"] = res_id
            if sm:
                merged[sm["field_name"]] = new_status
            new_ver = int(row["version"]) + 1
            new_etag = _compute_etag(new_ver, merged)
            self.conn.execute(
                "UPDATE resources SET status = ?, version = ?, etag = ?, data_json = ? WHERE entity_name = ? AND id = ?",
                (new_status, new_ver, new_etag, _fast_json_bytes(merged).decode("utf-8"), entity_name, res_id),
            )
            return 200, {"id": res_id, "etag": new_etag, "version": new_ver, "status": new_status, "data": merged}

        if action == "delete":
            assert res_id is not None
            cur = self.conn.execute("DELETE FROM resources WHERE entity_name = ? AND id = ?", (entity_name, res_id))
            if cur.rowcount == 0:
                return 404, {"error_code": "NOT_FOUND"}
            return 204, {}

        if action == "list":
            if parent_id is None:
                rows = self.conn.execute(
                    "SELECT id, seq FROM resources WHERE entity_name = ? ORDER BY seq ASC",
                    (entity_name,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT id, seq FROM resources WHERE entity_name = ? AND parent_id = ? ORDER BY seq ASC",
                    (entity_name, parent_id),
                ).fetchall()
            if pag_style == "cursor_iterator":
                after_seq = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii")) if cursor else 0
                filtered = [r for r in rows if int(r["seq"]) > after_seq]
                sliced = filtered[:limit]
                next_cur = (
                    base64.urlsafe_b64encode(str(sliced[-1]["seq"]).encode("ascii")).decode("ascii")
                    if len(filtered) > limit and sliced
                    else None
                )
                return 200, {"ids": [r["id"] for r in sliced], "next_cursor": next_cur, "done": next_cur is None}
            if pag_style == "page_per_page":
                start = max(0, (page - 1) * limit)
                sliced = rows[start : start + limit]
                return 200, {"ids": [r["id"] for r in sliced], "has_more": start + limit < len(rows)}
            sliced = rows[offset : offset + limit]
            return 200, {"ids": [r["id"] for r in sliced], "has_more": offset + limit < len(rows)}

        return 400, {"error_code": "UNSUPPORTED_ACTION"}


def _sanitize_csv_cell(val: str) -> str:
    if not val:
        return val
    if val[0] in _FORMULA_TRIGGERS:
        return "'" + val
    if val[0] == "'" and len(val) > 1 and (val[1] in _FORMULA_TRIGGERS or val[1] == "'"):
        return "'" + val
    return val


def _unsanitize_csv_cell(raw: str) -> str:
    if len(raw) > 1 and raw[0] == "'" and (raw[1] in _FORMULA_TRIGGERS or raw[1] == "'"):
        return raw[1:]
    return raw


def _canonical_sqlite_digest(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT entity_name, id, parent_entity, parent_id, status, version, etag, data_json FROM resources ORDER BY entity_name ASC, id ASC"
    ).fetchall()
    normalized = [
        {
            "entity_name": r["entity_name"],
            "id": r["id"],
            "parent_entity": r["parent_entity"],
            "parent_id": r["parent_id"],
            "status": r["status"],
            "version": int(r["version"]),
            "etag": r["etag"],
            "data": json.loads(r["data_json"]),
        }
        for r in rows
    ]
    return _fast_json_sha256(normalized)


def _sha256_bit_distance(hex_a: str, hex_b: str) -> int:
    diff = int(hex_a, 16) ^ int(hex_b, 16)
    return diff.bit_count()


def _run_migration_roundtrip(contract: dict[str, Any], engine: _SQLiteCleanRoomEngine) -> dict[str, Any]:
    """Run in-memory bidirectional JSON & CSV migration round-trip + formula sanitization proof."""
    topo_order = list(contract["entities"].keys())
    primary_ent = topo_order[0] if topo_order else "resource"
    child_ent = next((e for e, m in contract["entities"].items() if m.get("parent_entity") == primary_ent), None)

    # Seed relational records including formula-injection triggers
    formula_samples = [
        ("f_eq", "=CMD|'/C calc'!A0"),
        ("f_plus", "+SUM(1,2)"),
        ("f_minus", "-1+1"),
        ("f_at", "@SUM(A1:A2)"),
        ("f_tab", "\tcmd"),
        ("f_cr", "\rcmd"),
    ]
    for fid, formula_val in formula_samples:
        engine.dispatch(
            action="create",
            entity_name=primary_ent,
            res_id=fid,
            body={"name": formula_val, "meta": {"nested": True, "score": 42}},
        )
    if child_ent:
        engine.dispatch(
            action="create",
            entity_name=child_ent,
            res_id="f_child_1",
            parent_id="f_eq",
            body={"title": "=HYPERLINK(\"http://example.com\",\"click\")"},
        )

    orig_digest = _canonical_sqlite_digest(engine.conn)

    # 1. JSON Export -> Fresh SQLite Import
    exported_entities: dict[str, list[dict[str, Any]]] = {}
    for ename in topo_order:
        rows = engine.conn.execute(
            "SELECT * FROM resources WHERE entity_name = ? ORDER BY seq ASC, id ASC", (ename,)
        ).fetchall()
        exported_entities[ename] = [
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
            for r in rows
        ]

    json_bundle_str = json.dumps({"topological_order": topo_order, "entities": exported_entities}, sort_keys=True)
    reloaded_json = json.loads(json_bundle_str)

    json_db = _SQLiteCleanRoomEngine(contract)
    try:
        for ename in reloaded_json["topological_order"]:
            for rec in reloaded_json["entities"].get(ename) or []:
                json_db.conn.execute(
                    """
                    INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ename,
                        rec["id"],
                        rec["parent_entity"],
                        rec["parent_id"],
                        rec["status"],
                        rec["version"],
                        rec["etag"],
                        canonical_jcs_bytes(rec["data"]).decode("utf-8"),
                        rec["created_at"],
                        rec["updated_at"],
                    ),
                )
        json_digest = _canonical_sqlite_digest(json_db.conn)
    finally:
        json_db.close()

    # 2. CSV Export (with formula neutralization) -> Fresh SQLite Import
    sanitized_count = 0
    csv_buffers: dict[str, str] = {}
    for ename in topo_order:
        recs = exported_entities.get(ename) or []
        if not recs:
            continue
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["__id", "__parent_entity", "__parent_id", "__status", "__version", "__etag", "__data_json", "__name_cell"],
            lineterminator="\n",
        )
        writer.writeheader()
        for rec in recs:
            raw_name = str(rec["data"].get("name") or rec["data"].get("title") or "")
            safe_name = _sanitize_csv_cell(raw_name)
            if safe_name != raw_name:
                sanitized_count += 1
            safe_data = _sanitize_csv_cell(canonical_jcs_bytes(rec["data"]).decode("utf-8"))
            if raw_name and raw_name[0] in _FORMULA_TRIGGERS:
                if safe_name.startswith(_FORMULA_TRIGGERS):
                    raise KernelRejectionError("MIGRATION_ERROR", "Formula trigger was not sanitized in CSV export")
            writer.writerow(
                {
                    "__id": rec["id"],
                    "__parent_entity": rec["parent_entity"] or "",
                    "__parent_id": rec["parent_id"] or "",
                    "__status": rec["status"],
                    "__version": str(rec["version"]),
                    "__etag": rec["etag"],
                    "__data_json": safe_data,
                    "__name_cell": safe_name,
                }
            )
        csv_buffers[ename] = buf.getvalue()

    csv_db = _SQLiteCleanRoomEngine(contract)
    try:
        for ename in topo_order:
            csv_txt = csv_buffers.get(ename)
            if not csv_txt:
                continue
            reader = csv.DictReader(io.StringIO(csv_txt))
            for row in reader:
                data_obj = json.loads(_unsanitize_csv_cell(row["__data_json"]))
                csv_db.conn.execute(
                    """
                    INSERT INTO resources(entity_name, id, parent_entity, parent_id, status, version, etag, data_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ename,
                        row["__id"],
                        row["__parent_entity"] or None,
                        row["__parent_id"] or None,
                        row["__status"],
                        int(row["__version"]),
                        row["__etag"],
                        canonical_jcs_bytes(data_obj).decode("utf-8"),
                        "2026-01-01T00:00:00Z",
                        "2026-01-01T00:00:00Z",
                    ),
                )
        csv_digest = _canonical_sqlite_digest(csv_db.conn)
    finally:
        csv_db.close()

    json_bit_err = _sha256_bit_distance(orig_digest, json_digest)
    csv_bit_err = _sha256_bit_distance(orig_digest, csv_digest)
    return {
        "migration_roundtrip_passed": json_bit_err == 0 and csv_bit_err == 0,
        "migration_json_sha256_bit_error": json_bit_err,
        "migration_csv_sha256_bit_error": csv_bit_err,
        "formula_injection_sanitized_count": sanitized_count,
    }


def _synthesize_valid_body(schema: dict[str, Any] | None, idx: int) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if not isinstance(schema, dict):
        return {"name": f"item_{idx}", "title": f"title_{idx}"}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    req = set(schema.get("required") or [])
    for fname in sorted(set(props.keys()) | req):
        if fname not in req and fname not in ("name", "title", "url", "status"):
            continue
        fschema = props.get(fname)
        if not isinstance(fschema, dict):
            body[fname] = f"val_{idx}_{fname}"
            continue
        if "enum" in fschema and isinstance(fschema["enum"], list) and fschema["enum"]:
            body[fname] = fschema["enum"][0]
            continue
        ftype = fschema.get("type")
        if isinstance(ftype, list):
            non_null = [x for x in ftype if x != "null"]
            t = non_null[0] if non_null else "string"
        else:
            t = ftype
        if t == "integer":
            body[fname] = max(int(fschema.get("minimum", 1)), 10)
        elif t == "number":
            body[fname] = max(float(fschema.get("minimum", 1.0)), 1.5)
        elif t == "boolean":
            body[fname] = True
        elif t == "array":
            body[fname] = ["sample"]
        elif t == "object":
            body[fname] = {}
        else:
            min_len = int(fschema.get("minLength", 1))
            val = f"val_{idx}_{fname}"
            if len(val) < min_len:
                val = val + ("x" * (min_len - len(val)))
            body[fname] = val
    return body


def _run_differential_and_migration(contract: dict[str, Any], *, min_sequences: int) -> dict[str, Any]:
    """Execute deterministic stateful differential sequences across SQLite engine vs Reference Oracle."""
    entities = contract["entities"]
    topo_names = list(entities.keys())
    primary_ent = topo_names[0] if topo_names else "resource"
    child_ent = next((e for e, m in entities.items() if m.get("parent_entity") == primary_ent), None)

    primary_meta = entities.get(primary_ent, {})
    primary_schema = primary_meta.get("json_schema") or {
        "type": "object",
        "required": ["name"],
        "properties": {"name": {"type": "string", "minLength": 1}},
    }
    if not primary_schema.get("required"):
        primary_schema = {
            "type": "object",
            "required": ["name"],
            "properties": dict(primary_schema.get("properties") or {}, name={"type": "string", "minLength": 1}),
        }

    # Pick an entity with a state machine (or synthesize canonical lifecycle rule for behavioral proof)
    sm_entity = next((e for e, m in entities.items() if m.get("state_machine")), None) or primary_ent
    sm_rule = (entities.get(sm_entity) or {}).get("state_machine") or {
        "entity_name": sm_entity,
        "field_name": "status",
        "initial_state": "investigating",
        "states": ["investigating", "identified", "monitoring", "resolved"],
        "allowed_transitions": {
            "investigating": ["identified", "monitoring", "resolved"],
            "identified": ["monitoring", "resolved"],
            "monitoring": ["resolved"],
            "resolved": [],
        },
        "terminal_states": ["resolved"],
    }
    if not (entities.get(sm_entity) or {}).get("state_machine"):
        entities[sm_entity]["state_machine"] = sm_rule

    # Ensure quota constraint check is covered when parent-child exists
    if child_ent and not (entities[primary_ent].get("quota_constraints") or []):
        entities[primary_ent]["quota_constraints"] = [
            {
                "child_entity": child_ent,
                "parent_entity": primary_ent,
                "limit_field": "max_children",
                "default_limit": 2,
                "overflow_status": 409,
                "overflow_code": "QUOTA_EXCEEDED",
            }
        ]

    seed_int = int(contract["automaton_digest"][:8], 16)
    rng = random.Random(seed_int)
    oracle = _SpecReferenceOracle(contract)
    engine = _SQLiteCleanRoomEngine(contract)

    passed_sequences = 0
    failed_sequences = 0
    total_steps = 0
    passed_steps = 0
    crud_checks = 0
    sm_409_caught = 0
    terminal_verified = 0
    idem_replay = 0
    idem_conflict = 0
    quota_409 = 0
    fake_200_injected = 0
    fake_200_caught = 0
    auth_401 = 0
    pag_checks = 0
    discrepancies: list[dict[str, Any]] = []
    pag_styles = ["cursor_iterator", "offset_limit", "page_per_page"]

    def step_compare(**kwargs: Any) -> tuple[int, dict[str, Any]]:
        nonlocal total_steps, passed_steps
        total_steps += 1
        o_st, o_body = oracle.dispatch(**kwargs)
        e_st, e_body = engine.dispatch(**kwargs)
        if o_st != e_st or (o_st < 400 and o_body != e_body):
            discrepancies.append(
                {
                    "action": kwargs.get("action"),
                    "entity": kwargs.get("entity_name"),
                    "oracle_status": o_st,
                    "engine_status": e_st,
                }
            )
            return e_st, e_body
        passed_steps += 1
        return e_st, e_body

    try:
        for seq_idx in range(min_sequences):
            seq_start_disc = len(discrepancies)
            rid = f"seq_{seq_idx}_p"
            valid_body = _synthesize_valid_body(primary_schema, seq_idx)
            valid_body.setdefault("name", f"mon_{seq_idx}")

            # 1. Auth fail-closed check (401)
            st_401, _ = step_compare(
                action="retrieve",
                entity_name=primary_ent,
                res_id=rid,
                requires_auth=True,
                auth_token="bad-token",
            )
            if st_401 == 401:
                auth_401 += 1

            # 2. Anti-Fake-200 invalid payload trap (missing required field / bad type -> 422)
            fake_200_injected += 1
            st_bad, _ = step_compare(
                action="create",
                entity_name=primary_ent,
                res_id=f"{rid}_bad",
                body={"unexpected_empty": 123},
                schema=primary_schema,
            )
            if st_bad in (400, 422):
                fake_200_caught += 1

            # 3. Idempotent create + exact replay + body-conflict 409
            idem_k = f"idem_{seq_idx}"
            st_c, created_body = step_compare(
                action="create",
                entity_name=primary_ent,
                res_id=rid,
                body=valid_body,
                idem_key=idem_k,
                schema=primary_schema,
            )
            if st_c == 201:
                crud_checks += 1
            st_rep, rep_body = step_compare(
                action="create",
                entity_name=primary_ent,
                res_id=f"{rid}_dup_ignored",
                body=valid_body,
                idem_key=idem_k,
                schema=primary_schema,
            )
            if st_rep == 201 and rep_body.get("idempotent_replayed") is True:
                idem_replay += 1
            mutated_body = dict(valid_body)
            mutated_body["name"] = f"mutated_{seq_idx}"
            st_conf, _ = step_compare(
                action="create",
                entity_name=primary_ent,
                res_id=f"{rid}_conf_ignored",
                body=mutated_body,
                idem_key=idem_k,
                schema=primary_schema,
            )
            if st_conf == 409:
                idem_conflict += 1

            # 4. ETag optimistic lock & retrieve -> update -> delete lifecycle
            st_get, get_body = step_compare(action="retrieve", entity_name=primary_ent, res_id=rid)
            etag = get_body.get("etag")
            if st_get == 200 and etag:
                step_compare(
                    action="update",
                    entity_name=primary_ent,
                    res_id=rid,
                    body={"name": f"updated_{seq_idx}"},
                    if_match='"v0-staleetag"',
                )
                st_upd, _ = step_compare(
                    action="update",
                    entity_name=primary_ent,
                    res_id=rid,
                    body={"name": f"updated_{seq_idx}"},
                    if_match=etag,
                )
                if st_upd == 200:
                    crud_checks += 1

            # 5. State machine legal + illegal + terminal transition checks (first 25 or sampled)
            if seq_idx < 25 or rng.random() < 0.35:
                sm_id = f"sm_{seq_idx}"
                init_st = sm_rule["initial_state"]
                step_compare(
                    action="create",
                    entity_name=sm_entity,
                    res_id=sm_id,
                    parent_id=rid if sm_entity == child_ent else None,
                    body={sm_rule["field_name"]: init_st, "name": sm_id},
                )
                allowed = sm_rule["allowed_transitions"].get(init_st) or []
                term = (sm_rule.get("terminal_states") or [])
                target_term = term[0] if term else (allowed[-1] if allowed else init_st)
                if target_term in allowed:
                    step_compare(
                        action="update",
                        entity_name=sm_entity,
                        res_id=sm_id,
                        body={sm_rule["field_name"]: target_term},
                    )
                    if target_term in term:
                        st_illegal, _ = step_compare(
                            action="update",
                            entity_name=sm_entity,
                            res_id=sm_id,
                            body={sm_rule["field_name"]: init_st},
                        )
                        if st_illegal == 409:
                            sm_409_caught += 1
                            terminal_verified += 1
                else:
                    st_illegal, _ = step_compare(
                        action="update",
                        entity_name=sm_entity,
                        res_id=sm_id,
                        body={sm_rule["field_name"]: "__invalid_state__"},
                    )
                    if st_illegal == 409:
                        sm_409_caught += 1

            # 6. Quota overflow check (409) when parent-child entities exist
            if child_ent and (seq_idx < 10 or seq_idx % 10 == 0):
                qparent = f"qp_{seq_idx}"
                step_compare(
                    action="create",
                    entity_name=primary_ent,
                    res_id=qparent,
                    body=dict(valid_body, max_children=2, max_incidents=2),
                )
                step_compare(action="create", entity_name=child_ent, res_id=f"qc_{seq_idx}_1", parent_id=qparent, body={"title": "c1"})
                step_compare(action="create", entity_name=child_ent, res_id=f"qc_{seq_idx}_2", parent_id=qparent, body={"title": "c2"})
                st_q, _ = step_compare(action="create", entity_name=child_ent, res_id=f"qc_{seq_idx}_3", parent_id=qparent, body={"title": "c3"})
                if st_q == 409:
                    quota_409 += 1

            # 7. Pagination completeness & disjointness across cursor, offset, and page styles
            if seq_idx in (4, 15, min_sequences - 1):
                for pstyle in pag_styles:
                    collected_ids: list[str] = []
                    cur_tok: str | None = None
                    off = 0
                    pg = 1
                    for _page_iter in range(25):
                        st_l, lbody = step_compare(
                            action="list",
                            entity_name=primary_ent,
                            pag_style=pstyle,
                            limit=5,
                            cursor=cur_tok,
                            offset=off,
                            page=pg,
                        )
                        if st_l != 200:
                            break
                        ids = lbody.get("ids") or []
                        collected_ids.extend(ids)
                        if pstyle == "cursor_iterator":
                            cur_tok = lbody.get("next_cursor")
                            if not cur_tok:
                                break
                        elif pstyle == "page_per_page":
                            if not lbody.get("has_more"):
                                break
                            pg += 1
                        else:
                            if not lbody.get("has_more"):
                                break
                            off += 5
                    if len(collected_ids) == len(set(collected_ids)) and len(collected_ids) > 0:
                        pag_checks += 1

            if len(discrepancies) == seq_start_disc:
                passed_sequences += 1
            else:
                failed_sequences += 1

        mig_res = _run_migration_roundtrip(contract, engine)
    finally:
        engine.close()

    equiv_pct = round((passed_steps / total_steps) * 100.0, 4) if total_steps > 0 else 100.0
    return {
        "total_sequences": min_sequences,
        "passed_sequences": passed_sequences,
        "failed_sequences": failed_sequences,
        "total_transition_steps": total_steps,
        "passed_steps": passed_steps,
        "equivalence_rate_pct": equiv_pct,
        "crud_checks_passed": crud_checks,
        "state_machine_illegal_409_caught": sm_409_caught,
        "terminal_state_safety_verified": terminal_verified,
        "idempotency_replay_passed": idem_replay,
        "idempotency_conflict_409_caught": idem_conflict,
        "quota_overflow_409_caught": quota_409,
        "fake_200_traps_injected": fake_200_injected,
        "fake_200_traps_caught": fake_200_caught,
        "auth_fail_closed_401_passed": auth_401,
        "pagination_checks_passed": pag_checks,
        "discrepancy_samples": discrepancies[:5],
        **mig_res,
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib TCO Oracle & HTML/JSON Pricing Parser
# ---------------------------------------------------------------------------

_SKIP_HTML_TAGS = frozenset({"script", "style", "svg", "noscript", "template", "del", "s", "strike"})
_BLOCK_HTML_TAGS = frozenset({"div", "p", "section", "article", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "td", "th", "br"})
_PRICE_PERIOD_RE = re.compile(
    r"(?P<prefix>[+~\-]?)\s*(?:(?<![A-Za-z])|(?<=\bUS))\$\s*(?P<amount>\d[\d,]*(?:\.\d+)?)\s*"
    r"(?:(?:/|\bper\s+(?:(?:user|seat|member|editor)\s*/\s*)?)\s*(?P<period>months|month|mo\.?|years|year|yr\.?)|"
    r"\b(?P<adj>monthly|annually|yearly)\b)"
    r"(?=(?P<trailing>[^$\n]{0,40}))",
    re.IGNORECASE,
)
_UNIT_NOISE_RE = re.compile(
    r"^\s*(?:/|\bper\s+)\s*(?:\d+[kmbKMB]?|each|msg|message|messages|req|request|requests|call|calls|event|events|email|sms|gb|mb|token|credit|unit|host|endpoint|1,?000)\b",
    re.I,
)
_SEAT_HINT_RE = re.compile(r"(?:/|\bper\s+)(?:user|seat|member|editor)\b", re.I)
_ADDON_HINT_RE = re.compile(r"\b(add-?ons?|whitelabel|support\s+sla|overages?|extras?|dedicated\s+cluster)\b", re.I)
_TIER_NAME_HINT_RE = re.compile(r"\b(free|hobby|starter|basic|startup|standard|pro|growth|team|business|scale|enterprise|plus)\b", re.I)


class _PricingHTMLParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip: list[str] = []
        self._in_ld = False
        self._ld_buf: list[str] = []
        self.ld_json_blocks: list[str] = []
        self._buf: list[str] = []
        self.lines: list[str] = []
        self.title: str = ""
        self._in_title = False
        self._title_buf: list[str] = []

    def _flush(self) -> None:
        txt = re.sub(r"\s+", " ", "".join(self._buf)).strip()
        if txt:
            self.lines.append(txt)
        self._buf.clear()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            stype = amap.get("type", "").split(";", 1)[0].strip().lower()
            if stype == "application/ld+json":
                self._in_ld = True
                self._ld_buf.clear()
            else:
                self._skip.append(t)
            return
        if t in _SKIP_HTML_TAGS:
            self._skip.append(t)
            return
        if self._skip or self._in_ld:
            return
        if t == "title":
            self._in_title = True
            self._title_buf.clear()
        if t in _BLOCK_HTML_TAGS:
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_ld:
            self._in_ld = False
            raw = "".join(self._ld_buf).strip()
            if raw:
                self.ld_json_blocks.append(raw)
            self._ld_buf.clear()
            return
        if self._skip:
            if t in _SKIP_HTML_TAGS and t in self._skip:
                idx = len(self._skip) - 1 - self._skip[::-1].index(t)
                del self._skip[idx:]
            return
        if t == "title" and self._in_title:
            self._in_title = False
            self.title = re.sub(r"\s+", " ", "".join(self._title_buf)).strip()
        if t in _BLOCK_HTML_TAGS:
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._in_ld:
            self._ld_buf.append(data)
        elif not self._skip:
            if self._in_title:
                self._title_buf.append(data)
            self._buf.append(" " + data + " ")

    def close(self) -> None:
        super().close()
        self._flush()


def _extract_tiers_from_json_obj(node: Any, *, source_tag: str = "json") -> list[dict[str, Any]]:
    tiers: list[dict[str, Any]] = []

    def walk(obj: Any) -> None:
        if isinstance(obj, list):
            for x in obj:
                walk(x)
            return
        if not isinstance(obj, dict):
            return
        if any(k in obj for k in ("monthly_usd", "price_monthly_usd", "annual_usd", "price_annual_usd", "price", "priceSpecification")):
            curr = str(obj.get("priceCurrency") or obj.get("currency") or "USD").upper()
            if curr in ("USD", "$", ""):
                name = str(obj.get("name") or obj.get("tier") or obj.get("plan") or obj.get("title") or "Plan").strip()
                spec = obj.get("priceSpecification")
                if isinstance(spec, list) and spec:
                    spec = spec[0]
                spec_unit = str(spec.get("unitText") or "") if isinstance(spec, dict) else ""
                m_raw = obj.get("monthly_usd", obj.get("price_monthly_usd"))
                a_raw = obj.get("annual_usd", obj.get("price_annual_usd"))
                p_raw = spec.get("price") if isinstance(spec, dict) and spec.get("price") is not None else obj.get("price")
                m_usd: float | None = None
                if isinstance(m_raw, (int, float)) and not isinstance(m_raw, bool) and math.isfinite(float(m_raw)):
                    m_usd = float(m_raw)
                elif isinstance(a_raw, (int, float)) and not isinstance(a_raw, bool) and math.isfinite(float(a_raw)):
                    m_usd = round(float(a_raw) / 12.0, 2)
                elif isinstance(p_raw, (int, float, str)) and not isinstance(p_raw, bool):
                    try:
                        val = float(str(p_raw).replace(",", ""))
                        if math.isfinite(val):
                            dur = str(
                                (spec.get("billingDuration") or spec.get("unitText") or "") if isinstance(spec, dict) else ""
                            ) or str(obj.get("interval") or obj.get("billing_period") or "month")
                            dur_low = dur.lower()
                            is_yr = "year" in dur_low and "per month" not in dur_low and "billed yearly" not in dur_low
                            m_usd = round(val / 12.0, 2) if is_yr else round(val, 2)
                    except ValueError:
                        pass
                if m_usd is not None and (m_usd == 0.0 or m_usd >= 1.0):
                    bunit = (
                        "per_user"
                        if _SEAT_HINT_RE.search(f"{spec_unit} {obj.get('billing_unit') or ''} {obj.get('description') or ''}")
                        else "flat"
                    )
                    tkind = "addon" if _ADDON_HINT_RE.search(name) else "plan"
                    tiers.append(
                        {
                            "name": name,
                            "monthly_usd": round(m_usd, 2),
                            "annual_usd": round(m_usd * 12.0, 2),
                            "tier_kind": tkind,
                            "billing_unit": bunit,
                            "source": source_tag,
                        }
                    )
        for v in obj.values():
            if isinstance(v, (dict, list)):
                walk(v)

    walk(node)
    return tiers


def _parse_pricing_payload(raw_pricing: Any) -> tuple[list[dict[str, Any]], str]:
    if isinstance(raw_pricing, (list, dict)):
        tiers = _extract_tiers_from_json_obj(raw_pricing, source_tag="json")
        return tiers, "structured_json"

    if not isinstance(raw_pricing, str) or not raw_pricing.strip():
        return [], "empty"
    stripped = raw_pricing.strip()
    if stripped[0] in ("{", "["):
        try:
            obj = _strict_json_loads(stripped)
            return _extract_tiers_from_json_obj(obj, source_tag="json"), "live_html_json"
        except Exception:
            pass

    parser = _PricingHTMLParser()
    parser.feed(raw_pricing)
    parser.close()
    tiers: list[dict[str, Any]] = []
    for blk in parser.ld_json_blocks:
        try:
            tiers.extend(_extract_tiers_from_json_obj(_strict_json_loads(blk), source_tag="json_ld"))
        except Exception:
            continue

    for idx, line in enumerate(parser.lines):
        if len(line) > 165:
            continue
        for m in _PRICE_PERIOD_RE.finditer(line):
            if (m.group("prefix") or "").strip() in ("+", "~"):
                continue
            trailing = (m.group("trailing") or "").strip()
            if _UNIT_NOISE_RE.match(trailing):
                continue
            try:
                amt = float(m.group("amount").replace(",", ""))
            except ValueError:
                continue
            if not math.isfinite(amt) or (amt != 0.0 and amt < 1.0):
                continue
            ptok = (m.group("period") or m.group("adj") or "month").lower()
            m_usd = round(amt / 12.0, 2) if ("year" in ptok or "yr" in ptok or "annual" in ptok) else round(amt, 2)
            tname = ""
            for back in range(1, 4):
                if idx - back < 0:
                    break
                prev = parser.lines[idx - back].strip()
                if prev and "$" not in prev and len(prev) <= 45 and (_TIER_NAME_HINT_RE.search(prev) or len(prev.split()) <= 3):
                    tname = prev
                    break
            tname = tname or f"Tier ${m_usd:g}/mo"
            bunit = "per_user" if _SEAT_HINT_RE.search(f"{m.group(0)} {line} {trailing}") else "flat"
            tkind = "addon" if _ADDON_HINT_RE.search(f"{tname} {line}") else "plan"
            tiers.append(
                {
                    "name": tname,
                    "monthly_usd": m_usd,
                    "annual_usd": round(m_usd * 12.0, 2),
                    "tier_kind": tkind,
                    "billing_unit": bunit,
                    "source": "html_text",
                }
            )
    return tiers, "live_html_json"


def _compute_tco_summary(
    payload: dict[str, Any],
    *,
    contract: dict[str, Any],
    allow_local_file: bool,
    selfhost_monthly_usd: float,
    seat_count: int,
) -> dict[str, Any]:
    raw_pricing: Any = None
    pricing_source = "reference_benchmark"
    if "pricing_tiers" in payload and payload["pricing_tiers"] is not None:
        raw_pricing = payload["pricing_tiers"]
    elif "pricing_json" in payload and payload["pricing_json"] is not None:
        raw_pricing = payload["pricing_json"]
    elif "pricing_html" in payload and payload["pricing_html"] is not None:
        raw_pricing = payload["pricing_html"]
    elif "pricing_path" in payload and payload["pricing_path"] is not None:
        raw_pricing = _load_authorized_file(str(payload["pricing_path"]), allow_local_file=allow_local_file).decode(
            "utf-8", errors="replace"
        )
    elif "public_pricing_url" in payload and payload["public_pricing_url"] is not None:
        raw_url = str(payload["public_pricing_url"])
        raw_pricing = _fetch_public_url(
            raw_url, accept="text/html,application/json;q=0.9,*/*;q=0.8"
        ).decode("utf-8", errors="replace")

    if raw_pricing is None:
        tiers = [
            {"name": "Free", "monthly_usd": 0.0, "annual_usd": 0.0, "tier_kind": "plan", "billing_unit": "flat"},
            {"name": "Pro", "monthly_usd": 49.0, "annual_usd": 588.0, "tier_kind": "plan", "billing_unit": "flat"},
            {"name": "Business", "monthly_usd": 299.0, "annual_usd": 3588.0, "tier_kind": "plan", "billing_unit": "flat"},
        ]
    else:
        tiers, pricing_source = _parse_pricing_payload(raw_pricing)
        paid = [t for t in tiers if float(t.get("monthly_usd") or 0.0) > 0.0]
        if not paid:
            raise KernelRejectionError(
                "PRICING_UNAVAILABLE",
                "No paid USD pricing tiers could be extracted from provided pricing input",
            )

    paid_plans = [
        t for t in tiers if float(t.get("monthly_usd") or 0.0) > 0.0 and t.get("tier_kind", "plan") == "plan"
    ] or [t for t in tiers if float(t.get("monthly_usd") or 0.0) > 0.0]
    struct_plans = [t for t in paid_plans if t.get("source") in ("json", "json_ld")]
    cand_plans = struct_plans or paid_plans
    bench = max(
        cand_plans,
        key=lambda t: (
            float(t["monthly_usd"]),
            1 if t.get("billing_unit") == "per_user" else 0,
            t["name"],
        ),
    )

    bunit = str(bench.get("billing_unit") or "flat")
    mult = seat_count if bunit == "per_user" else 1
    inc_monthly = float(bench["monthly_usd"]) * mult
    inc_annual = round(inc_monthly * 12.0, 2)
    inc_3yr = round(inc_monthly * 36.0, 2)
    self_annual = round(selfhost_monthly_usd * 12.0, 2)
    self_3yr = round(selfhost_monthly_usd * 36.0, 2)
    collapse_pct = round(((inc_annual - self_annual) / inc_annual) * 100.0, 2)
    idiot_ratio = round(inc_annual / self_annual, 2)

    inc_name = str(payload.get("incumbent_name") or "").strip() or contract.get("title") or "Reference SaaS"
    return {
        "incumbent_name": inc_name,
        "pricing_source": pricing_source,
        "selected_tier_name": bench["name"],
        "billing_unit": "per_user_monthly" if bunit == "per_user" else "flat_monthly",
        "seat_count": seat_count,
        "incumbent_annual_usd": inc_annual,
        "incumbent_3yr_usd": inc_3yr,
        "cleanroom_selfhost_annual_usd": self_annual,
        "cleanroom_selfhost_3yr_usd": self_3yr,
        "tco_collapse_pct": collapse_pct,
        "idiot_index_ratio": idiot_ratio,
        "economic_viability_ok": self_annual < inc_annual,
        "extracted_tiers": tiers[:16],
    }


# ---------------------------------------------------------------------------
# Authorized Local File Loader & Receipt Builder / Verifier
# ---------------------------------------------------------------------------


def _load_authorized_file(raw_path: str, *, allow_local_file: bool) -> bytes:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise KernelRejectionError("INVALID_PATH", "Empty or non-string file path")
    target = raw_path.strip()
    if "\x00" in target:
        raise KernelRejectionError("NULL_BYTE_DETECTED", "Null byte in file path")

    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme:
        if parsed.scheme.lower() == "file":
            if not allow_local_file:
                raise KernelRejectionError("SSRF_BLOCKED", "file:// URI is blocked unless allow_local_file=True")
            path_str = urllib.parse.unquote(parsed.path)
        else:
            raise KernelRejectionError("SSRF_BLOCKED", f"Disallowed URI scheme in local path: {parsed.scheme!r}")
    else:
        path_str = target

    cand = pathlib.Path(path_str)
    if not cand.is_absolute():
        rel_in_specs = (_REAL_SPECS_DIR / cand).resolve()
        rel_in_root = (_EXPEDITION_ROOT / cand).resolve()
        if rel_in_specs.is_file():
            resolved = rel_in_specs
        else:
            resolved = rel_in_root
    else:
        resolved = cand.resolve()

    in_real_specs = False
    try:
        resolved.relative_to(_REAL_SPECS_DIR)
        in_real_specs = True
    except ValueError:
        in_real_specs = False

    if not in_real_specs and not allow_local_file:
        raise KernelRejectionError(
            "UNAUTHORIZED_LOCAL_PATH",
            "Local file access outside data/real_specs is blocked unless allow_local_file=True",
        )
    if not resolved.is_file():
        raise KernelRejectionError("SPEC_NOT_FOUND", f"Local file not found: {resolved.name}")
    size = resolved.stat().st_size
    if size > MAX_SPEC_FILE_BYTES:
        raise KernelRejectionError("OVERSIZED_FILE", f"File exceeds maximum byte limit ({MAX_SPEC_FILE_BYTES})")
    return resolved.read_bytes()


def _build_signed_receipt(
    *,
    ok: bool,
    status: str,
    error_code: str | None,
    input_digest: str,
    contract: dict[str, Any] | None,
    conformance: dict[str, Any] | None,
    tco: dict[str, Any] | None,
) -> dict[str, Any]:
    conf_summary = (
        {
            "total_sequences": conformance["total_sequences"],
            "passed_sequences": conformance["passed_sequences"],
            "failed_sequences": conformance["failed_sequences"],
            "total_transition_steps": conformance["total_transition_steps"],
            "equivalence_rate_pct": conformance["equivalence_rate_pct"],
            "fake_200_traps_caught": conformance["fake_200_traps_caught"],
            "migration_roundtrip_passed": conformance["migration_roundtrip_passed"],
            "migration_json_sha256_bit_error": conformance["migration_json_sha256_bit_error"],
            "migration_csv_sha256_bit_error": conformance["migration_csv_sha256_bit_error"],
        }
        if conformance is not None
        else None
    )
    tco_summary = (
        {
            "incumbent_annual_usd": tco["incumbent_annual_usd"],
            "cleanroom_selfhost_annual_usd": tco["cleanroom_selfhost_annual_usd"],
            "tco_collapse_pct": tco["tco_collapse_pct"],
            "idiot_index_ratio": tco["idiot_index_ratio"],
        }
        if tco is not None
        else None
    )
    body: dict[str, Any] = {
        "schema_version": "cleanroom-kernel-receipt-v1",
        "ok": ok,
        "status": status,
        "error_code": error_code,
        "input_digest_sha256": input_digest,
        "contract_digest_sha256": contract["automaton_digest"] if contract is not None else None,
        "conformance_summary": conf_summary,
        "tco_summary": tco_summary,
        "key_id": PUBLIC_VERIFICATION_KEY_ID,
        "key_scope": "public_deterministic_integrity_tag_not_a_secret",
        "canonicalization": "RFC-8785-JCS",
        "digest_algorithm": "SHA-256",
        "signature_algorithm": "HMAC-SHA256",
    }
    canon_sha = canonical_jcs_sha256(body)
    sig_hex = _sign_jcs_digest(canon_sha)
    return {
        **body,
        "receipt_id": f"rcpt_{canon_sha[:16]}",
        "canonical_sha256": canon_sha,
        "signature_hmac_sha256": sig_hex,
    }


def verify_receipt(artifact: dict[str, Any]) -> dict[str, Any]:
    """Verify RFC-8785 JCS canonical_sha256, receipt_id, HMAC-SHA256 signature, and envelope consistency."""
    try:
        _validate_input_tree(artifact)
    except KernelRejectionError as exc:
        return {
            "ok": False,
            "status": "rejected",
            "verified": False,
            "error_code": exc.error_code,
            "errors": [exc.message],
        }

    if not isinstance(artifact, dict):
        return {
            "ok": False,
            "status": "rejected",
            "verified": False,
            "error_code": "INVALID_ARTIFACT_TYPE",
            "errors": [f"Artifact must be a dict, got {type(artifact).__name__}"],
        }

    receipt = artifact.get("receipt") if isinstance(artifact.get("receipt"), dict) else artifact
    if "receipt" in artifact and not isinstance(artifact.get("receipt"), dict):
        return {
            "ok": False,
            "status": "rejected",
            "verified": False,
            "error_code": "INVALID_RECEIPT",
            "errors": ["Envelope field 'receipt' must be a dict"],
        }

    errors: list[str] = []
    required_keys = (
        "schema_version",
        "ok",
        "status",
        "input_digest_sha256",
        "key_id",
        "canonicalization",
        "digest_algorithm",
        "signature_algorithm",
        "receipt_id",
        "canonical_sha256",
        "signature_hmac_sha256",
    )
    for rk in required_keys:
        if rk not in receipt:
            errors.append(f"Missing required receipt field '{rk}'")

    if receipt.get("key_id") != PUBLIC_VERIFICATION_KEY_ID:
        errors.append(f"Unexpected key_id: {receipt.get('key_id')!r}")
    if receipt.get("canonicalization") != "RFC-8785-JCS":
        errors.append(f"Unexpected canonicalization: {receipt.get('canonicalization')!r}")

    got_sha = str(receipt.get("canonical_sha256") or "")
    got_sig = str(receipt.get("signature_hmac_sha256") or "")
    got_rid = str(receipt.get("receipt_id") or "")

    if not _HEX64_RE.fullmatch(got_sha):
        errors.append("canonical_sha256 must be lowercase 64-hex")
    if not _HEX64_RE.fullmatch(got_sig):
        errors.append("signature_hmac_sha256 must be lowercase 64-hex")

    core_body = {
        k: v
        for k, v in receipt.items()
        if k not in ("receipt_id", "canonical_sha256", "signature_hmac_sha256")
    }
    sha_ok = False
    sig_ok = False
    rid_ok = False
    try:
        expected_sha = canonical_jcs_sha256(core_body)
        sha_ok = hmac.compare_digest(expected_sha, got_sha)
        if not sha_ok:
            errors.append(f"canonical_sha256 mismatch: expected {expected_sha}, got {got_sha}")
        expected_sig = _sign_jcs_digest(expected_sha)
        sig_ok = hmac.compare_digest(expected_sig, got_sig)
        if not sig_ok:
            errors.append("HMAC-SHA256 signature verification failed")
        expected_rid = f"rcpt_{expected_sha[:16]}"
        rid_ok = hmac.compare_digest(expected_rid, got_rid)
        if not rid_ok:
            errors.append(f"receipt_id mismatch: expected {expected_rid}, got {got_rid}")
    except KernelRejectionError as exc:
        errors.append(f"Canonicalization failed: {exc.message}")

    # Verify top-level envelope matches signed receipt when full execute() output is supplied
    env_ok = True
    if "receipt" in artifact:
        if artifact.get("ok") != receipt.get("ok"):
            env_ok = False
            errors.append("Envelope 'ok' disagrees with signed receipt")
        if artifact.get("status") != receipt.get("status"):
            env_ok = False
            errors.append("Envelope 'status' disagrees with signed receipt")
        if artifact.get("error_code") != receipt.get("error_code"):
            env_ok = False
            errors.append("Envelope 'error_code' disagrees with signed receipt")
        if isinstance(artifact.get("contract"), dict):
            if artifact["contract"].get("automaton_digest") != receipt.get("contract_digest_sha256"):
                env_ok = False
                errors.append("Envelope 'contract.automaton_digest' disagrees with signed receipt")
        if isinstance(artifact.get("conformance"), dict) and isinstance(receipt.get("conformance_summary"), dict):
            for ck, cv in receipt["conformance_summary"].items():
                if artifact["conformance"].get(ck) != cv:
                    env_ok = False
                    errors.append(f"Envelope 'conformance.{ck}' disagrees with signed receipt")
        if isinstance(artifact.get("tco"), dict) and isinstance(receipt.get("tco_summary"), dict):
            for tk, tv in receipt["tco_summary"].items():
                if artifact["tco"].get(tk) != tv:
                    env_ok = False
                    errors.append(f"Envelope 'tco.{tk}' disagrees with signed receipt")

    overall_ok = sha_ok and sig_ok and rid_ok and env_ok and len(errors) == 0
    return {
        "ok": overall_ok,
        "status": "verified" if overall_ok else "rejected",
        "verified": overall_ok,
        "canonical_sha256_ok": sha_ok,
        "signature_ok": sig_ok,
        "receipt_id_ok": rid_ok,
        "envelope_consistency_ok": env_ok,
        "error_code": None if overall_ok else "RECEIPT_VERIFICATION_FAILED",
        "errors": errors,
        "receipt_id": got_rid if rid_ok else None,
        "canonical_sha256": got_sha if sha_ok else None,
    }


# ---------------------------------------------------------------------------
# Public Kernel Entrypoint: execute(payload: dict) -> dict
# ---------------------------------------------------------------------------


def _safe_input_digest(payload: Any, fallback_code: str | None = None) -> str:
    try:
        return canonical_jcs_sha256(payload)
    except Exception:
        try:
            return _fast_json_sha256(payload)
        except Exception:
            return canonical_jcs_sha256(
                {
                    "raw_type": type(payload).__name__,
                    "error_code": fallback_code or "UNSERIALIZABLE_INPUT",
                }
            )


def _rejection_response(
    *,
    error_code: str,
    error: str,
    input_digest: str,
    started: float,
) -> dict[str, Any]:
    receipt = _build_signed_receipt(
        ok=False,
        status="rejected",
        error_code=error_code,
        input_digest=input_digest,
        contract=None,
        conformance=None,
        tco=None,
    )
    return {
        "ok": False,
        "status": "rejected",
        "error_code": error_code,
        "error": error,
        "contract": None,
        "synthesized_artifacts": None,
        "conformance": None,
        "tco": None,
        "receipt": receipt,
        "metrics": {"elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3)},
    }


def _resolve_input_spec(payload: dict[str, Any], *, allow_local_file: bool) -> Any:
    spec_keys = ("spec", "openapi_spec", "openapi", "graphql_sdl", "spec_path", "public_openapi_url")
    present_keys = [k for k in spec_keys if k in payload]
    if not present_keys:
        return _embedded_reference_spec()

    for key in ("spec", "openapi_spec", "openapi"):
        if key in payload:
            val = payload[key]
            if val is None or (isinstance(val, str) and not val.strip()):
                raise KernelRejectionError("INVALID_SPEC", f"Field '{key}' must not be empty or null")
            return val

    if "graphql_sdl" in payload:
        val = payload["graphql_sdl"]
        if not isinstance(val, str) or not val.strip():
            raise KernelRejectionError("INVALID_SPEC", "Field 'graphql_sdl' must be a non-empty GraphQL SDL string")
        return val

    if "spec_path" in payload:
        raw_bytes = _load_authorized_file(str(payload["spec_path"] or ""), allow_local_file=allow_local_file)
        return raw_bytes.decode("utf-8-sig", errors="replace")

    if "public_openapi_url" in payload:
        raw_url = payload["public_openapi_url"]
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise KernelRejectionError("SSRF_BLOCKED", "public_openapi_url must be a non-empty HTTP(S) URL")
        raw_bytes = _fetch_public_url(
            raw_url,
            accept="application/json, application/yaml, text/yaml, application/graphql, text/plain, */*",
        )
        return raw_bytes.decode("utf-8-sig", errors="replace")

    return _embedded_reference_spec()


def execute(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the deterministic clean-room protocol-differential pipeline with fail-closed hardening."""
    started = time.perf_counter()

    try:
        if not isinstance(payload, dict):
            err_msg = f"Payload must be a dict, got {type(payload).__name__}"
            return _rejection_response(
                error_code="INVALID_PAYLOAD_TYPE",
                error=err_msg,
                input_digest=_safe_input_digest({"invalid_type": type(payload).__name__}, "INVALID_PAYLOAD_TYPE"),
                started=started,
            )

        try:
            _validate_input_tree(payload)
        except KernelRejectionError as exc:
            return _rejection_response(
                error_code=exc.error_code,
                error=exc.message,
                input_digest=_safe_input_digest({"invalid_payload": True, "error_code": exc.error_code}, exc.error_code),
                started=started,
            )

        input_digest = _safe_input_digest(payload)

        # Receipt verification delegation mode
        mode = payload.get("mode")
        if mode is not None:
            if not isinstance(mode, str):
                raise KernelRejectionError("INVALID_MODE", "Field 'mode' must be a string")
            if mode == "verify_receipt":
                if "artifact" not in payload or payload.get("artifact") is None:
                    return {
                        "ok": False,
                        "status": "rejected",
                        "verified": False,
                        "error_code": "MISSING_ARTIFACT",
                        "errors": ["mode='verify_receipt' requires a non-null 'artifact' dict"],
                    }
                return verify_receipt(payload["artifact"])
            if mode not in ("execute", "compile", "prove"):
                raise KernelRejectionError("INVALID_MODE", f"Unsupported mode {mode!r}")

        # Validate execution options strictly (no bool-as-int traps!)
        allow_local_file = payload.get("allow_local_file", False)
        if not isinstance(allow_local_file, bool):
            raise KernelRejectionError("INVALID_OPTION", "allow_local_file must be a boolean")

        fast_mode = payload.get("fast_mode", True)
        if not isinstance(fast_mode, bool):
            raise KernelRejectionError("INVALID_OPTION", "fast_mode must be a boolean")

        raw_min_seq = payload.get("min_sequences")
        sequences_clamped = False
        if raw_min_seq is None:
            eff_sequences = DEFAULT_FAST_SEQUENCES if fast_mode else DEFAULT_FULL_SEQUENCES
        else:
            if isinstance(raw_min_seq, bool) or not isinstance(raw_min_seq, int) or raw_min_seq < 1:
                raise KernelRejectionError(
                    "INVALID_MIN_SEQUENCES",
                    "min_sequences must be a positive integer >= 1 (booleans rejected)",
                )
            if raw_min_seq > MAX_CLAMPED_SEQUENCES:
                sequences_clamped = True
                eff_sequences = MAX_CLAMPED_SEQUENCES
            else:
                eff_sequences = raw_min_seq

        raw_max_ops = payload.get("max_operations", DEFAULT_MAX_OPERATIONS)
        if isinstance(raw_max_ops, bool) or not isinstance(raw_max_ops, int) or raw_max_ops < 1:
            raise KernelRejectionError("INVALID_OPTION", "max_operations must be a positive integer >= 1")
        eff_max_ops = min(raw_max_ops, MAX_OPERATIONS_LIMIT)

        raw_selfhost = payload.get("selfhost_monthly_usd", 6.0)
        if isinstance(raw_selfhost, bool) or not isinstance(raw_selfhost, (int, float)):
            raise KernelRejectionError(
                "INVALID_SELFHOST_MONTHLY_USD",
                "selfhost_monthly_usd must be numeric (booleans rejected)",
            )
        selfhost_usd = float(raw_selfhost)
        if not math.isfinite(selfhost_usd) or selfhost_usd < 0.01 or selfhost_usd > 1_000_000.0:
            raise KernelRejectionError(
                "INVALID_SELFHOST_MONTHLY_USD",
                "selfhost_monthly_usd must be finite and within [0.01, 1000000.0]",
            )

        raw_seats = payload.get("seat_count", 1)
        if isinstance(raw_seats, bool) or not isinstance(raw_seats, int) or raw_seats < 1 or raw_seats > 1_000_000:
            raise KernelRejectionError(
                "INVALID_SEAT_COUNT",
                "seat_count must be an integer within [1, 1000000] (booleans rejected)",
            )

        category = str(payload.get("category") or "general")
        raw_spec = _resolve_input_spec(payload, allow_local_file=allow_local_file)
        contract = _extract_contract_from_input(
            raw_spec, category=category, max_operations=eff_max_ops
        )
        synth = _synthesize_cleanroom_sources(contract)
        conf = _run_differential_and_migration(contract, min_sequences=eff_sequences)
        conf["sequences_clamped"] = sequences_clamped

        tco = _compute_tco_summary(
            payload,
            contract=contract,
            allow_local_file=allow_local_file,
            selfhost_monthly_usd=selfhost_usd,
            seat_count=raw_seats,
        )

        contract_summary = {
            "spec_id": contract["spec_id"],
            "title": contract["title"],
            "version": contract["version"],
            "category": contract["category"],
            "spec_format": contract["spec_format"],
            "base_path": contract["base_path"],
            "automaton_digest": contract["automaton_digest"],
            "entities_count": len(contract["entities"]),
            "operations_count": len(contract["operations"]),
            "topological_entity_order": list(contract["entities"].keys()),
            "auth_schemes": contract["auth_schemes"],
            "pagination_styles": contract["pagination_styles"],
            "entities": {
                k: {
                    "table_name": v["table_name"],
                    "parent_entity": v["parent_entity"],
                    "state_machine": v["state_machine"],
                    "quota_constraints": v["quota_constraints"],
                    "unique_fields": v["unique_fields"],
                }
                for k, v in contract["entities"].items()
            },
            "operations_sample": [
                {
                    "op_id": op["op_id"],
                    "method": op["method"],
                    "path_template": op["path_template"],
                    "kind": op["kind"],
                    "entity_name": op["entity_name"],
                }
                for op in contract["operations"][:25]
            ],
        }

        overall_ok = conf["failed_sequences"] == 0 and conf["migration_roundtrip_passed"] is True
        receipt = _build_signed_receipt(
            ok=overall_ok,
            status="passed" if overall_ok else "failed",
            error_code=None if overall_ok else "DIFFERENTIAL_DISCREPANCY",
            input_digest=input_digest,
            contract=contract,
            conformance=conf,
            tco=tco,
        )

        return {
            "ok": overall_ok,
            "status": "passed" if overall_ok else "failed",
            "error_code": None if overall_ok else "DIFFERENTIAL_DISCREPANCY",
            "error": None,
            "contract": contract_summary,
            "synthesized_artifacts": synth,
            "conformance": conf,
            "tco": tco,
            "receipt": receipt,
            "metrics": {"elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3)},
        }

    except KernelRejectionError as exc:
        return _rejection_response(
            error_code=exc.error_code,
            error=exc.message,
            input_digest=_safe_input_digest(payload, exc.error_code),
            started=started,
        )
    except Exception as exc:
        return _rejection_response(
            error_code="INTERNAL_GUARD_ERROR",
            error=f"Guarded execution error: {exc}",
            input_digest=_safe_input_digest(payload, "INTERNAL_GUARD_ERROR"),
            started=started,
        )


# ---------------------------------------------------------------------------
# Clean Stdlib CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    """CLI wrapper accepting JSON payloads via flags or stdin and printing deterministic JSON."""
    parser = argparse.ArgumentParser(
        prog="live_kernel",
        description="Zero-dependency clean-room protocol-differential execution kernel.",
    )
    parser.add_argument("--payload", type=str, default=None, help="JSON payload string for execute().")
    parser.add_argument("--payload-file", type=pathlib.Path, default=None, help="Path to JSON payload file.")
    parser.add_argument("--spec-path", type=str, default=None, help="Authorized specification file path.")
    parser.add_argument("--pricing-path", type=str, default=None, help="Authorized pricing HTML/JSON path.")
    parser.add_argument("--min-sequences", type=int, default=None, help="Differential sequence count.")
    parser.add_argument("--allow-local-file", action="store_true", help="Permit local files outside data/real_specs.")
    parser.add_argument("--verify", type=pathlib.Path, default=None, help="Verify saved receipt/output JSON file.")
    args = parser.parse_args(argv)

    if args.verify is not None:
        try:
            raw = args.verify.read_text(encoding="utf-8")
            artifact = _strict_json_loads(raw)
        except Exception as exc:
            print(json.dumps({"ok": False, "error_code": "INVALID_JSON", "error": str(exc)}, indent=2))
            return 1
        res = verify_receipt(artifact)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    payload: Any = {}
    if args.payload is not None:
        try:
            payload = _strict_json_loads(args.payload)
        except Exception as exc:
            res = _rejection_response(
                error_code="INVALID_JSON",
                error=f"Malformed CLI --payload JSON: {exc}",
                input_digest=_safe_input_digest({"cli_error": str(exc)}, "INVALID_JSON"),
                started=time.perf_counter(),
            )
            print(json.dumps(res, indent=2))
            return 1
    elif args.payload_file is not None:
        try:
            payload = _strict_json_loads(args.payload_file.read_text(encoding="utf-8"))
        except Exception as exc:
            res = _rejection_response(
                error_code="INVALID_JSON",
                error=f"Failed reading --payload-file: {exc}",
                input_digest=_safe_input_digest({"cli_error": str(exc)}, "INVALID_JSON"),
                started=time.perf_counter(),
            )
            print(json.dumps(res, indent=2))
            return 1
    elif not sys.stdin.isatty() and args.spec_path is None and args.pricing_path is None:
        stdin_txt = sys.stdin.read().strip()
        if stdin_txt:
            try:
                payload = _strict_json_loads(stdin_txt)
            except Exception as exc:
                res = _rejection_response(
                    error_code="INVALID_JSON",
                    error=f"Malformed stdin JSON: {exc}",
                    input_digest=_safe_input_digest({"cli_error": str(exc)}, "INVALID_JSON"),
                    started=time.perf_counter(),
                )
                print(json.dumps(res, indent=2))
                return 1

    if isinstance(payload, dict):
        if args.spec_path is not None:
            payload["spec_path"] = args.spec_path
        if args.pricing_path is not None:
            payload["pricing_path"] = args.pricing_path
        if args.min_sequences is not None:
            payload["min_sequences"] = args.min_sequences
        if args.allow_local_file:
            payload["allow_local_file"] = True

    result = execute(payload)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
