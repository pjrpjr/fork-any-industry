"""Six built-in RFC / standard reference black-box Mealy protocol oracles."""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Tuple

from .lstar_cleanroom import (
    BlackBoxProtocolOracle,
    canonical_sha256,
    compile_cleanroom_class,
    create_closure_oracle,
    differential_verify_cleanroom,
    learn_mealy_lstar,
    synthesize_cleanroom_python,
)

PROTOCOL_NAMES: Tuple[str, ...] = (
    "TCP_RFC793",
    "HTTP11_KEEPALIVE",
    "TLS13_HANDSHAKE",
    "SMTP_RFC5321",
    "MQTT_QOS2",
    "OAUTH2_PKCE",
)

_PROTOCOL_SPECS: Dict[str, Dict[str, Any]] = {
    "TCP_RFC793": {
        "rfc": "RFC 793 / RFC 9293 (TCP Connection Lifecycle)",
        "initial_state": "CLOSED",
        "states": ("CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT"),
        "alphabet": (
            "PASSIVE_OPEN",
            "ACTIVE_OPEN",
            "SYN",
            "SYN_ACK",
            "ACK",
            "DATA",
            "FIN",
            "RST",
        ),
        "transitions": {
            "CLOSED": {
                "PASSIVE_OPEN": ("LISTEN", "OK_LISTENING"),
                "ACTIVE_OPEN": ("SYN_SENT", "TX_SYN"),
                "SYN": ("CLOSED", "TX_RST_INVALID"),
                "SYN_ACK": ("CLOSED", "TX_RST_INVALID"),
                "ACK": ("CLOSED", "TX_RST_INVALID"),
                "DATA": ("CLOSED", "ERR_NO_CONN"),
                "FIN": ("CLOSED", "TX_RST_INVALID"),
                "RST": ("CLOSED", "IGNORED_CLOSED"),
            },
            "LISTEN": {
                "PASSIVE_OPEN": ("LISTEN", "ERR_ALREADY_LISTEN"),
                "ACTIVE_OPEN": ("SYN_SENT", "TX_SYN"),
                "SYN": ("SYN_RCVD", "TX_SYN_ACK"),
                "SYN_ACK": ("LISTEN", "TX_RST_UNEXPECTED"),
                "ACK": ("LISTEN", "TX_RST_UNEXPECTED"),
                "DATA": ("LISTEN", "ERR_NOT_ESTABLISHED"),
                "FIN": ("LISTEN", "IGNORED_LISTEN"),
                "RST": ("LISTEN", "IGNORED_LISTEN"),
            },
            "SYN_SENT": {
                "PASSIVE_OPEN": ("SYN_SENT", "ERR_IN_PROGRESS"),
                "ACTIVE_OPEN": ("SYN_SENT", "RETX_SYN"),
                "SYN": ("SYN_RCVD", "TX_SYN_ACK"),
                "SYN_ACK": ("ESTABLISHED", "TX_ACK"),
                "ACK": ("SYN_SENT", "ERR_NEED_SYN_ACK"),
                "DATA": ("SYN_SENT", "ERR_HANDSHAKE_PENDING"),
                "FIN": ("CLOSED", "TX_RST_ABORT"),
                "RST": ("CLOSED", "CONN_REFUSED"),
            },
            "SYN_RCVD": {
                "PASSIVE_OPEN": ("SYN_RCVD", "ERR_IN_PROGRESS"),
                "ACTIVE_OPEN": ("SYN_RCVD", "ERR_ALREADY_OPENING"),
                "SYN": ("SYN_RCVD", "RETX_SYN_ACK"),
                "SYN_ACK": ("SYN_RCVD", "IGNORED_DUP"),
                "ACK": ("ESTABLISHED", "CONN_ESTABLISHED"),
                "DATA": ("SYN_RCVD", "ERR_WAIT_ACK"),
                "FIN": ("FIN_WAIT", "TX_FIN_ACK"),
                "RST": ("LISTEN", "RESET_TO_LISTEN"),
            },
            "ESTABLISHED": {
                "PASSIVE_OPEN": ("ESTABLISHED", "ERR_ALREADY_ESTAB"),
                "ACTIVE_OPEN": ("ESTABLISHED", "ERR_ALREADY_ESTAB"),
                "SYN": ("ESTABLISHED", "TX_ACK_CHALLENGE"),
                "SYN_ACK": ("ESTABLISHED", "TX_ACK_DUP"),
                "ACK": ("ESTABLISHED", "ACK_OK"),
                "DATA": ("ESTABLISHED", "DATA_ACK"),
                "FIN": ("FIN_WAIT", "TX_ACK_CLOSE"),
                "RST": ("CLOSED", "CONN_RESET"),
            },
            "FIN_WAIT": {
                "PASSIVE_OPEN": ("FIN_WAIT", "ERR_CLOSING"),
                "ACTIVE_OPEN": ("FIN_WAIT", "ERR_CLOSING"),
                "SYN": ("FIN_WAIT", "ERR_CLOSING"),
                "SYN_ACK": ("FIN_WAIT", "ERR_CLOSING"),
                "ACK": ("CLOSED", "TIME_WAIT_DONE"),
                "DATA": ("FIN_WAIT", "ERR_FIN_SENT"),
                "FIN": ("FIN_WAIT", "TX_FIN_ACK_DUP"),
                "RST": ("CLOSED", "ABORTED_CLOSED"),
            },
        },
    },
    "HTTP11_KEEPALIVE": {
        "rfc": "RFC 9112 (HTTP/1.1 Persistent Framing & Chunked Transfer)",
        "initial_state": "IDLE",
        "states": ("IDLE", "HEADERS", "BODY", "CHUNKED", "CLOSED"),
        "alphabet": ("REQ_LINE", "HEADER", "END_HEADERS", "BODY_BYTES", "CHUNK", "CLOSE"),
        "transitions": {
            "IDLE": {
                "REQ_LINE": ("HEADERS", "100_PARSE_HEADERS"),
                "HEADER": ("IDLE", "400_NO_REQ_LINE"),
                "END_HEADERS": ("IDLE", "400_EMPTY_REQ"),
                "BODY_BYTES": ("IDLE", "400_UNEXPECTED_BODY"),
                "CHUNK": ("IDLE", "400_UNEXPECTED_CHUNK"),
                "CLOSE": ("CLOSED", "CONN_CLOSED"),
            },
            "HEADERS": {
                "REQ_LINE": ("HEADERS", "400_DUP_REQ_LINE"),
                "HEADER": ("HEADERS", "HEADER_BUFFERED"),
                "END_HEADERS": ("BODY", "EXPECT_CONTENT_LEN"),
                "BODY_BYTES": ("CLOSED", "400_PREMATURE_BODY"),
                "CHUNK": ("CHUNKED", "SWITCH_TE_CHUNKED"),
                "CLOSE": ("CLOSED", "499_CLIENT_CLOSED"),
            },
            "BODY": {
                "REQ_LINE": ("BODY", "400_EXPECT_BODY"),
                "HEADER": ("BODY", "400_EXPECT_BODY"),
                "END_HEADERS": ("IDLE", "200_EMPTY_BODY_KEEPALIVE"),
                "BODY_BYTES": ("IDLE", "200_OK_KEEPALIVE"),
                "CHUNK": ("CLOSED", "400_CHUNK_IN_CL_BODY"),
                "CLOSE": ("CLOSED", "499_TRUNCATED_BODY"),
            },
            "CHUNKED": {
                "REQ_LINE": ("CHUNKED", "400_EXPECT_CHUNK"),
                "HEADER": ("CHUNKED", "TRAILER_ACCEPTED"),
                "END_HEADERS": ("IDLE", "200_CHUNKED_DONE_KEEPALIVE"),
                "BODY_BYTES": ("CHUNKED", "400_UNFRAMED_BYTES"),
                "CHUNK": ("CHUNKED", "CHUNK_OK"),
                "CLOSE": ("CLOSED", "499_INCOMPLETE_CHUNK"),
            },
            "CLOSED": {
                "REQ_LINE": ("CLOSED", "ERR_EOF_CLOSED"),
                "HEADER": ("CLOSED", "ERR_EOF_CLOSED"),
                "END_HEADERS": ("CLOSED", "ERR_EOF_CLOSED"),
                "BODY_BYTES": ("CLOSED", "ERR_EOF_CLOSED"),
                "CHUNK": ("CLOSED", "ERR_EOF_CLOSED"),
                "CLOSE": ("CLOSED", "ERR_EOF_CLOSED"),
            },
        },
    },
    "TLS13_HANDSHAKE": {
        "rfc": "RFC 8446 (TLS 1.3 1-RTT Handshake State Machine)",
        "initial_state": "START",
        "states": ("START", "HELLO_SENT", "SERVER_HELLO", "ENCRYPTED", "AUTHED", "APP_DATA", "CLOSED"),
        "alphabet": (
            "CLIENT_HELLO",
            "SERVER_HELLO",
            "ENC_EXT",
            "CERT_VERIFY",
            "FINISHED",
            "APP_WRITE",
            "ALERT_CLOSE",
        ),
        "transitions": {
            "START": {
                "CLIENT_HELLO": ("HELLO_SENT", "HS_CH_SENT"),
                "SERVER_HELLO": ("CLOSED", "ALERT_UNEXPECTED_SH"),
                "ENC_EXT": ("CLOSED", "ALERT_UNEXPECTED_EE"),
                "CERT_VERIFY": ("CLOSED", "ALERT_UNEXPECTED_CV"),
                "FINISHED": ("CLOSED", "ALERT_UNEXPECTED_FIN"),
                "APP_WRITE": ("CLOSED", "ALERT_UNENCRYPTED_APP"),
                "ALERT_CLOSE": ("CLOSED", "TLS_CLOSED"),
            },
            "HELLO_SENT": {
                "CLIENT_HELLO": ("HELLO_SENT", "HS_HRR_RETRY"),
                "SERVER_HELLO": ("SERVER_HELLO", "HS_SH_RECVD"),
                "ENC_EXT": ("CLOSED", "ALERT_BAD_SH"),
                "CERT_VERIFY": ("CLOSED", "ALERT_BAD_SH"),
                "FINISHED": ("CLOSED", "ALERT_BAD_SH"),
                "APP_WRITE": ("CLOSED", "ALERT_BAD_SH"),
                "ALERT_CLOSE": ("CLOSED", "TLS_CLOSED_HELLO"),
            },
            "SERVER_HELLO": {
                "CLIENT_HELLO": ("CLOSED", "ALERT_NEED_ENC_EXT"),
                "SERVER_HELLO": ("CLOSED", "ALERT_NEED_ENC_EXT"),
                "ENC_EXT": ("ENCRYPTED", "KEYS_HANDSHAKE_ACTIVE"),
                "CERT_VERIFY": ("CLOSED", "ALERT_NEED_ENC_EXT"),
                "FINISHED": ("CLOSED", "ALERT_NEED_ENC_EXT"),
                "APP_WRITE": ("CLOSED", "ALERT_NEED_ENC_EXT"),
                "ALERT_CLOSE": ("CLOSED", "TLS_CLOSED_SH"),
            },
            "ENCRYPTED": {
                "CLIENT_HELLO": ("CLOSED", "ALERT_NEED_CERT_VERIFY"),
                "SERVER_HELLO": ("CLOSED", "ALERT_NEED_CERT_VERIFY"),
                "ENC_EXT": ("CLOSED", "ALERT_NEED_CERT_VERIFY"),
                "CERT_VERIFY": ("AUTHED", "PEER_VERIFIED"),
                "FINISHED": ("CLOSED", "ALERT_NEED_CERT_VERIFY"),
                "APP_WRITE": ("CLOSED", "ALERT_NEED_CERT_VERIFY"),
                "ALERT_CLOSE": ("CLOSED", "TLS_CLOSED_ENC"),
            },
            "AUTHED": {
                "CLIENT_HELLO": ("CLOSED", "ALERT_NEED_FINISHED"),
                "SERVER_HELLO": ("CLOSED", "ALERT_NEED_FINISHED"),
                "ENC_EXT": ("CLOSED", "ALERT_NEED_FINISHED"),
                "CERT_VERIFY": ("CLOSED", "ALERT_NEED_FINISHED"),
                "FINISHED": ("APP_DATA", "KEYS_APP_TRAFFIC_ACTIVE"),
                "APP_WRITE": ("CLOSED", "ALERT_NEED_FINISHED"),
                "ALERT_CLOSE": ("CLOSED", "TLS_CLOSED_AUTH"),
            },
            "APP_DATA": {
                "CLIENT_HELLO": ("CLOSED", "ALERT_UNEXPECTED_HS"),
                "SERVER_HELLO": ("CLOSED", "ALERT_UNEXPECTED_HS"),
                "ENC_EXT": ("CLOSED", "ALERT_UNEXPECTED_HS"),
                "CERT_VERIFY": ("CLOSED", "ALERT_UNEXPECTED_HS"),
                "FINISHED": ("APP_DATA", "KEY_UPDATE_OK"),
                "APP_WRITE": ("APP_DATA", "AEAD_RECORD_OK"),
                "ALERT_CLOSE": ("CLOSED", "CLOSE_NOTIFY_SENT"),
            },
            "CLOSED": {
                "CLIENT_HELLO": ("CLOSED", "ERR_SESSION_CLOSED"),
                "SERVER_HELLO": ("CLOSED", "ERR_SESSION_CLOSED"),
                "ENC_EXT": ("CLOSED", "ERR_SESSION_CLOSED"),
                "CERT_VERIFY": ("CLOSED", "ERR_SESSION_CLOSED"),
                "FINISHED": ("CLOSED", "ERR_SESSION_CLOSED"),
                "APP_WRITE": ("CLOSED", "ERR_SESSION_CLOSED"),
                "ALERT_CLOSE": ("CLOSED", "ERR_SESSION_CLOSED"),
            },
        },
    },
    "SMTP_RFC5321": {
        "rfc": "RFC 5321 (SMTP Mail Transaction State Machine)",
        "initial_state": "CONNECT",
        "states": ("CONNECT", "GREETED", "MAIL", "RCPT", "DATA", "QUIT"),
        "alphabet": ("EHLO", "MAIL_FROM", "RCPT_TO", "DATA_CMD", "DOT_END", "QUIT"),
        "transitions": {
            "CONNECT": {
                "EHLO": ("GREETED", "250_HELLO"),
                "MAIL_FROM": ("CONNECT", "503_NEED_EHLO"),
                "RCPT_TO": ("CONNECT", "503_NEED_EHLO"),
                "DATA_CMD": ("CONNECT", "503_NEED_EHLO"),
                "DOT_END": ("CONNECT", "503_NEED_EHLO"),
                "QUIT": ("QUIT", "221_BYE"),
            },
            "GREETED": {
                "EHLO": ("GREETED", "250_EHLO_RESET"),
                "MAIL_FROM": ("MAIL", "250_SENDER_OK"),
                "RCPT_TO": ("GREETED", "503_NEED_MAIL_FROM"),
                "DATA_CMD": ("GREETED", "503_NEED_MAIL_FROM"),
                "DOT_END": ("GREETED", "503_NEED_MAIL_FROM"),
                "QUIT": ("QUIT", "221_BYE_GREETED"),
            },
            "MAIL": {
                "EHLO": ("GREETED", "250_SESSION_RESET"),
                "MAIL_FROM": ("MAIL", "503_NESTED_MAIL"),
                "RCPT_TO": ("RCPT", "250_RECIPIENT_OK"),
                "DATA_CMD": ("MAIL", "503_NEED_RCPT_TO"),
                "DOT_END": ("MAIL", "503_NEED_RCPT_TO"),
                "QUIT": ("QUIT", "221_BYE_MAIL"),
            },
            "RCPT": {
                "EHLO": ("GREETED", "250_SESSION_RESET_RCPT"),
                "MAIL_FROM": ("RCPT", "503_NESTED_MAIL_RCPT"),
                "RCPT_TO": ("RCPT", "250_EXTRA_RCPT_OK"),
                "DATA_CMD": ("DATA", "354_START_INPUT"),
                "DOT_END": ("RCPT", "503_NEED_DATA_OR_RCPT"),
                "QUIT": ("QUIT", "221_BYE_RCPT"),
            },
            "DATA": {
                "EHLO": ("DATA", "250_BODY_LINE_ACCEPTED"),
                "MAIL_FROM": ("DATA", "250_BODY_LINE_ACCEPTED"),
                "RCPT_TO": ("DATA", "250_BODY_LINE_ACCEPTED"),
                "DATA_CMD": ("DATA", "250_BODY_LINE_ACCEPTED"),
                "DOT_END": ("GREETED", "250_QUEUED"),
                "QUIT": ("QUIT", "221_BYE_ABORT_DATA"),
            },
            "QUIT": {
                "EHLO": ("QUIT", "421_SERVICE_CLOSED"),
                "MAIL_FROM": ("QUIT", "421_SERVICE_CLOSED"),
                "RCPT_TO": ("QUIT", "421_SERVICE_CLOSED"),
                "DATA_CMD": ("QUIT", "421_SERVICE_CLOSED"),
                "DOT_END": ("QUIT", "421_SERVICE_CLOSED"),
                "QUIT": ("QUIT", "421_SERVICE_CLOSED"),
            },
        },
    },
    "MQTT_QOS2": {
        "rfc": "OASIS MQTT v5.0 Section 4.3.3 (QoS 2 Exactly-Once Delivery)",
        "initial_state": "IDLE",
        "states": ("IDLE", "PUBLISH", "PUBREC", "PUBREL", "PUBCOMP"),
        "alphabet": ("PUBLISH", "PUBREC", "PUBREL", "PUBCOMP", "ACK_DONE", "DISCONNECT"),
        "transitions": {
            "IDLE": {
                "PUBLISH": ("PUBLISH", "TX_PUBLISH_QOS2"),
                "PUBREC": ("IDLE", "ERR_NO_INFLIGHT_PKT"),
                "PUBREL": ("IDLE", "ERR_NO_INFLIGHT_PKT"),
                "PUBCOMP": ("IDLE", "ERR_NO_INFLIGHT_PKT"),
                "ACK_DONE": ("IDLE", "ERR_NO_INFLIGHT_PKT"),
                "DISCONNECT": ("IDLE", "MQTT_IDLE_DISC"),
            },
            "PUBLISH": {
                "PUBLISH": ("PUBLISH", "RETX_PUBLISH_DUP"),
                "PUBREC": ("PUBREC", "RX_PUBREC_STORE"),
                "PUBREL": ("PUBLISH", "ERR_EXPECT_PUBREC"),
                "PUBCOMP": ("PUBLISH", "ERR_EXPECT_PUBREC"),
                "ACK_DONE": ("PUBLISH", "ERR_EXPECT_PUBREC"),
                "DISCONNECT": ("IDLE", "ABORT_PUBLISH"),
            },
            "PUBREC": {
                "PUBLISH": ("PUBREC", "ERR_EXPECT_PUBREL"),
                "PUBREC": ("PUBREC", "DUP_PUBREC_IGNORED"),
                "PUBREL": ("PUBREL", "TX_PUBREL_WAIT"),
                "PUBCOMP": ("PUBREC", "ERR_EXPECT_PUBREL"),
                "ACK_DONE": ("PUBREC", "ERR_EXPECT_PUBREL"),
                "DISCONNECT": ("IDLE", "ABORT_PUBREC"),
            },
            "PUBREL": {
                "PUBLISH": ("PUBREL", "ERR_EXPECT_PUBCOMP"),
                "PUBREC": ("PUBREL", "ERR_EXPECT_PUBCOMP"),
                "PUBREL": ("PUBREL", "RETX_PUBREL_DUP"),
                "PUBCOMP": ("PUBCOMP", "RX_PUBCOMP_RELEASED"),
                "ACK_DONE": ("PUBREL", "ERR_EXPECT_PUBCOMP"),
                "DISCONNECT": ("IDLE", "ABORT_PUBREL"),
            },
            "PUBCOMP": {
                "PUBLISH": ("PUBLISH", "NEW_PUBLISH_QOS2"),
                "PUBREC": ("PUBCOMP", "ERR_EXPECT_ACK_OR_NEW"),
                "PUBREL": ("PUBCOMP", "ERR_EXPECT_ACK_OR_NEW"),
                "PUBCOMP": ("PUBCOMP", "ERR_EXPECT_ACK_OR_NEW"),
                "ACK_DONE": ("IDLE", "QOS2_FLOW_COMPLETE"),
                "DISCONNECT": ("IDLE", "MQTT_DONE_DISC"),
            },
        },
    },
    "OAUTH2_PKCE": {
        "rfc": "RFC 7636 / RFC 6749 (OAuth 2.0 Authorization Code + PKCE)",
        "initial_state": "INIT",
        "states": ("INIT", "CODE_ISSUED", "CHALLENGE_OK", "TOKEN_ACTIVE", "REVOKED"),
        "alphabet": ("AUTH_REQ", "VERIFY_PKCE", "TOKEN_EXCHANGE", "API_CALL", "REVOKE", "RESET"),
        "transitions": {
            "INIT": {
                "AUTH_REQ": ("CODE_ISSUED", "302_AUTH_CODE"),
                "VERIFY_PKCE": ("INIT", "401_NO_AUTH_CODE"),
                "TOKEN_EXCHANGE": ("INIT", "401_NO_AUTH_CODE"),
                "API_CALL": ("INIT", "401_NO_AUTH_CODE"),
                "REVOKE": ("INIT", "401_NO_AUTH_CODE"),
                "RESET": ("INIT", "RESET_NOP"),
            },
            "CODE_ISSUED": {
                "AUTH_REQ": ("CODE_ISSUED", "400_CODE_ALREADY_ISSUED"),
                "VERIFY_PKCE": ("CHALLENGE_OK", "PKCE_SHA256_MATCH"),
                "TOKEN_EXCHANGE": ("CODE_ISSUED", "400_PKCE_REQUIRED"),
                "API_CALL": ("CODE_ISSUED", "400_PKCE_REQUIRED"),
                "REVOKE": ("REVOKED", "CODE_REVOKED"),
                "RESET": ("INIT", "SESSION_CLEARED"),
            },
            "CHALLENGE_OK": {
                "AUTH_REQ": ("CHALLENGE_OK", "400_EXCHANGE_REQUIRED"),
                "VERIFY_PKCE": ("CHALLENGE_OK", "400_ALREADY_VERIFIED"),
                "TOKEN_EXCHANGE": ("TOKEN_ACTIVE", "200_ACCESS_TOKEN"),
                "API_CALL": ("CHALLENGE_OK", "400_EXCHANGE_REQUIRED"),
                "REVOKE": ("REVOKED", "GRANT_REVOKED"),
                "RESET": ("INIT", "CHALLENGE_CLEARED"),
            },
            "TOKEN_ACTIVE": {
                "AUTH_REQ": ("TOKEN_ACTIVE", "409_ALREADY_ACTIVE"),
                "VERIFY_PKCE": ("TOKEN_ACTIVE", "409_ALREADY_ACTIVE"),
                "TOKEN_EXCHANGE": ("TOKEN_ACTIVE", "200_REFRESH_OK"),
                "API_CALL": ("TOKEN_ACTIVE", "200_RESOURCE_OK"),
                "REVOKE": ("REVOKED", "200_TOKEN_REVOKED"),
                "RESET": ("INIT", "LOGGED_OUT"),
            },
            "REVOKED": {
                "AUTH_REQ": ("REVOKED", "401_TOKEN_REVOKED"),
                "VERIFY_PKCE": ("REVOKED", "401_TOKEN_REVOKED"),
                "TOKEN_EXCHANGE": ("REVOKED", "401_TOKEN_REVOKED"),
                "API_CALL": ("REVOKED", "401_TOKEN_REVOKED"),
                "REVOKE": ("REVOKED", "401_ALREADY_REVOKED"),
                "RESET": ("INIT", "REINIT_FROM_REVOKED"),
            },
        },
    },
}


def build_protocol_oracle(protocol_name: str) -> BlackBoxProtocolOracle:
    """Build one of the 6 closure-isolated RFC reference BlackBoxProtocolOracle instances."""
    if protocol_name not in _PROTOCOL_SPECS:
        raise KeyError(f"Unknown protocol {protocol_name!r}; expected one of {PROTOCOL_NAMES}")
    spec = _PROTOCOL_SPECS[protocol_name]
    return create_closure_oracle(
        name=protocol_name,
        alphabet=spec["alphabet"],
        initial_state=spec["initial_state"],
        transitions=spec["transitions"],
    )


def get_protocol_metadata(protocol_name: str) -> Dict[str, Any]:
    """Return non-transition RFC summary metadata."""
    if protocol_name not in _PROTOCOL_SPECS:
        raise KeyError(f"Unknown protocol {protocol_name!r}")
    spec = _PROTOCOL_SPECS[protocol_name]
    return {
        "protocol": protocol_name,
        "rfc": spec["rfc"],
        "expected_states": len(spec["states"]),
        "alphabet_size": len(spec["alphabet"]),
    }


def run_protocol_suite(
    extra_depth: int = 2,
    sequences_per_protocol: int = 2200,
) -> Dict[str, Any]:
    """Learn, W-method verify, synthesize, compile, and differentially test all 6 RFC protocols."""
    if sequences_per_protocol < 1:
        raise ValueError(f"sequences_per_protocol must be >= 1, got {sequences_per_protocol}")

    t0 = time.perf_counter()
    protocol_reports: List[Dict[str, Any]] = []
    all_w_100 = True
    all_compile_ok = True
    total_test_sequences = 0
    total_w_method_sequences = 0

    for proto_name in PROTOCOL_NAMES:
        meta = get_protocol_metadata(proto_name)
        oracle = build_protocol_oracle(proto_name)

        learned = learn_mealy_lstar(oracle, extra_depth=extra_depth)
        class_name = f"CleanRoom_{proto_name}"
        cleanroom_code = synthesize_cleanroom_python(learned, class_name)
        cleanroom_sha256 = hashlib.sha256(cleanroom_code.encode("utf-8")).hexdigest()

        cleanroom_cls = compile_cleanroom_class(cleanroom_code, class_name)
        diff_report = differential_verify_cleanroom(
            oracle=oracle,
            cleanroom_cls=cleanroom_cls,
            protocol_name=proto_name,
            num_sequences=sequences_per_protocol,
        )

        w_report = learned.w_method_report
        w_pct = float(w_report.get("conformance_pct", 0.0))
        w_eq = bool(w_report.get("equivalent", False)) and w_pct == 100.0
        if not w_eq:
            all_w_100 = False
        if diff_report["adversarial_mismatches"] != 0:
            all_compile_ok = False

        total_test_sequences += int(diff_report["adversarial_sequences"])
        total_w_method_sequences += int(w_report.get("total_sequences", 0))

        protocol_reports.append(
            {
                "protocol": proto_name,
                "rfc": meta["rfc"],
                "expected_states": meta["expected_states"],
                "learned_states": len(learned.states),
                "alphabet_size": len(learned.alphabet),
                "lstar_rounds": learned.learning_stats["rounds"],
                "lstar_membership_queries": learned.learning_stats["membership_queries"],
                "w_method_equivalent": w_eq,
                "w_method_conformance_pct": w_pct,
                "w_method_sequences": int(w_report.get("total_sequences", 0)),
                "w_set_size": int(w_report.get("w_set_size", 0)),
                "cleanroom_class_name": class_name,
                "cleanroom_sha256": cleanroom_sha256,
                "adversarial_sequences": diff_report["adversarial_sequences"],
                "adversarial_mismatches": diff_report["adversarial_mismatches"],
            }
        )

    ok = len(protocol_reports) == 6 and all_w_100 and all_compile_ok
    core_payload = {
        "extra_depth": extra_depth,
        "sequences_per_protocol": sequences_per_protocol,
        "protocols_learned": len(protocol_reports),
        "all_100pct_w_method": all_w_100,
        "cleanroom_compile_ok": all_compile_ok,
        "total_test_sequences": total_test_sequences,
        "total_w_method_sequences": total_w_method_sequences,
        "protocols": protocol_reports,
    }
    return {
        "ok": ok,
        **core_payload,
        "receipt_sha256": canonical_sha256(core_payload),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }
