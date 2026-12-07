"""Clean-room SaaS switching-pain & 3-year TCO collapse analyzer (pure Python 3 stdlib).

Queries public Hacker News Algolia and GitHub Issues search endpoints (no scraping of
login-gated sites, zero email harvesting, strict PII redaction) to quantify incumbent
vendor pain categories (pricing spikes, rate-limit cliffs, fake-200 credit burn, lock-in)
and compute 3-year TCO savings against a self-hosted clean-room replacement.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping, Sequence

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?){2}\d{4}\b")

_PAIN_CATEGORY_RULES: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    (
        "fake_200_billing",
        24,
        (
            "fake 200",
            "empty 200",
            "soft block",
            "credits deducted",
            "credit burn",
            "burned credits",
            "charged on empty",
            "empty payload",
        ),
    ),
    (
        "pricing_spike",
        22,
        (
            "pricing",
            "price hike",
            "bill",
            "invoice",
            "overage",
            "expensive",
            "renewal",
            "surcharge",
            "bandwidth",
            "custom metric",
            "mau",
            "markup",
            "10x",
            "3x",
            "shock",
        ),
    ),
    (
        "rate_limit",
        18,
        (
            "rate limit",
            "rate-limit",
            "429",
            "throttl",
            "quota",
            "concurrency",
            "export limit",
            "credit limit",
            "api paywall",
        ),
    ),
    (
        "lock_in",
        16,
        (
            "lock-in",
            "lock in",
            "proprietary",
            "sso tax",
            "enterprise",
            "seat",
            "migrating",
            "migrate",
            "leaving",
            "alternative",
            "vendor-neutral",
            "self-host",
            "opentelemetry",
        ),
    ),
    (
        "broken_api",
        17,
        (
            "broken api",
            "timeout",
            "500",
            "502",
            "503",
            "outage",
            "regression",
            "unreliable",
            "silent fail",
        ),
    ),
)

_INTENT_KEYWORDS: tuple[tuple[str, int], ...] = (
    ("leaving", 24),
    ("migrat", 22),
    ("alternative", 20),
    ("switch", 20),
    ("replace", 18),
    ("cancel", 22),
    ("moving off", 24),
    ("ditch", 20),
    ("overage", 14),
    ("too expensive", 22),
    ("price hike", 18),
    ("self-host", 16),
)


def scrub_pii_text(text: str) -> str:
    """Redact email addresses and phone-like tokens from public snippets."""
    cleaned = _EMAIL_RE.sub("[redacted-email]", str(text or ""))
    cleaned = _PHONE_RE.sub("[redacted-phone]", cleaned)
    return " ".join(cleaned.split())


def classify_pain_signal(title: str, body: str = "") -> dict[str, Any]:
    """Classify a single public signal into pain category and switching-urgency score (0-100)."""
    text = f"{title} {body}".lower()
    categories: list[str] = []
    score = 10
    for cat, weight, keywords in _PAIN_CATEGORY_RULES:
        hits = sum(1 for kw in keywords if kw in text)
        if hits > 0:
            categories.append(cat)
            score += min(weight + (hits - 1) * 4, weight + 12)
    intent_hits = [kw for kw, pts in _INTENT_KEYWORDS if kw in text]
    score += sum(pts for kw, pts in _INTENT_KEYWORDS if kw in text)
    bounded = max(0, min(100, int(round(score))))
    urgency = "critical" if bounded >= 75 else ("high" if bounded >= 50 else ("medium" if bounded >= 30 else "low"))
    return {
        "categories": categories or ["general_friction"],
        "intent_keywords": intent_hits,
        "switching_urgency_score": bounded,
        "urgency_tier": urgency,
    }


def compute_switching_tco(
    *,
    incumbent_monthly_usd: float,
    selfhost_monthly_usd: float = 6.0,
    seats: int = 1,
    per_seat: bool = False,
) -> dict[str, Any]:
    """Compute honest 1-year and 3-year TCO collapse against a clean-room self-hosted stack."""
    if not math.isfinite(incumbent_monthly_usd) or incumbent_monthly_usd < 0:
        raise ValueError("incumbent_monthly_usd must be finite and >= 0")
    if not math.isfinite(selfhost_monthly_usd) or selfhost_monthly_usd <= 0:
        raise ValueError("selfhost_monthly_usd must be finite and > 0")
    eff_seats = max(1, int(seats))
    inc_monthly_total = incumbent_monthly_usd * eff_seats if per_seat else incumbent_monthly_usd
    inc_annual = round(inc_monthly_total * 12.0, 2)
    self_annual = round(selfhost_monthly_usd * 12.0, 2)
    annual_savings = round(max(0.0, inc_annual - self_annual), 2)
    three_yr_savings = round(annual_savings * 3.0, 2)
    collapse_pct = round((annual_savings / inc_annual) * 100.0, 2) if inc_annual > 0 else 0.0
    idiot_index = round(inc_annual / self_annual, 2) if self_annual > 0 else 0.0
    return {
        "incumbent_annual_usd": inc_annual,
        "selfhost_annual_usd": self_annual,
        "annual_savings_usd": annual_savings,
        "three_year_savings_usd": three_yr_savings,
        "tco_collapse_pct": collapse_pct,
        "idiot_index_ratio": idiot_index,
        "seats": eff_seats,
        "billing_model": "per_seat_monthly" if per_seat else "flat_monthly",
    }


def _http_get_json(url: str, *, timeout: float = 8.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "fork-any-industry/1.0 (clean-room-telemetry)",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_public_pain_signals(
    competitor: str,
    *,
    limit: int = 8,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Fetch public switching-pain stories from Hacker News Algolia & GitHub Issues."""
    target = " ".join(str(competitor or "").strip().split())
    if not target or len(target) > 80:
        raise ValueError("competitor must be a non-empty string <= 80 chars")
    bounded_limit = max(1, min(20, int(limit)))
    signals: list[dict[str, Any]] = []
    errors: list[str] = []

    hn_q = urllib.parse.quote(f"{target} pricing alternative migrate")
    hn_url = f"https://hn.algolia.com/api/v1/search_by_date?query={hn_q}&tags=story&hitsPerPage={bounded_limit}"
    try:
        hn_data = _http_get_json(hn_url, timeout=timeout)
        for hit in hn_data.get("hits") or []:
            title = scrub_pii_text(str(hit.get("title") or ""))
            if not title:
                continue
            cls = classify_pain_signal(title, str(hit.get("story_text") or ""))
            oid = str(hit.get("objectID") or "")
            signals.append(
                {
                    "source": "hacker_news",
                    "title": title,
                    "url": str(hit.get("url") or f"https://news.ycombinator.com/item?id={oid}"),
                    "created_at": str(hit.get("created_at") or ""),
                    "points": int(hit.get("points") or 0),
                    **cls,
                }
            )
    except Exception as exc:
        errors.append(f"hn:{type(exc).__name__}:{str(exc)[:120]}")

    gh_q = urllib.parse.quote(f"{target} alternative pricing self-host is:issue")
    gh_url = f"https://api.github.com/search/issues?q={gh_q}&sort=updated&order=desc&per_page={min(bounded_limit, 10)}"
    try:
        gh_data = _http_get_json(gh_url, timeout=timeout)
        for item in gh_data.get("items") or []:
            title = scrub_pii_text(str(item.get("title") or ""))
            if not title:
                continue
            body_snip = scrub_pii_text(str(item.get("body") or "")[:400])
            cls = classify_pain_signal(title, body_snip)
            signals.append(
                {
                    "source": "github_issues",
                    "title": title,
                    "url": str(item.get("html_url") or ""),
                    "created_at": str(item.get("created_at") or ""),
                    "points": int(item.get("comments") or 0),
                    **cls,
                }
            )
    except Exception as exc:
        errors.append(f"github:{type(exc).__name__}:{str(exc)[:120]}")

    signals.sort(key=lambda s: (s["switching_urgency_score"], s["points"]), reverse=True)
    top = signals[:bounded_limit]
    avg_urgency = round(sum(s["switching_urgency_score"] for s in top) / len(top), 2) if top else 0.0
    cat_counts: dict[str, int] = {}
    for s in top:
        for cat in s["categories"]:
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
    digest = hashlib.sha256(
        json.dumps({"competitor": target, "signals": top}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {
        "ok": True,
        "competitor": target,
        "signals_count": len(top),
        "mean_switching_urgency": avg_urgency,
        "pain_category_breakdown": cat_counts,
        "signals": top,
        "upstream_warnings": errors,
        "evidence_sha256": digest,
    }


def score_offline_pain_corpus(
    competitor: str,
    snippets: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Deterministically score a caller-supplied list of public pain snippets offline."""
    target = " ".join(str(competitor or "").strip().split())
    if not target:
        raise ValueError("competitor is required")
    scored: list[dict[str, Any]] = []
    for idx, item in enumerate(snippets):
        if not isinstance(item, Mapping):
            continue
        title = scrub_pii_text(str(item.get("title") or f"signal_{idx}"))
        body = scrub_pii_text(str(item.get("body") or ""))
        cls = classify_pain_signal(title, body)
        scored.append(
            {
                "source": str(item.get("source") or "caller_supplied"),
                "title": title,
                **cls,
            }
        )
    scored.sort(key=lambda s: s["switching_urgency_score"], reverse=True)
    mean_score = round(sum(s["switching_urgency_score"] for s in scored) / len(scored), 2) if scored else 0.0
    return {
        "ok": True,
        "competitor": target,
        "signals_count": len(scored),
        "mean_switching_urgency": mean_score,
        "signals": scored,
    }
