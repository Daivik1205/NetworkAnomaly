"""Threat Classification Engine.

Combines payload signature inspection with behavioural features (from the
extractor) and the ML anomaly result to assign each request a named threat
category. Signatures provide precision (we *know* an XSS payload when we see
one); behavioural features provide coverage for attacks with no payload tell
(scraping, bot swarms, DDoS).
"""
from __future__ import annotations

import re
import urllib.parse

import config
from xaegis.common.models import Classification, DetectionResult, RequestContext

# --------------------------------------------------------------------------- #
# Payload signatures
# --------------------------------------------------------------------------- #
SQLI_PATTERNS = [
    r"(?i)\bunion\b\s+\bselect\b",
    r"(?i)\bor\b\s+1\s*=\s*1",
    r"(?i)'\s*or\s*'",
    r"(?i)\b(drop|insert|update|delete)\b\s+\b(table|into|from)\b",
    r"(?i)--\s",
    r"(?i);\s*(drop|select|update|delete)",
    r"(?i)\bsleep\s*\(",
    r"(?i)\bbenchmark\s*\(",
    r"(?i)information_schema",
    r"(?i)'\s*;\s*",
    r"(?i)\bxp_cmdshell\b",
]
XSS_PATTERNS = [
    r"(?i)<\s*script",
    r"(?i)</\s*script\s*>",
    r"(?i)javascript\s*:",
    r"(?i)on(error|load|click|mouseover)\s*=",
    r"(?i)<\s*img[^>]*src",
    r"(?i)alert\s*\(",
    r"(?i)document\.(cookie|location)",
    r"(?i)<\s*iframe",
    r"(?i)eval\s*\(",
]
TRAVERSAL_PATTERNS = [
    r"\.\./", r"\.\.\\", r"(?i)/etc/passwd", r"(?i)%2e%2e", r"(?i)\bwp-admin\b",
    r"(?i)\.git", r"(?i)\.env",
]
BOT_UA_PATTERNS = [
    r"(?i)curl", r"(?i)python-requests", r"(?i)scrapy", r"(?i)bot", r"(?i)spider",
    r"(?i)httpclient", r"(?i)go-http", r"(?i)wget", r"(?i)nikto", r"(?i)sqlmap",
    r"(?i)nmap", r"(?i)xaegis-sim",
]

_SQLI = [re.compile(p) for p in SQLI_PATTERNS]
_XSS = [re.compile(p) for p in XSS_PATTERNS]
_TRAV = [re.compile(p) for p in TRAVERSAL_PATTERNS]
_BOTUA = [re.compile(p) for p in BOT_UA_PATTERNS]


def _matches(patterns, text: str) -> list[str]:
    hits = []
    for pat in patterns:
        m = pat.search(text)
        if m:
            hits.append(m.group(0)[:40])
    return hits


class ThreatClassifier:
    def classify(
        self,
        ctx: RequestContext,
        features: dict[str, float],
        detection: DetectionResult,
    ) -> Classification:
        # Decode the haystack: body + query + path, URL-unquoted to catch encoding.
        raw = f"{ctx.body} {ctx.query} {ctx.raw_path}"
        decoded = urllib.parse.unquote_plus(raw)
        haystack = f"{raw} {decoded}"

        signatures: list[str] = []
        categories: list[tuple[str, float]] = []  # (category, severity)

        # ---- Payload-based signatures -------------------------------------
        sqli = _matches(_SQLI, haystack)
        if sqli:
            signatures += [f"SQLi:{s}" for s in sqli]
            categories.append(("SQL Injection", 92))

        xss = _matches(_XSS, haystack)
        if xss:
            signatures += [f"XSS:{s}" for s in xss]
            categories.append(("Cross-Site Scripting", 88))

        trav = _matches(_TRAV, haystack)
        if trav:
            signatures += [f"PATH:{s}" for s in trav]
            categories.append(("Directory Enumeration", 80))

        # ---- Honeypot / unknown endpoint access ---------------------------
        if ctx.path in config.HONEYPOT_PATHS or ctx.raw_path in config.HONEYPOT_PATHS:
            signatures.append(f"HONEYPOT:{ctx.raw_path}")
            categories.append(("Directory Enumeration", 95))
        elif features.get("endpoint_sensitivity", 0) >= config.DEFAULT_SENSITIVITY and \
                ctx.path not in config.ENDPOINT_SENSITIVITY:
            signatures.append(f"UNKNOWN_PATH:{ctx.raw_path}")
            categories.append(("Directory Enumeration", 70))

        # ---- Behavioural signatures ---------------------------------------
        if features.get("traversal_velocity", 0) > 0.6 and features.get("unique_endpoint_count", 0) >= 5:
            signatures.append("BEHAV:rapid-endpoint-traversal")
            categories.append(("Directory Enumeration", 65))

        # Credential stuffing: login endpoint + failures + repetition.
        is_login = ctx.path == "/auth/login"
        if is_login and (
            features.get("auth_failure_ratio", 0) >= 0.5
            and features.get("session_request_count", 0) >= 4
        ):
            signatures.append("BEHAV:repeated-auth-failure")
            categories.append(("Credential Stuffing", 82))

        # API scraping: heavy product crawling, repetitive but *paced* (a flood
        # at the same rate is DDoS, handled below, so we cap the rate here to keep
        # the two categories distinct).
        if (
            ctx.path in ("/products", "/products/{id}")
            and features.get("session_request_count", 0) >= 12
            and 1.5 <= features.get("rolling_frequency", 0) < 4
            and features.get("burst_density", 0) < 8
        ):
            signatures.append("BEHAV:product-crawl")
            categories.append(("API Scraping", 68))

        # DDoS: extreme burstiness / frequency.
        if features.get("burst_density", 0) >= 8 or features.get("rolling_frequency", 0) >= 4:
            signatures.append("BEHAV:high-frequency-flood")
            categories.append(("DDoS Activity", 90))

        # Bot activity: automation UA and/or machine-pace requests.
        bot_ua = _matches(_BOTUA, ctx.user_agent)
        machine_pace = (
            features.get("inter_arrival_time", 99) < 0.3
            and features.get("rolling_frequency", 0) >= 2.0
        )
        if bot_ua or machine_pace or features.get("user_agent_consistency", 1.0) < 0.4:
            if bot_ua:
                signatures.append(f"UA:{bot_ua[0]}")
            if machine_pace:
                signatures.append("BEHAV:machine-pace")
            categories.append(("Bot Activity", 55))

        # ---- Resolve final category ---------------------------------------
        return self._resolve(categories, signatures, detection)

    @staticmethod
    def _resolve(categories, signatures, detection: DetectionResult) -> Classification:
        if not categories:
            # No signature fired. Trust the ML: high anomaly w/o signature = unknown.
            if detection.anomaly_score >= config.SHAP_THRESHOLD:
                return Classification(
                    attack_type="Unknown Threat",
                    signatures=signatures,
                    detail="Anomalous behaviour with no matching signature.",
                    severity=detection.anomaly_score,
                )
            return Classification(
                attack_type="Normal Traffic",
                signatures=signatures,
                detail="No signatures matched; behaviour within normal bounds.",
                severity=0.0,
            )

        # Distinct attack families present -> Mixed Attack.
        distinct = {c for c, _ in categories}
        if len(distinct) >= 3:
            sev = max(s for _, s in categories)
            return Classification(
                attack_type="Mixed Attack",
                signatures=signatures,
                detail=f"Multiple concurrent attack classes: {', '.join(sorted(distinct))}.",
                severity=min(100.0, sev + 5),
            )

        # Otherwise pick the highest-severity single category.
        attack_type, severity = max(categories, key=lambda c: c[1])
        return Classification(
            attack_type=attack_type,
            signatures=signatures,
            detail=f"Matched {len(signatures)} indicator(s).",
            severity=float(severity),
        )


CLASSIFIER = ThreatClassifier()
