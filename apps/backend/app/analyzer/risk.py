"""
Aggregation layer. Takes the full session list (each already carrying its
own risk_level from crypto_rules.session_risk_level) and produces the
summary-level numbers the API contract and dashboard need.

Kept separate from crypto_rules.py on purpose: crypto_rules decides what's
wrong with ONE session, this module rolls many sessions up into portfolio-
level numbers. Same layering principle as the rest of the pipeline.

SCORING IS A HEURISTIC, NOT A CERTIFIED METRIC.
Documented here explicitly per the plan's rule: never let a derived number
pretend to be more rigorous than it is. This weighting can be replaced
with a validated model later without touching any other module - nothing
downstream (API, frontend) knows this is a heuristic, it just consumes
`security_score` as a 0-100 int.
"""

from typing import List, Dict, Any

# Per-session "risk points" used to compute the overall security score.
# LOW=0 means a fully clean session costs nothing; CRITICAL=100 means a
# single critical-risk session can noticeably drag the score down even
# in a large capture.
RISK_POINTS = {"CRITICAL": 100, "HIGH": 60, "MEDIUM": 25, "LOW": 0}


def compute_risk_distribution(sessions: List[Dict[str, Any]]) -> Dict[str, int]:
    """Counts sessions by their assigned risk_level (one level per session,
    already computed by crypto_rules.session_risk_level)."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for s in sessions:
        level = (s.get("risk_level") or "LOW").lower()
        if level in counts:
            counts[level] += 1
    return counts


def compute_security_score(risk_distribution: Dict[str, int], total_sessions: int) -> int:
    """0-100 score. 100 = every session clean. Falls as the proportion of
    higher-risk sessions grows. See module docstring - this is a heuristic."""
    if total_sessions == 0:
        return 100

    level_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    total_points = sum(
        RISK_POINTS[level_map[level]] * count
        for level, count in risk_distribution.items()
    )
    average_points = total_points / total_sessions
    score = round(100 - average_points)
    return max(0, min(100, score))


def compute_tls_summary(sessions: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"tls13": 0, "tls12": 0, "tls11": 0, "tls10": 0}
    version_key_map = {"TLS 1.3": "tls13", "TLS 1.2": "tls12", "TLS 1.1": "tls11", "TLS 1.0": "tls10"}
    for s in sessions:
        tls = s.get("tls")
        if tls and tls.get("version") in version_key_map:
            counts[version_key_map[tls["version"]]] += 1
    return counts


def compute_certificate_summary(sessions: List[Dict[str, Any]]) -> Dict[str, int]:
    """valid/expired/invalid counts. Self-signed still counts as 'valid'
    here (structurally parseable, not expired) - self-signed is reported
    separately as a finding (CERT-103), not folded into this category."""
    counts = {"valid": 0, "expired": 0, "invalid": 0}
    for s in sessions:
        cert = s.get("certificate")
        if not cert:
            continue
        if "parse_error" in cert:
            counts["invalid"] += 1
        elif cert.get("is_expired"):
            counts["expired"] += 1
        else:
            counts["valid"] += 1
    return counts


def compute_protocol_counts(sessions: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"smtp": 0, "imap": 0, "pop3": 0}
    for s in sessions:
        proto = (s.get("protocol") or "").lower()
        if proto in counts:
            counts[proto] += 1
    return counts