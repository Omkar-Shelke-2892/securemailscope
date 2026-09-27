from typing import List, Dict, Any, Optional


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

RISK_POINTS = {
    "CRITICAL": 100,
    "HIGH": 60,
    "MEDIUM": 25,
    "LOW": 0,
}


def compute_risk_distribution(
    sessions: List[Dict[str, Any]],
) -> Dict[str, int]:
    """
    Count sessions by their assigned risk level.
    """

    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for session in sessions:

        level = (
            session.get("risk_level")
            or "LOW"
        ).lower()

        if level in counts:
            counts[level] += 1

    return counts


def compute_security_score(
    risk_distribution: Dict[str, int],
    total_sessions: int,
) -> Optional[int]:
    """
    Compute the heuristic 0-100 security score.

    Important:
    A capture with zero relevant sessions does NOT receive 100.

    None means:
        "There was no relevant traffic to evaluate."

    100 means:
        "Relevant traffic was analyzed and no rule-based
         session risk was detected."
    """

    if total_sessions == 0:
        return None

    level_map = {
        "critical": "CRITICAL",
        "high": "HIGH",
        "medium": "MEDIUM",
        "low": "LOW",
    }

    total_points = sum(
        RISK_POINTS[level_map[level]] * count
        for level, count
        in risk_distribution.items()
    )

    average_points = (
        total_points / total_sessions
    )

    score = round(
        100 - average_points
    )

    return max(
        0,
        min(
            100,
            score,
        ),
    )


def compute_tls_summary(
    sessions: List[Dict[str, Any]],
) -> Dict[str, int]:

    counts = {
        "tls13": 0,
        "tls12": 0,
        "tls11": 0,
        "tls10": 0,
    }

    version_key_map = {
        "TLS 1.3": "tls13",
        "TLS 1.2": "tls12",
        "TLS 1.1": "tls11",
        "TLS 1.0": "tls10",
    }

    for session in sessions:

        tls = session.get("tls")

        if not tls:
            continue

        version = tls.get("version")

        key = version_key_map.get(
            version
        )

        if key:
            counts[key] += 1

    return counts


def compute_certificate_summary(
    sessions: List[Dict[str, Any]],
) -> Dict[str, int]:
    """
    Certificate summary.

    A parseable, non-expired self-signed certificate is counted
    as structurally valid here.

    Self-signed status is handled separately by CERT-103.
    """

    counts = {
        "valid": 0,
        "expired": 0,
        "invalid": 0,
    }

    for session in sessions:

        cert = session.get("certificate")

        if not cert:
            continue

        if "parse_error" in cert:

            counts["invalid"] += 1

        elif cert.get("is_expired"):

            counts["expired"] += 1

        else:

            counts["valid"] += 1

    return counts


def compute_protocol_counts(
    sessions: List[Dict[str, Any]],
) -> Dict[str, int]:

    counts = {
        "smtp": 0,
        "imap": 0,
        "pop3": 0,
    }

    for session in sessions:

        protocol = (
            session.get("protocol")
            or ""
        ).lower()

        if protocol in counts:
            counts[protocol] += 1

    return counts