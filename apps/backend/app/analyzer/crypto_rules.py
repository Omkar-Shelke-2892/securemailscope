"""
The security intelligence layer. Takes ONE session dict (as produced by
sessions.py + certificates.py) and returns a list of Finding dicts.

Deliberately kept separate from the parser (tshark.py/sessions.py) and
from the risk engine (risk.py) - this module only knows how to turn a
session's facts into findings. It doesn't know about scoring, and it
doesn't know how to extract packets. That separation is what lets you
change scoring weights or swap the parser later without touching this file.

Severity scale used throughout: CRITICAL > HIGH > MEDIUM > LOW > INFO
"""

from typing import List, Dict, Any

EMAIL_PROTOCOLS = ("SMTP", "IMAP", "POP3")

# Cert expiring within this many days triggers a "expiring soon" finding
# even though it's not expired yet.
EXPIRY_WARNING_DAYS = 30

# RSA keys below this size are considered weak by current standards.
MIN_SAFE_RSA_KEY_SIZE = 2048


def _finding(finding_id: str, severity: str, title: str, description: str,
             session_id: int, recommendation: str) -> Dict[str, Any]:
    return {
        "id": finding_id,
        "severity": severity,
        "title": title,
        "description": description,
        "affected_session": session_id,
        "recommendation": recommendation,
    }


def generate_findings_for_session(session: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    sid = session["session_id"]
    tls = session.get("tls")
    cert = session.get("certificate")
    protocol = session.get("protocol")

    # --- TLS version ---
    if tls and tls.get("version") in ("TLS 1.0", "TLS 1.1"):
        findings.append(_finding(
            "TLS-101", "HIGH", "Deprecated TLS version negotiated",
            f"{tls['version']} was negotiated on this session. Both are deprecated "
            f"and known to be vulnerable (e.g. BEAST, POODLE-adjacent weaknesses).",
            sid, "Disable TLS 1.0 and TLS 1.1; require TLS 1.2 or higher.",
        ))
    elif tls is None and protocol in EMAIL_PROTOCOLS:
        # NOTE: with current detection, "no TLS at all" and "STARTTLS never
        # attempted" are the same observable fact - we can't yet distinguish
        # "STARTTLS attempted but failed" from "never attempted" without
        # deeper SMTP response-code correlation, which is out of scope for
        # this prototype. So this is ONE finding, not two, to avoid
        # reporting the same evidence as separate issues.
        findings.append(_finding(
            "PROTO-101", "MEDIUM", "No encryption observed on this session",
            f"This {protocol} session shows no STARTTLS/TLS handshake at all - "
            f"traffic on this session was sent in plaintext.",
            sid, "Enable and enforce STARTTLS (or implicit TLS) for this service.",
        ))

    # --- Weak cipher ---
    if tls and tls.get("is_weak_cipher"):
        findings.append(_finding(
            "TLS-102", "HIGH", "Weak cipher suite in use",
            f"Cipher suite {tls.get('cipher_suite')} is considered cryptographically weak "
            f"or broken (RC4/3DES/DES/NULL/export-grade/MD5-based).",
            sid, "Disable weak cipher suites on the mail server's TLS configuration.",
        ))

    # --- Forward secrecy ---
    if tls and tls.get("forward_secrecy") is False:
        findings.append(_finding(
            "TLS-103", "MEDIUM", "No forward secrecy",
            "This session used a static RSA key exchange rather than an ephemeral "
            "(ECDHE/DHE) exchange. If the server's private key is ever compromised, "
            "past captured traffic using this configuration could be decrypted.",
            sid, "Configure the server to prefer ECDHE cipher suites over static RSA.",
        ))

    # --- Certificate checks ---
    if cert and "parse_error" not in cert:
        if cert.get("is_expired"):
            findings.append(_finding(
                "CERT-101", "CRITICAL", "Expired certificate",
                f"The certificate for {cert.get('subject')} expired on {cert.get('valid_to')} "
                f"({abs(cert.get('days_until_expiry', 0))} days ago).",
                sid, "Renew the certificate immediately.",
            ))
        elif 0 <= cert.get("days_until_expiry", 9999) <= EXPIRY_WARNING_DAYS:
            findings.append(_finding(
                "CERT-102", "MEDIUM", "Certificate expiring soon",
                f"The certificate for {cert.get('subject')} expires in "
                f"{cert.get('days_until_expiry')} days.",
                sid, "Renew the certificate before it expires to avoid a service disruption.",
            ))

        if cert.get("is_self_signed"):
            findings.append(_finding(
                "CERT-103", "MEDIUM", "Self-signed certificate",
                f"The certificate for {cert.get('subject')} is self-signed rather than "
                f"issued by a trusted CA.",
                sid, "Use a certificate issued by a trusted Certificate Authority for production traffic.",
            ))

        if cert.get("key_algorithm") == "RSA" and (cert.get("key_size") or 0) < MIN_SAFE_RSA_KEY_SIZE:
            findings.append(_finding(
                "CERT-104", "HIGH", "Weak certificate key size",
                f"The certificate uses an RSA key of {cert.get('key_size')} bits, "
                f"below the recommended minimum of {MIN_SAFE_RSA_KEY_SIZE} bits.",
                sid, "Reissue the certificate with at least a 2048-bit RSA key (or use ECDSA).",
            ))

    return findings


def generate_all_findings(sessions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Runs the rule engine across every session in the analysis."""
    all_findings: List[Dict[str, Any]] = []
    for session in sessions:
        all_findings.extend(generate_findings_for_session(session))
    return all_findings


# Used by risk.py to turn findings into a numeric session risk level.
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def session_risk_level(session_findings: List[Dict[str, Any]]) -> str:
    """A session's risk level is simply its highest-severity finding.
    Simple and defensible for a prototype - documented as a heuristic,
    same as the plan calls for."""
    if not session_findings:
        return "LOW"
    highest = max(session_findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 0))
    return highest["severity"] if highest["severity"] != "INFO" else "LOW"