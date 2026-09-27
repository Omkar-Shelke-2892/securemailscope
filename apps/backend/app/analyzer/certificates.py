"""
Extracts X.509 certificates from TLS Certificate handshake messages and
parses them with the `cryptography` library. We do NOT write our own
X.509 parser - that's exactly the kind of thing the plan says to avoid.

TShark note: a Certificate message can carry a chain (leaf + intermediates).
tshark's default 'aggregator' for repeated fields within one packet is '|',
so tls.handshake.certificate may come back as "hexA|hexB|hexC". The FIRST
entry is the server's own (leaf) certificate - that's the one we evaluate.
"""

import csv
import io
import subprocess
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def run_certificate_field_extraction(pcap_path: str) -> list[dict]:
    """Returns rows of {tcp.stream, tls.handshake.certificate} for every
    Certificate handshake message in the capture."""
    cmd = [
        "tshark", "-r", pcap_path,
        "-Y", "tls.handshake.type == 11",  # Certificate message only
        "-T", "fields",
        "-e", "tcp.stream",
        "-e", "tls.handshake.certificate",
        "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"tshark certificate extraction failed: {result.stderr.strip()}")
    if not result.stdout.strip():
        return []
    return list(csv.DictReader(io.StringIO(result.stdout)))


def parse_certificate_der(hex_str: str) -> Optional[Dict[str, Any]]:
    """Parses one DER-encoded certificate (as a hex string from tshark)
    into the fields our API contract needs."""
    if not hex_str:
        return None
    try:
        der_bytes = bytes.fromhex(hex_str)
        cert = x509.load_der_x509_certificate(der_bytes)
    except Exception as e:
        # Malformed or truncated cert bytes - don't crash the whole
        # analysis over one bad certificate, just flag it. This dict is
        # intentionally attached to the session (see
        # extract_certificates_by_stream below) rather than discarded, so
        # it surfaces in the "invalid" certificate bucket instead of being
        # indistinguishable from "no certificate at all".
        return {"parse_error": str(e)}

    pubkey = cert.public_key()
    if isinstance(pubkey, rsa.RSAPublicKey):
        key_algorithm, key_size = "RSA", pubkey.key_size
    elif isinstance(pubkey, ec.EllipticCurvePublicKey):
        key_algorithm, key_size = "EC", pubkey.curve.key_size
    else:
        key_algorithm, key_size = type(pubkey).__name__, None

    # cryptography 42+ exposes *_utc properties (timezone-aware, preferred).
    # Fall back to the naive versions for older library versions.
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    now = datetime.now(timezone.utc)

    return {
        "subject": subject,
        "issuer": issuer,
        "valid_from": not_before.date().isoformat(),
        "valid_to": not_after.date().isoformat(),
        "key_algorithm": key_algorithm,
        "key_size": key_size,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "is_expired": not_after < now,
        "days_until_expiry": (not_after.date() - now.date()).days,
        "is_self_signed": subject == issuer,
    }


def extract_certificates_by_stream(pcap_path: str) -> Dict[int, Dict[str, Any]]:
    """Returns {tcp.stream: parsed_leaf_certificate} for every stream that
    carried a Certificate handshake message - including ones that failed
    to parse (parse_error dict), since a truncated cert is still evidence
    worth surfacing, not something to hide."""
    rows = run_certificate_field_extraction(pcap_path)
    certs_by_stream: Dict[int, Dict[str, Any]] = {}

    for row in rows:
        stream = row.get("tcp.stream")
        raw_field = row.get("tls.handshake.certificate", "")
        if not stream or not raw_field:
            continue
        leaf_hex = raw_field.split("|")[0]  # first cert in the chain = leaf
        parsed = parse_certificate_der(leaf_hex)
        if parsed:
            certs_by_stream[int(stream)] = parsed

    return certs_by_stream


def attach_certificates_to_sessions(sessions: list[dict], pcap_path: str) -> list[dict]:
    """Mutates sessions in place, filling in session['certificate'] where
    that stream carried a certificate - parsed successfully or not."""
    certs_by_stream = extract_certificates_by_stream(pcap_path)
    for session in sessions:
        cert = certs_by_stream.get(session["session_id"])
        if cert:
            session["certificate"] = cert
    return sessions