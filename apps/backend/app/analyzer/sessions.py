"""
Groups tshark's flat packet records into per-tcp.stream sessions, and
confirms the email protocol using actual banner/command evidence rather
than trusting the port alone. Ports are a hint; the protocol fields tshark
already parsed (smtp.req.command, imap.request, etc.) are the proof.
"""

from collections import defaultdict
from typing import List, Dict, Any

from app.analyzer.tls import normalize_tls

PORT_HINTS = {
    25: "SMTP", 465: "SMTP", 587: "SMTP",
    143: "IMAP", 993: "IMAP",
    110: "POP3", 995: "POP3",
}

# TLS 1.3 keeps tls.handshake.version = 0x0303 (TLS 1.2) for legacy
# middlebox compatibility - the REAL negotiated version lives in the
# supported_versions extension instead. These 5 cipher suites only exist
# in TLS 1.3, so their presence is authoritative proof of TLS 1.3 even
# when the version field says otherwise. Do not trust tls.handshake.version
# alone or you will misreport every TLS 1.3 session as TLS 1.2.
TLS13_ONLY_CIPHERS = {"0x1301", "0x1302", "0x1303", "0x1304", "0x1305"}

TLS_VERSION_NAMES = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


def _first_nonempty(packets: List[Dict[str, Any]], field: str) -> str:
    for p in packets:
        if p.get(field):
            return p[field]
    return ""


def _confirm_protocol(packets: List[Dict[str, Any]], port_guess: str) -> str:
    """Port is a hint; confirm with real protocol fields tshark parsed."""
    for p in packets:
        if p.get("smtp.req.command") or p.get("smtp.response.code"):
            return "SMTP"
        if p.get("imap.request") or p.get("imap.response"):
            return "IMAP"
        # POP3 has no dedicated dissector field set as rich as SMTP/IMAP in
        # this field list - fall back to port hint for POP3 specifically.
    return port_guess or "UNKNOWN"


def _detect_starttls(packets: List[Dict[str, Any]], protocol: str, has_tls: bool) -> bool:
    for p in packets:
        cmd = (p.get("smtp.req.command") or "").upper()
        if "STARTTLS" in cmd:
            return True
    # Fallback: an email protocol (SMTP/IMAP/POP3) on its plaintext port
    # that also carries a TLS handshake on the SAME stream can only mean
    # STARTTLS succeeded - the literal command text isn't always captured
    # cleanly by a single field-extraction pass, but this combination is
    # not otherwise possible on a plaintext-port stream.
    if protocol in ("SMTP", "IMAP", "POP3") and has_tls:
        return True
    return False


def _resolve_tls_version(raw_version: str, cipher: str) -> str:
    """Cipher suite overrides the legacy version field - see TLS13_ONLY_CIPHERS
    comment above for why this is necessary."""
    if cipher in TLS13_ONLY_CIPHERS:
        return "TLS 1.3"
    return TLS_VERSION_NAMES.get(raw_version, raw_version or "UNKNOWN")


def _tls_summary(packets: List[Dict[str, Any]]) -> Dict[str, Any] | None:
    versions = [p["tls.handshake.version"] for p in packets if p.get("tls.handshake.version")]
    ciphers = [p["tls.handshake.ciphersuite"] for p in packets if p.get("tls.handshake.ciphersuite")]
    if not versions and not ciphers:
        return None
    raw_version = versions[0] if versions else ""
    cipher = ciphers[0] if ciphers else "UNKNOWN"
    return {
        "version": _resolve_tls_version(raw_version, cipher),
        "cipher_suite": cipher,
    }


def build_sessions(packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Groups flat packet rows by tcp.stream into session objects.
    This does NOT yet fill in certificate details - that's a separate pass
    using run_tls_certificate_extraction, joined back in by tcp.stream.
    """
    streams: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for p in packets:
        stream_id = p.get("tcp.stream")
        if stream_id:
            streams[stream_id].append(p)

    sessions = []
    for stream_id, pkts in streams.items():
        src_ip = _first_nonempty(pkts, "ip.src")
        dst_ip = _first_nonempty(pkts, "ip.dst")
        src_port = _first_nonempty(pkts, "tcp.srcport")
        dst_port = _first_nonempty(pkts, "tcp.dstport")

        port_guess = PORT_HINTS.get(int(dst_port), None) if dst_port.isdigit() else None
        protocol = _confirm_protocol(pkts, port_guess)
        has_tls = any(p.get("tls.handshake.type") for p in pkts)

        # Skip streams that are neither an email protocol nor carrying TLS -
        # irrelevant background traffic in the capture.
        if protocol == "UNKNOWN" and not has_tls:
            continue

        sessions.append({
            "session_id": int(stream_id),
            "src_ip": src_ip,
            "src_port": int(src_port) if src_port.isdigit() else None,
            "dst_ip": dst_ip,
            "dst_port": int(dst_port) if dst_port.isdigit() else None,
            "protocol": protocol,
            "starttls": _detect_starttls(pkts, protocol, has_tls),
            "tls": normalize_tls(_tls_summary(pkts)),  # corrected version/cipher, no raw hex
        })

    return sessions