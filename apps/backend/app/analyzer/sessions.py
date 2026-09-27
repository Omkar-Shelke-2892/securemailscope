from collections import defaultdict
from typing import List, Dict, Any

from app.analyzer.tls import normalize_tls


PORT_HINTS = {
    25: "SMTP",
    465: "SMTP",
    587: "SMTP",

    143: "IMAP",
    993: "IMAP",

    110: "POP3",
    995: "POP3",
}


TLS_VERSION_NAMES = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


TLS13_ONLY_CIPHERS = {
    "0x1301",
    "0x1302",
    "0x1303",
    "0x1304",
    "0x1305",
}


def _first_nonempty(packets, field):
    """
    Return the first non-empty value for a field.
    """

    for packet in packets:
        value = packet.get(field)

        if value:
            return value

    return ""


def _confirm_protocol(packets, port_guess):
    """
    Confirm application protocol using protocol-specific fields.

    Port hints are used only as a fallback.
    """

    for packet in packets:
        if (
            packet.get("smtp.req.command")
            or packet.get("smtp.response.code")
        ):
            return "SMTP"

        if (
            packet.get("imap.request")
            or packet.get("imap.response")
        ):
            return "IMAP"

    return port_guess or "UNKNOWN"


def _detect_starttls(packets, protocol, has_tls):
    """
    Determine whether the session represents STARTTLS/TLS
    for an email protocol.

    For SMTP/IMAP/POP3:

    - Explicit STARTTLS command => True
    - TLS observed on the email session => True

    For generic/raw TLS sessions:

    - STARTTLS is irrelevant => False
    """

    for packet in packets:
        command = (
            packet.get("smtp.req.command")
            or ""
        ).upper()

        if "STARTTLS" in command:
            return True

    if protocol in ("SMTP", "IMAP", "POP3") and has_tls:
        return True

    return False


def _resolve_tls_version(raw_version, cipher):
    """
    Resolve the actual TLS version.

    TLS 1.3 commonly reports legacy version 0x0303.
    Dedicated TLS 1.3 cipher suites override that value.
    """

    if cipher in TLS13_ONLY_CIPHERS:
        return "TLS 1.3"

    return TLS_VERSION_NAMES.get(
        raw_version,
        raw_version or "UNKNOWN",
    )


def _tls_summary(packets):
    """
    Extract the negotiated TLS version and cipher suite.

    IMPORTANT:
    The cipher suite must preferably come from ServerHello
    (TLS handshake type 2), because ClientHello can contain
    many offered cipher suites.

    For TLS 1.2 and earlier, ServerHello selects exactly one
    cipher suite.

    For TLS 1.3, ServerHello also contains the selected cipher.
    """

    # ---------------------------------------------------------
    # First: locate ServerHello-selected cipher/version.
    # ---------------------------------------------------------

    server_hello_packets = [
        packet
        for packet in packets
        if packet.get("tls.handshake.type") == "2"
    ]

    selected_cipher = ""

    for packet in server_hello_packets:
        cipher = packet.get("tls.handshake.ciphersuite")

        if cipher:
            selected_cipher = cipher
            break

    # ---------------------------------------------------------
    # Determine version.
    # Prefer ServerHello version if available.
    # ---------------------------------------------------------

    raw_version = ""

    for packet in server_hello_packets:
        version = packet.get("tls.handshake.version")

        if version:
            raw_version = version
            break

    # ---------------------------------------------------------
    # Fallback for captures where ServerHello wasn't exposed
    # as expected by tshark.
    # ---------------------------------------------------------

    if not raw_version:
        versions = [
            packet.get("tls.handshake.version")
            for packet in packets
            if packet.get("tls.handshake.version")
        ]

        if versions:
            raw_version = versions[0]

    if not selected_cipher:
        ciphers = [
            packet.get("tls.handshake.ciphersuite")
            for packet in packets
            if packet.get("tls.handshake.ciphersuite")
        ]

        if ciphers:
            selected_cipher = ciphers[0]

    if not raw_version and not selected_cipher:
        return None

    resolved_version = _resolve_tls_version(
        raw_version,
        selected_cipher,
    )

    return {
        "version": resolved_version,
        "cipher_suite": selected_cipher or "UNKNOWN",
    }


def build_sessions(packets):
    """
    Build one normalized session per TCP stream.
    """

    streams = defaultdict(list)

    for packet in packets:
        stream_id = packet.get("tcp.stream")

        if stream_id:
            streams[stream_id].append(packet)

    sessions = []

    for stream_id, pkts in streams.items():

        src_ip = _first_nonempty(
            pkts,
            "ip.src",
        )

        dst_ip = _first_nonempty(
            pkts,
            "ip.dst",
        )

        src_port = _first_nonempty(
            pkts,
            "tcp.srcport",
        )

        dst_port = _first_nonempty(
            pkts,
            "tcp.dstport",
        )

        port_guess = (
            PORT_HINTS.get(int(dst_port))
            if dst_port.isdigit()
            else None
        )

        protocol = _confirm_protocol(
            pkts,
            port_guess,
        )

        has_tls = any(
            packet.get("tls.handshake.type")
            for packet in pkts
        )

        # Ignore unrelated TCP streams.
        if protocol == "UNKNOWN" and not has_tls:
            continue

        tls = normalize_tls(
            _tls_summary(pkts)
        )

        sessions.append(
            {
                "session_id": int(stream_id),

                "src_ip": src_ip,
                "src_port": (
                    int(src_port)
                    if src_port.isdigit()
                    else None
                ),

                "dst_ip": dst_ip,
                "dst_port": (
                    int(dst_port)
                    if dst_port.isdigit()
                    else None
                ),

                "protocol": protocol,

                "starttls": _detect_starttls(
                    pkts,
                    protocol,
                    has_tls,
                ),

                "tls": tls,
            }
        )

    return sessions