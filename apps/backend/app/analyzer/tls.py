"""
Normalizes raw TLS handshake fields into human-readable values.

Important TLS 1.3 detail:
TLS 1.3 ClientHello/ServerHello uses the legacy version field
0x0303 (TLS 1.2) for compatibility. Therefore TLS 1.3 must be
identified using its dedicated cipher-suite range when necessary.
"""

TLS_VERSION_MAP = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}


# TLS 1.3 cipher suites.
# These cipher suites are unique to TLS 1.3.
TLS13_CIPHER_SUITES = {
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x1304": "TLS_AES_128_CCM_SHA256",
    "0x1305": "TLS_AES_128_CCM_8_SHA256",
}


# Common TLS 1.0-1.2 cipher suites.
CIPHER_SUITE_NAMES = {
    **TLS13_CIPHER_SUITES,

    # ECDHE-RSA
    "0xc013": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "0xc014": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",

    # ECDHE-ECDSA
    "0xc009": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "0xc00a": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "0xc023": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "0xc024": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "0xc02b": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "0xc02c": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",

    # ChaCha20
    "0xcca8": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xcca9": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",

    # Static RSA
    "0x009c": "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "0x009d": "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "0x002f": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA",

    # Legacy weak ciphers
    "0x000a": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x0004": "TLS_RSA_WITH_RC4_128_MD5",
    "0x0005": "TLS_RSA_WITH_RC4_128_SHA",
}


# Static RSA key exchange provides no forward secrecy.
NON_FORWARD_SECRET_MARKERS = (
    "TLS_RSA_WITH",
)


# Cipher markers considered weak for the prototype's rule engine.
WEAK_CIPHER_MARKERS = (
    "RC4",
    "3DES",
    "DES",
    "NULL",
    "EXPORT",
    "MD5",
)


def normalize_tls(tls_raw: dict | None) -> dict | None:
    """
    Convert raw TLS fields into normalized, human-readable values.

    Expected input:

        {
            "version": "0x0303",
            "cipher_suite": "0xc014"
        }

    Returns:

        {
            "version": "TLS 1.2",
            "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "key_exchange": "ECDHE",
            "forward_secrecy": True,
            "is_weak_cipher": False
        }
    """

    if tls_raw is None:
        return None

    raw_version = tls_raw.get("version") or ""
    raw_cipher = tls_raw.get("cipher_suite") or ""

    cipher_name = CIPHER_SUITE_NAMES.get(
        raw_cipher,
        raw_cipher or "UNKNOWN",
    )

    # TLS 1.3 cipher suites override the legacy 0x0303 version.
    if raw_cipher in TLS13_CIPHER_SUITES:
        version_name = "TLS 1.3"
    else:
        version_name = TLS_VERSION_MAP.get(
            raw_version,
            raw_version or "UNKNOWN",
        )

    forward_secrecy = not any(
        marker in cipher_name
        for marker in NON_FORWARD_SECRET_MARKERS
    )

    is_weak = any(
        marker in cipher_name
        for marker in WEAK_CIPHER_MARKERS
    )

    if version_name == "TLS 1.3":
        key_exchange = "ECDHE/X25519 (TLS 1.3 default)"

    elif "ECDHE" in cipher_name:
        key_exchange = "ECDHE"

    elif "DHE" in cipher_name:
        key_exchange = "DHE"

    elif "RSA_WITH" in cipher_name:
        key_exchange = "RSA (static)"

    else:
        key_exchange = "UNKNOWN"

    return {
        "version": version_name,
        "cipher_suite": cipher_name,
        "key_exchange": key_exchange,
        "forward_secrecy": forward_secrecy,
        "is_weak_cipher": is_weak,
    }