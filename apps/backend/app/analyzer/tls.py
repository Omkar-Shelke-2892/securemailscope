"""
Normalizes raw TLS handshake fields into human-readable, correct values.

IMPORTANT GOTCHA: TLS 1.3's ClientHello/ServerHello report the legacy
version field as 0x0303 ("TLS 1.2") for backward compatibility. The real
negotiated version for TLS 1.3 is only reliably identifiable in this
field-extraction approach by checking the cipher suite - TLS 1.3 defines
its own dedicated cipher suite range (0x1301-0x1305) that no earlier
version uses. Always check cipher suite before trusting the raw version
field.
"""

TLS_VERSION_MAP = {
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",   # NOTE: ambiguous - see TLS13_CIPHER_SUITES override below
    "0x0304": "TLS 1.3",
}

# Cipher suites that exist ONLY in TLS 1.3. If a session negotiated one of
# these, the real version is TLS 1.3 regardless of what the legacy version
# field says.
TLS13_CIPHER_SUITES = {
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x1304": "TLS_AES_128_CCM_SHA256",
    "0x1305": "TLS_AES_128_CCM_8_SHA256",
}

# Common TLS 1.0-1.2 cipher suites worth naming for findings/UI.
# Not exhaustive - extend as you encounter more in real captures.
CIPHER_SUITE_NAMES = {
    **TLS13_CIPHER_SUITES,
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xc02b": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "0xc02c": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "0xc023": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "0xc024": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "0xc009": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "0xc00a": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "0xc013": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "0xc014": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "0xcca8": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xcca9": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "0x009c": "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "0x009d": "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "0x002f": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA",
    "0x000a": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x0004": "TLS_RSA_WITH_RC4_128_MD5",
    "0x0005": "TLS_RSA_WITH_RC4_128_SHA",
}

# Cipher suite name substrings that indicate NO forward secrecy
# (static RSA key exchange - if the server's private key leaks later,
# past traffic can be decrypted retroactively).
NON_FORWARD_SECRET_MARKERS = ["TLS_RSA_WITH"]

WEAK_CIPHER_MARKERS = ["RC4", "3DES", "DES", "NULL", "EXPORT", "MD5"]


def normalize_tls(tls_raw: dict | None) -> dict | None:
    """Takes the raw {'version': '0x0303', 'cipher_suite': '0x1302'} shape
    from sessions.py and returns a corrected, human-readable version."""
    if tls_raw is None:
        return None

    raw_version = tls_raw.get("version")
    raw_cipher = tls_raw.get("cipher_suite")

    cipher_name = CIPHER_SUITE_NAMES.get(raw_cipher, raw_cipher or "UNKNOWN")

    # The TLS 1.3 override - check this BEFORE trusting the version field.
    if raw_cipher in TLS13_CIPHER_SUITES:
        version_name = "TLS 1.3"
    else:
        version_name = TLS_VERSION_MAP.get(raw_version, raw_version or "UNKNOWN")

    forward_secrecy = not any(marker in cipher_name for marker in NON_FORWARD_SECRET_MARKERS)
    is_weak = any(marker in cipher_name for marker in WEAK_CIPHER_MARKERS)

    key_exchange = "UNKNOWN"
    if version_name == "TLS 1.3":
        key_exchange = "ECDHE/X25519 (TLS 1.3 default)"
    elif "ECDHE" in cipher_name:
        key_exchange = "ECDHE"
    elif "RSA_WITH" in cipher_name:
        key_exchange = "RSA (static)"

    return {
        "version": version_name,
        "cipher_suite": cipher_name,
        "key_exchange": key_exchange,
        "forward_secrecy": forward_secrecy,
        "is_weak_cipher": is_weak,
    }