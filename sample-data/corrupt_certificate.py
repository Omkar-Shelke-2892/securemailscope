"""
corrupt_certificate.py — takes an existing pcap containing a TLS Certificate
handshake message and corrupts the certificate bytes in place, so tshark
still extracts *something* for tls.handshake.certificate, but
cryptography.x509.load_der_x509_certificate() fails on it.

This exercises the parse_error path in certificates.py end-to-end:
tshark extraction succeeds -> DER parsing fails -> session["certificate"]
becomes {"parse_error": ...} -> shows up in the "invalid" bucket.

Usage:
    pip install scapy
    python corrupt_certificate.py scenario1_clean.pcap corrupted_cert.pcap
"""

import sys
from scapy.all import rdpcap, wrpcap, Raw

# TLS handshake type 11 = Certificate. We look for this byte inside the
# TLS record's handshake header to find the right packet without needing
# a full TLS parser - good enough for locating the payload to corrupt.
CERTIFICATE_HANDSHAKE_TYPE = 0x0B


def find_certificate_packet_index(packets):
    for i, pkt in enumerate(packets):
        if not pkt.haslayer(Raw):
            continue
        payload = bytes(pkt[Raw].load)
        # TLS record header is 5 bytes: type(1) version(2) length(2).
        # Handshake header follows: type(1) length(3).
        if len(payload) < 10:
            continue
        record_type = payload[0]
        handshake_type = payload[5] if len(payload) > 5 else None
        if record_type == 0x16 and handshake_type == CERTIFICATE_HANDSHAKE_TYPE:
            return i
    return None


def corrupt_certificate_payload(payload: bytes) -> bytes:
    """Flip bytes well inside the DER structure (past the TLS record +
    handshake headers + certificate-list/length fields) so tshark's own
    length-based parsing still finds a tls.handshake.certificate field,
    but the DER content itself is garbage."""
    payload = bytearray(payload)
    corrupt_start = min(20, len(payload) - 1)
    corrupt_end = min(corrupt_start + 40, len(payload))
    for i in range(corrupt_start, corrupt_end):
        payload[i] = payload[i] ^ 0xFF  # flip every bit in this range
    return bytes(payload)


def main():
    if len(sys.argv) != 3:
        print("Usage: python corrupt_certificate.py <input.pcap> <output.pcap>")
        sys.exit(1)

    input_path, output_path = sys.argv[1], sys.argv[2]
    packets = rdpcap(input_path)

    idx = find_certificate_packet_index(packets)
    if idx is None:
        print("No TLS Certificate handshake packet found in this pcap - "
              "use a pcap from a scenario that actually presents a certificate "
              "(scenario 1, 2, or 3, not scenario 4).")
        sys.exit(1)

    pkt = packets[idx]
    original_payload = bytes(pkt[Raw].load)
    pkt[Raw].load = corrupt_certificate_payload(original_payload)

    # Clear checksums so scapy/tshark recompute rather than flag as invalid.
    if pkt.haslayer("IP"):
        del pkt["IP"].chksum
    if pkt.haslayer("TCP"):
        del pkt["TCP"].chksum

    wrpcap(output_path, packets)
    print(f"Corrupted certificate in packet #{idx}, wrote {output_path}")


if __name__ == "__main__":
    main()