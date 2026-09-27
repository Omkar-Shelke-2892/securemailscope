"""
generate_large_pcap.py — builds one large, multi-session pcap for
performance testing by replaying your existing scenario pcaps N times,
rewriting the source port on each repetition so tshark sees each copy
as a distinct tcp.stream (rather than retransmissions of the same one).

NOTE: this breaks TCP checksums, so the result is not a "valid" capture
you could replay onto a real network - it's only meant to be *parsed*.
That's fine here: none of your field-extraction or cert-extraction code
validates checksums, it only reads header fields.

Usage:
    pip install scapy
    python generate_large_pcap.py
"""

from scapy.all import rdpcap, wrpcap, TCP

INPUT_FILES = [
    "scenario1_clean.pcap",
    "scenario2_tls10.pcap",
    "scenario3_expired_cert.pcap",
    "scenario4_plaintext_smtp.pcap",
]

OUTPUT_FILE = "large_test.pcap"

# Tune this until the resulting file/packet count is "large enough" for
# your test - start here, then 5x it if tshark barely notices.
REPETITIONS = 300

# Arbitrary prime-ish increment so ports don't collide across repetitions.
PORT_STEP = 137


def build_large_pcap():
    all_packets = []
    port_offset = 0

    for rep in range(REPETITIONS):
        for path in INPUT_FILES:
            packets = rdpcap(path)
            for pkt in packets:
                pkt = pkt.copy()
                if pkt.haslayer(TCP):
                    pkt[TCP].sport = ((pkt[TCP].sport + port_offset) % 60000) + 1024
                all_packets.append(pkt)
            port_offset += PORT_STEP

    wrpcap(OUTPUT_FILE, all_packets)
    print(f"Wrote {len(all_packets)} packets to {OUTPUT_FILE}")


if __name__ == "__main__":
    build_large_pcap()