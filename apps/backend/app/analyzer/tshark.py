"""
Wraps tshark for field extraction. We use -T fields (fast, flat CSV-like output)
for the bulk of the data, and fall back to -T json only for the nested TLS
certificate structure, which doesn't flatten well into fields.
"""

import csv
import io
import json
import subprocess
from typing import List, Dict, Any

# Fields we pull in one pass. Keep this list tight - every extra -e field
# costs parse time on large captures.
FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
    "tcp.len",
    "tls.handshake.type",       # 1=ClientHello, 2=ServerHello, 11=Certificate
    "tls.handshake.version",
    "tls.handshake.ciphersuite",
    "tls.record.version",
    "smtp.req.command",
    "smtp.response.code",
    "imap.request",
    "imap.response",
]


def run_field_extraction(pcap_path: str) -> List[Dict[str, Any]]:
    """Runs tshark -T fields and returns one dict per packet."""
    cmd = ["tshark", "-r", pcap_path, "-T", "fields"]
    for f in FIELDS:
        cmd += ["-e", f]
    cmd += ["-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed: {result.stderr.strip()}")

    reader = csv.DictReader(io.StringIO(result.stdout))
    packets = list(reader)
    return packets


def run_tls_certificate_extraction(pcap_path: str) -> List[Dict[str, Any]]:
    """
    Certificates are nested structures, so -T fields doesn't extract them
    cleanly. Use -T json filtered to Certificate handshake messages instead.
    Only call this on streams you already know carry a TLS handshake -
    it's slower than field extraction.
    """
    cmd = [
        "tshark", "-r", pcap_path,
        "-Y", "tls.handshake.type == 11",  # Certificate message only
        "-T", "json",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"tshark cert extraction failed: {result.stderr.strip()}")

    if not result.stdout.strip():
        return []

    return json.loads(result.stdout)


def sanity_check_tshark() -> str:
    """Call this once at startup / in a debug endpoint to confirm tshark works
    inside the container before trusting any real analysis output."""
    result = subprocess.run(["tshark", "--version"], capture_output=True, text=True, timeout=10)
    if result.returncode != 0:
        raise RuntimeError("tshark is not runnable inside this container")
    return result.stdout.splitlines()[0]