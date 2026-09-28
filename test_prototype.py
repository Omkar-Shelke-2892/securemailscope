#!/usr/bin/env python3
"""
Automated regression test for SecureMailScope.

Run this any time you change backend code. It hits your LIVE running API
(so `docker compose up` must already be running) and checks the response
against ground truth you already established by hand for each scenario.

Usage:
    python3 test_prototype.py
    python3 test_prototype.py --base-url http://localhost:8000 --sample-dir ../sample-data

This does NOT replace manual UI testing - it only proves the backend
pipeline is still correct after your latest change. Run it before every
commit to `dev`.
"""

import argparse
import sys
from pathlib import Path

import requests

# ---- Ground truth, established by hand-checking real tshark output ----
# Update this table if you add scenarios or the rules change on purpose.
TEST_CASES = [
    {
        "file": "scenario1_clean.pcap",
        "description": "Clean STARTTLS + TLS 1.3 + valid cert",
        "expect_findings": set(),              # zero findings - proves no false positives
        "expect_risk_level_in": {"LOW"},
        "expect_tls_version": "TLS 1.3",
    },
    {
        "file": "scenario2_tls10.pcap",
        "description": "Weak TLS 1.0 + self-signed cert",
        "expect_findings": {"TLS-101", "CERT-103"},
        "expect_risk_level_in": {"HIGH", "CRITICAL"},
        "expect_tls_version": "TLS 1.0",
    },
    {
        "file": "scenario3_expired_cert.pcap",
        "description": "Expired + self-signed certificate",
        "expect_findings": {"CERT-101", "CERT-103"},
        "expect_risk_level_in": {"CRITICAL"},
        "expect_tls_version": None,  # not asserting version for this one
    },
    {
        "file": "scenario4_plaintext_smtp.pcap",
        "description": "Plaintext SMTP, no STARTTLS at all",
        "expect_findings": {"PROTO-101"},
        "expect_risk_level_in": {"MEDIUM"},
        "expect_tls_version": None,
    },
]


def run_case(base_url: str, sample_dir: Path, case: dict) -> tuple[bool, str]:
    pcap_path = sample_dir / case["file"]
    if not pcap_path.exists():
        return False, f"pcap not found: {pcap_path}"

    with pcap_path.open("rb") as f:
        resp = requests.post(f"{base_url}/api/analyze", files={"file": f}, timeout=60)

    if resp.status_code != 200:
        return False, f"HTTP {resp.status_code}: {resp.text[:300]}"

    data = resp.json()

    if data.get("status") != "success":
        return False, f"status was '{data.get('status')}', warnings: {data.get('warnings')}"

    if not data.get("sessions"):
        return False, "no sessions returned"

    actual_finding_ids = {f["id"] for f in data.get("findings", [])}
    if actual_finding_ids != case["expect_findings"]:
        return False, (f"findings mismatch - expected {case['expect_findings']}, "
                        f"got {actual_finding_ids}")

    actual_risk = data["sessions"][0].get("risk_level")
    if actual_risk not in case["expect_risk_level_in"]:
        return False, f"risk_level was '{actual_risk}', expected one of {case['expect_risk_level_in']}"

    if case["expect_tls_version"]:
        tls = data["sessions"][0].get("tls")
        actual_version = tls.get("version") if tls else None
        if actual_version != case["expect_tls_version"]:
            return False, f"tls version was '{actual_version}', expected '{case['expect_tls_version']}'"

    return True, "OK"


def test_malformed_upload(base_url: str) -> tuple[bool, str]:
    """A non-pcap file should be rejected cleanly, not crash the server."""
    fake_file = ("not_a_pcap.pcap", b"this is definitely not a pcap file", "application/octet-stream")
    resp = requests.post(f"{base_url}/api/analyze", files={"file": fake_file}, timeout=30)
    if resp.status_code == 200 and resp.json().get("status") == "error":
        return True, "handled gracefully with status=error"
    if resp.status_code >= 500:
        return False, f"backend crashed with HTTP {resp.status_code} instead of a clean error response"
    return True, f"HTTP {resp.status_code} (acceptable if it's a 4xx validation error)"


def test_health(base_url: str) -> tuple[bool, str]:
    resp = requests.get(f"{base_url}/health", timeout=10)
    return resp.status_code == 200, f"HTTP {resp.status_code}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--sample-dir", default="sample-data")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    sample_dir = Path(args.sample_dir)

    results = []

    ok, msg = test_health(base_url)
    results.append(("health check", ok, msg))

    for case in TEST_CASES:
        ok, msg = run_case(base_url, sample_dir, case)
        results.append((case["description"], ok, msg))

    ok, msg = test_malformed_upload(base_url)
    results.append(("malformed upload handling", ok, msg))

    print("\n" + "=" * 70)
    passed = 0
    for name, ok, msg in results:
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}")
        if not ok:
            print(f"       -> {msg}")
        else:
            passed += 1
    print("=" * 70)
    print(f"{passed}/{len(results)} checks passed\n")

    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()