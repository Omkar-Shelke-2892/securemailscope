"""
Anomaly / ML engine for SecureMailScope.

This module operates independently from crypto_rules.py.

It supports:

1. Isolation Forest when enough sessions exist.
2. A deterministic heuristic fallback for small captures.

The actual method used is always returned explicitly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, date
from typing import Any, Optional

import numpy as np


try:
    from sklearn.ensemble import IsolationForest

    _SKLEARN_AVAILABLE = True

except ImportError:
    _SKLEARN_AVAILABLE = False


# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

MIN_SAMPLES_FOR_ML = 8

ANOMALY_THRESHOLD = 0.5


_WEIGHTS = {
    "weak_or_missing_tls_version": 2.0,
    "weak_or_missing_cipher": 2.0,
    "no_forward_secrecy": 1.0,
    "invalid_certificate": 3.0,
    "no_starttls": 2.0,
}

_MAX_HEURISTIC_WEIGHT = sum(
    _WEIGHTS.values()
)


_TLS_VERSION_ORDINAL = {
    "SSL 2.0": 0,
    "SSL 3.0": 0,
    "TLS 1.0": 1,
    "TLS 1.1": 2,
    "TLS 1.2": 3,
    "TLS 1.3": 4,
}


_WEAK_CIPHER_MARKERS = (
    "RC4",
    "DES",
    "EXPORT",
    "NULL",
    "MD5",
    "ANON",
)


_AEAD_CIPHER_MARKERS = (
    "GCM",
    "CHACHA20",
    "POLY1305",
    "CCM",
)


EMAIL_PROTOCOLS = {
    "SMTP",
    "IMAP",
    "POP3",
}


# ---------------------------------------------------------------------------
# Generic object helper
# ---------------------------------------------------------------------------

def _get(obj: Any, name: str, default=None):
    """
    Support both dictionaries and Pydantic/model objects.
    """

    if obj is None:
        return default

    if isinstance(obj, dict):
        return obj.get(name, default)

    return getattr(obj, name, default)


# ---------------------------------------------------------------------------
# Date helpers
# ---------------------------------------------------------------------------

def _parse_date(value: Any) -> Optional[date]:

    if value is None:
        return None

    if isinstance(value, datetime):
        return value.date()

    if isinstance(value, date):
        return value

    if isinstance(value, str):

        for fmt in (
            "%Y-%m-%d",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                return datetime.strptime(
                    value,
                    fmt,
                ).date()

            except ValueError:
                continue

        try:
            return datetime.fromisoformat(value).date()

        except ValueError:
            return None

    return None


# ---------------------------------------------------------------------------
# TLS helpers
# ---------------------------------------------------------------------------

def _tls_version_ordinal(
    version: Optional[str],
) -> int:

    if not version:
        return 0

    normalized = re.sub(
        r"[Vv]",
        " ",
        version,
    ).strip()

    for key, value in _TLS_VERSION_ORDINAL.items():

        if (
            key in version
            or key.replace(" ", "")
            in version.replace(" ", "")
        ):
            return value

    return _TLS_VERSION_ORDINAL.get(
        normalized,
        0,
    )


def _cipher_category(
    cipher_suite: Optional[str],
) -> int:
    """
    0 = weak / missing
    1 = acceptable but non-AEAD
    2 = strong AEAD
    """

    if not cipher_suite:
        return 0

    upper = cipher_suite.upper()

    if any(
        marker in upper
        for marker in _WEAK_CIPHER_MARKERS
    ):
        return 0

    if any(
        marker in upper
        for marker in _AEAD_CIPHER_MARKERS
    ):
        return 2

    return 1


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

@dataclass
class SessionFeatures:

    session_id: Any

    tls_version_ordinal: int

    cipher_category: int

    forward_secrecy: bool

    cert_valid: bool

    cert_age_days: int

    starttls_success: bool

    red_flags: dict = field(
        default_factory=dict
    )

    def as_vector(self) -> list:

        return [
            self.tls_version_ordinal,
            self.cipher_category,
            int(self.forward_secrecy),
            int(self.cert_valid),
            self.cert_age_days,
            int(self.starttls_success),
        ]


def extract_features(
    session: Any,
    today: Optional[date] = None,
) -> SessionFeatures:

    today = today or date.today()

    session_id = _get(
        session,
        "session_id",
    )

    protocol = (
        _get(session, "protocol", "")
        or ""
    ).upper()

    is_email_protocol = (
        protocol in EMAIL_PROTOCOLS
    )

    starttls_success = bool(
        _get(
            session,
            "starttls",
            False,
        )
    )

    tls_info = _get(
        session,
        "tls",
    )

    tls_version = _get(
        tls_info,
        "version",
    )

    cipher_suite = _get(
        tls_info,
        "cipher_suite",
    )

    forward_secrecy = bool(
        _get(
            tls_info,
            "forward_secrecy",
            False,
        )
    )

    cert_info = _get(
        session,
        "certificate",
    )

    valid_to = _parse_date(
        _get(
            cert_info,
            "valid_to",
        )
    )

    valid_from = _parse_date(
        _get(
            cert_info,
            "valid_from",
        )
    )

    cert_present = (
        cert_info is not None
    )

    # A certificate is valid only when:
    #
    # valid_from <= today <= valid_to
    #
    cert_valid = bool(
        cert_present
        and valid_from is not None
        and valid_to is not None
        and valid_from <= today <= valid_to
    )

    cert_age_days = (
        (today - valid_from).days
        if valid_from
        else 0
    )

    tls_version_ordinal = (
        _tls_version_ordinal(
            tls_version
        )
    )

    cipher_category = (
        _cipher_category(
            cipher_suite
        )
    )

    # ---------------------------------------------------------
    # IMPORTANT:
    #
    # no_starttls only applies to SMTP/IMAP/POP3.
    #
    # A generic TLS session such as Scenario 2 or Scenario 3
    # does NOT need STARTTLS.
    # ---------------------------------------------------------

    no_starttls = (
        is_email_protocol
        and tls_info is None
        and not starttls_success
    )

    # ---------------------------------------------------------
    # Forward secrecy only makes sense when TLS exists.
    #
    # Plaintext SMTP does not "lack forward secrecy"; rather,
    # it has no TLS key exchange at all.
    # ---------------------------------------------------------

    no_forward_secrecy = (
        tls_info is not None
        and not forward_secrecy
    )

    red_flags = {
        "weak_or_missing_tls_version": (
            tls_version_ordinal <= 1
        ),

        "weak_or_missing_cipher": (
            cipher_category == 0
        ),

        "no_forward_secrecy": (
            no_forward_secrecy
        ),

        "invalid_certificate": (
            cert_present
            and not cert_valid
        ),

        "no_starttls": (
            no_starttls
        ),
    }

    return SessionFeatures(
        session_id=session_id,

        tls_version_ordinal=(
            tls_version_ordinal
        ),

        cipher_category=(
            cipher_category
        ),

        forward_secrecy=(
            forward_secrecy
        ),

        cert_valid=(
            cert_valid
        ),

        cert_age_days=(
            cert_age_days
        ),

        starttls_success=(
            starttls_success
        ),

        red_flags=red_flags,
    )


# ---------------------------------------------------------------------------
# Heuristic scoring
# ---------------------------------------------------------------------------

def _heuristic_score(
    features: SessionFeatures,
) -> float:

    weighted = sum(
        _WEIGHTS[flag]
        for flag, fired
        in features.red_flags.items()
        if fired
    )

    return round(
        min(
            weighted / _MAX_HEURISTIC_WEIGHT,
            1.0,
        ),
        3,
    )


def _heuristic_scores(
    feature_list: list[SessionFeatures],
) -> list[float]:

    return [
        _heuristic_score(features)
        for features in feature_list
    ]


# ---------------------------------------------------------------------------
# Isolation Forest
# ---------------------------------------------------------------------------

def _isolation_forest_scores(
    feature_list: list[SessionFeatures],
) -> Optional[list[float]]:

    if not _SKLEARN_AVAILABLE:
        return None

    X = np.array(
        [
            features.as_vector()
            for features in feature_list
        ],
        dtype=float,
    )

    model = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=42,
    )

    model.fit(X)

    labels = model.predict(X)

    raw = -model.score_samples(X)

    n = len(feature_list)

    n_flagged = int(
        np.sum(labels == -1)
    )

    # Degenerate output.
    if n_flagged == 0 or n_flagged == n:
        return None

    if np.std(raw) < 1e-6:
        return None

    lo = raw.min()
    hi = raw.max()

    if hi - lo < 1e-9:
        return None

    normalized = (
        (raw - lo)
        / (hi - lo)
    )

    return [
        round(
            float(score),
            3,
        )
        for score in normalized
    ]


# ---------------------------------------------------------------------------
# Human-readable reasons
# ---------------------------------------------------------------------------

_REASON_TEXT = {

    "weak_or_missing_tls_version":
        "deprecated or missing TLS version",

    "weak_or_missing_cipher":
        "weak or no cipher suite",

    "no_forward_secrecy":
        "no forward secrecy",

    "invalid_certificate":
        "invalid or expired certificate",

    "no_starttls":
        "STARTTLS not successfully established",
}


def _build_reason(
    features: SessionFeatures,
) -> str:

    fired = [
        label
        for flag, label
        in _REASON_TEXT.items()
        if features.red_flags.get(flag)
    ]

    if not fired:
        return (
            "Statistical outlier relative to "
            "other sessions in this capture"
        )

    return ", ".join(fired)


# ---------------------------------------------------------------------------
# Result object
# ---------------------------------------------------------------------------

@dataclass
class AnomalyDetectionResult:

    method: str

    fallback_reason: Optional[str]

    scores_by_session_id: dict

    anomalies: list


# ---------------------------------------------------------------------------
# Detector wrapper
# ---------------------------------------------------------------------------

class AnomalyDetector:

    def __init__(
        self,
        use_ml: bool = True,
        min_samples_for_ml: int = MIN_SAMPLES_FOR_ML,
    ):

        self.use_ml = use_ml

        self.min_samples_for_ml = (
            min_samples_for_ml
        )

    def predict(
        self,
        sessions: list,
    ) -> AnomalyDetectionResult:

        return run_anomaly_detection(
            sessions,
            use_ml=self.use_ml,
            min_samples_for_ml=(
                self.min_samples_for_ml
            ),
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_anomaly_detection(
    sessions: list,
    use_ml: bool = True,
    min_samples_for_ml: int = MIN_SAMPLES_FOR_ML,
) -> AnomalyDetectionResult:

    if not sessions:

        return AnomalyDetectionResult(
            method="heuristic",
            fallback_reason=(
                "No sessions to analyze"
            ),
            scores_by_session_id={},
            anomalies=[],
        )

    feature_list = [
        extract_features(session)
        for session in sessions
    ]

    method = "heuristic"

    fallback_reason = None

    scores: Optional[list[float]] = None

    # ---------------------------------------------------------
    # Try Isolation Forest only when enough sessions exist.
    # ---------------------------------------------------------

    if (
        use_ml
        and len(sessions) >= min_samples_for_ml
    ):

        if not _SKLEARN_AVAILABLE:

            fallback_reason = (
                "scikit-learn not installed"
            )

        else:

            scores = (
                _isolation_forest_scores(
                    feature_list
                )
            )

            if scores is None:

                fallback_reason = (
                    "Isolation Forest output "
                    "failed sanity check "
                    "(degenerate result)"
                )

            else:

                method = "isolation_forest"

    else:

        fallback_reason = (
            f"Only {len(sessions)} session(s); "
            f"need >= {min_samples_for_ml} "
            "for Isolation Forest"
        )

    # ---------------------------------------------------------
    # Always have deterministic fallback.
    # ---------------------------------------------------------

    if scores is None:

        scores = _heuristic_scores(
            feature_list
        )

    scores_by_session_id = {
        features.session_id: score
        for features, score
        in zip(
            feature_list,
            scores,
        )
    }

    anomalies = [
        {
            "session_id": features.session_id,
            "score": score,
            "reason": _build_reason(
                features
            ),
        }

        for features, score
        in zip(
            feature_list,
            scores,
        )

        if score >= ANOMALY_THRESHOLD
    ]

    anomalies.sort(
        key=lambda item: item["score"],
        reverse=True,
    )

    return AnomalyDetectionResult(
        method=method,
        fallback_reason=fallback_reason,
        scores_by_session_id=(
            scores_by_session_id
        ),
        anomalies=anomalies,
    )