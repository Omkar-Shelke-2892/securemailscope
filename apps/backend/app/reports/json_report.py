"""
json_report.py — trivial JSON report.

The stored AnalysisResult already matches the locked API contract exactly,
so the JSON report is just that object returned as-is. No transformation
needed — this is intentionally the simplest of the three formats.
"""

from app.core.models import AnalysisResult


def generate_json_report(result: AnalysisResult) -> dict:
    return result.model_dump()