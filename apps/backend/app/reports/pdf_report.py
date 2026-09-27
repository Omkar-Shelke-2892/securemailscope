"""
pdf_report.py — PDF export, built from the same HTML template used for
the HTML report. One source of truth for report layout — no separate
PDF-specific template to drift out of sync.
"""

from weasyprint import HTML

from app.core.models import AnalysisResult
from app.reports.html_report import generate_html_report


def generate_pdf_report(result: AnalysisResult) -> bytes:
    html_content = generate_html_report(result)
    return HTML(string=html_content).write_pdf()