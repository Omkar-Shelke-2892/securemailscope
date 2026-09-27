"""
reports.py — GET /api/report/{analysis_id}?format=json|html|pdf

Pulls the stored AnalysisResult from the same in-memory store used by
/api/analyze. No re-analysis happens here — reports are generated from
whatever was already computed and stored for that analysis_id.
"""

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse, Response

from app.api.analysis import _RESULTS
from app.reports.json_report import generate_json_report
from app.reports.html_report import generate_html_report
from app.reports.pdf_report import generate_pdf_report

router = APIRouter()


@router.get("/report/{analysis_id}")
async def get_report(analysis_id: str, format: str = "json"):
    result = _RESULTS.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")

    fmt = format.lower()

    if fmt == "json":
        return JSONResponse(content=generate_json_report(result))

    if fmt == "html":
        return HTMLResponse(content=generate_html_report(result))

    if fmt == "pdf":
        pdf_bytes = generate_pdf_report(result)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="securemailscope_{analysis_id}.pdf"'
            },
        )

    raise HTTPException(
        status_code=400,
        detail="format must be one of: json, html, pdf",
    )