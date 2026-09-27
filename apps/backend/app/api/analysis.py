import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, UploadFile, File, HTTPException

from app.core.models import AnalysisResult
from app.analyzer.mock import get_mock_analysis

router = APIRouter()

UPLOAD_DIR = Path("/app/uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

# In-memory store: analysis_id -> AnalysisResult
# Fine for a 1.5-day prototype. Do not build a real DB for this.
_RESULTS: dict[str, AnalysisResult] = {}


@router.post("/analyze", response_model=AnalysisResult)
async def analyze_pcap(file: UploadFile = File(...)):
    if not file.filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="File must be a .pcap or .pcapng file")

    analysis_id = str(uuid.uuid4())[:8]
    saved_path = UPLOAD_DIR / f"{analysis_id}_{file.filename}"

    with saved_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    # ---- REPLACE THIS BLOCK as each pipeline stage becomes real ----
    # Step 1 (now):        return mock data regardless of file content
    # Step 2 (Hour 4-8):   run tshark, return real session list, keep mock findings/risk
    # Step 3 (Hour 12-16): swap in real rule engine + risk scoring
    # Step 4 (Hour 16-18): swap in real anomaly detector
    result = get_mock_analysis(analysis_id=analysis_id)
    # ------------------------------------------------------------------

    _RESULTS[analysis_id] = result
    return result


@router.get("/analysis/{analysis_id}", response_model=AnalysisResult)
async def get_analysis(analysis_id: str):
    result = _RESULTS.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return result