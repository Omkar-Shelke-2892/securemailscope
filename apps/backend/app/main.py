from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import analysis
from app.reports import reports

app = FastAPI(title="SecureMailScope API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://securemailscope-1-thyx.onrender.com",
                   "http://localhost:3001"],  # fine for a hackathon prototype; tighten if you have time
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

app.include_router(analysis.router, prefix="/api")
app.include_router(reports.router, prefix="/api")

@app.get("/health")
async def health():
    return {"status": "ok"}