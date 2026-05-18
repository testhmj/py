from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import subprocess
import threading
import uuid

router = APIRouter()

# In-memory job store
SCAN_LOGS: dict[str, list] = {}
SCAN_STATUS: dict[str, str] = {}


class SubdomainRequest(BaseModel):
    domain: str


# ── Start async scan ──────────────────────────────────────────────────────────

@router.post("/subdomains/async")
def start_subdomain_scan(req: SubdomainRequest):
    job_id = str(uuid.uuid4())
    SCAN_LOGS[job_id] = []
    SCAN_STATUS[job_id] = "running"

    def run_scan():
        try:
            proc = subprocess.Popen(
                ["subfinder", "-d", req.domain, "-silent"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            for line in proc.stdout:
                SCAN_LOGS[job_id].append(line.strip())

            SCAN_STATUS[job_id] = "completed"
            SCAN_LOGS[job_id].append("✅ Subdomain enumeration completed")
        except Exception as e:
            SCAN_LOGS[job_id].append(f"❌ Error: {str(e)}")
            SCAN_STATUS[job_id] = "failed"

    threading.Thread(target=run_scan, daemon=True).start()

    return {"job_id": job_id, "status": "started"}


# ── Poll for live logs ────────────────────────────────────────────────────────

@router.get("/subdomains/logs/{job_id}")
def fetch_subdomain_logs(job_id: str):
    if job_id not in SCAN_LOGS:
        raise HTTPException(status_code=404, detail="Invalid job_id")

    return {
        "job_id": job_id,
        "status": SCAN_STATUS.get(job_id, "unknown"),
        "logs": SCAN_LOGS[job_id],
    }
