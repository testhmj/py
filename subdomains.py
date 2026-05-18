from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import subprocess
import uuid

router = APIRouter(tags=["Subdomain Enumeration"])


class SubdomainRequest(BaseModel):
    domain: str


@router.post("/subdomains")
def subfinder_scan(req: SubdomainRequest):
    scan_id = str(uuid.uuid4())

    cmd = [
        "subfinder",
        "-d", req.domain,
        "-silent",
    ]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="subfinder timeout")

    return {
        "tool": "subfinder",
        "scan_id": scan_id,
        "domain": req.domain,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.returncode,
    }
