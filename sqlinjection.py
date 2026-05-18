from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import subprocess
import uuid

router = APIRouter(tags=["SQL Injection"])


class SQLiRequest(BaseModel):
    url: str


@router.post("/sqlinjection")
def sqlmap_scan(req: SQLiRequest):
    scan_id = str(uuid.uuid4())

    cmd = [
        "python3",
        "/opt/sqlmap/sqlmap.py",
        "-u", req.url,
        "--batch",
        "--level", "1",
        "--risk", "1",
    ]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="sqlmap timeout")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"sqlmap execution failed: {str(e)}")

    return {
        "tool": "sqlmap",
        "scan_id": scan_id,
        "target": req.url,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.returncode,
    }
