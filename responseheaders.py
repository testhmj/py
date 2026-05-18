from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import subprocess
import uuid

router = APIRouter(tags=["Response Headers"])


class HeaderRequest(BaseModel):
    url: str


@router.post("/responseheaders")
def get_response_headers(req: HeaderRequest):
    scan_id = str(uuid.uuid4())

    cmd = [
        "curl",
        "-I",   # HEAD request — fetch headers only
        "-s",   # silent
        "-k",   # skip TLS verification
        req.url,
    ]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="curl timeout")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    return {
        "tool": "curl",
        "scan_id": scan_id,
        "url": req.url,
        "headers": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.returncode,
    }
