from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import subprocess
import uuid
import json

router = APIRouter(tags=["XSS Scan"])


class XSSRequest(BaseModel):
    url: str
    blind_xss_callback: str | None = None   # e.g. https://your.interact.sh/xxxx
    level: int = 1                           # 1 = normal, 2 = deep (slower)


@router.post("/xssscan")
def xss_scan(req: XSSRequest):
    scan_id = str(uuid.uuid4())

    cmd = [
        "dalfox", "url", req.url,
        "--silence",
        "--no-spinner",
        "--format", "json",
    ]

    if req.blind_xss_callback:
        cmd.extend(["--blind", req.blind_xss_callback])

    if req.level == 2:
        cmd.extend(["--deep-domxss"])

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
    except FileNotFoundError:
        raise HTTPException(
            status_code=503,
            detail="dalfox binary not found in PATH — ensure it is in tools/dalfox/",
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="XSS scan timed out after 180 s")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    # Try to parse JSON output from dalfox
    parsed_findings = []
    for line in result.stdout.splitlines():
        try:
            parsed_findings.append(json.loads(line))
        except Exception:
            pass

    return {
        "tool": "dalfox",
        "scan_id": scan_id,
        "target": req.url,
        "findings": parsed_findings if parsed_findings else None,
        "raw_stdout": result.stdout if not parsed_findings else None,
        "stderr": result.stderr,
        "exit_code": result.returncode,
        "vulnerable": result.returncode == 1 or bool(parsed_findings),
    }
