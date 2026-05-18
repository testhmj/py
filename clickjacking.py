from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Clickjacking"])


class ClickjackRequest(BaseModel):
    url: str


@router.post("/clickjacking")
def clickjacking_check(req: ClickjackRequest):
    scan_id = str(uuid.uuid4())

    try:
        r = requests.get(req.url, timeout=10, verify=False, allow_redirects=True)
    except Exception as e:
        return {"scan_id": scan_id, "url": req.url, "error": str(e)}

    xfo = r.headers.get("X-Frame-Options", "")
    csp = r.headers.get("Content-Security-Policy", "")
    has_csp_frame = "frame-ancestors" in csp.lower()

    vulnerable = not xfo and not has_csp_frame

    return {
        "scan_id": scan_id,
        "url": req.url,
        "vulnerable": vulnerable,
        "severity": "Medium" if vulnerable else "None",
        "x_frame_options": xfo or "Not Set",
        "csp_frame_ancestors": has_csp_frame,
        "recommendation": (
            "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors' directive"
            if vulnerable else "Protected"
        ),
    }
