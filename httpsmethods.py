from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["HTTP Methods"])

DANGEROUS_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}


class MethodsRequest(BaseModel):
    url: str


@router.post("/httpmethods")
def check_http_methods(req: MethodsRequest):
    scan_id = str(uuid.uuid4())

    try:
        r = requests.options(req.url, timeout=10, verify=False)
    except Exception as e:
        return {"scan_id": scan_id, "url": req.url, "error": str(e)}

    allow_header = r.headers.get("Allow", r.headers.get("Access-Control-Allow-Methods", ""))
    methods_list = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
    dangerous_found = [m for m in methods_list if m in DANGEROUS_METHODS]

    # Actively test TRACE (reflected XST attack vector)
    trace_status = "unknown"
    try:
        tr = requests.request("TRACE", req.url, timeout=8, verify=False)
        if tr.status_code < 400:
            trace_status = "enabled"
            if "TRACE" not in dangerous_found:
                dangerous_found.append("TRACE")
        else:
            trace_status = "disabled"
    except Exception:
        trace_status = "blocked"

    risk_notes = {
        "PUT": "File upload — can overwrite server files",
        "DELETE": "File deletion — destructive",
        "TRACE": "Cross-Site Tracing (XST) — can steal cookies",
        "CONNECT": "Proxy tunneling — can bypass firewalls",
    }

    return {
        "scan_id": scan_id,
        "url": req.url,
        "allowed_methods": methods_list,
        "dangerous_methods_found": dangerous_found,
        "risk_notes": {m: risk_notes[m] for m in dangerous_found if m in risk_notes},
        "trace_active_test": trace_status,
        "vulnerable": len(dangerous_found) > 0,
        "severity": "High" if dangerous_found else "None",
    }
