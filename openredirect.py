from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Open Redirect"])

REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "https:evil.com",
    "%2F%2Fevil.com",
    "https%3A%2F%2Fevil.com",
]

REDIRECT_PARAMS = [
    "url", "redirect", "redirect_url", "next", "return", "returnUrl",
    "return_url", "goto", "dest", "destination", "redir", "location", "to", "ref",
]


class RedirectRequest(BaseModel):
    url: str


@router.post("/openredirect")
def open_redirect_check(req: RedirectRequest):
    scan_id = str(uuid.uuid4())
    findings = []

    for param in REDIRECT_PARAMS:
        for payload in REDIRECT_PAYLOADS:
            test_url = f"{req.url}?{param}={payload}"
            try:
                r = requests.get(
                    test_url, timeout=8, verify=False, allow_redirects=False
                )
                if r.status_code in (301, 302, 303, 307, 308):
                    location = r.headers.get("Location", "")
                    if "evil.com" in location or location.startswith("//"):
                        findings.append({
                            "parameter": param,
                            "payload": payload,
                            "redirect_location": location,
                            "status_code": r.status_code,
                            "severity": "High",
                        })
            except Exception:
                pass

    return {
        "scan_id": scan_id,
        "url": req.url,
        "vulnerable": len(findings) > 0,
        "finding_count": len(findings),
        "findings": findings,
    }
