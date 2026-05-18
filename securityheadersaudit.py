from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Security Headers Audit"])

REQUIRED_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "High", "score_penalty": 20,
        "description": "Enforces HTTPS — missing allows SSL stripping",
        "recommended": "max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "severity": "High", "score_penalty": 20,
        "description": "Mitigates XSS and data injection",
        "recommended": "default-src 'self'; script-src 'self'",
    },
    "X-Content-Type-Options": {
        "severity": "Medium", "score_penalty": 10,
        "description": "Prevents MIME-type sniffing attacks",
        "recommended": "nosniff",
    },
    "X-Frame-Options": {
        "severity": "Medium", "score_penalty": 10,
        "description": "Prevents clickjacking",
        "recommended": "DENY",
    },
    "Referrer-Policy": {
        "severity": "Low", "score_penalty": 5,
        "description": "Controls referrer data leakage",
        "recommended": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "Low", "score_penalty": 5,
        "description": "Restricts browser feature access",
        "recommended": "geolocation=(), microphone=(), camera=()",
    },
    "X-XSS-Protection": {
        "severity": "Low", "score_penalty": 5,
        "description": "Legacy XSS filter header",
        "recommended": "1; mode=block",
    },
}

INFO_LEAKING_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version",
                        "X-AspNetMvc-Version", "X-Generator"]


class SecurityHeadersRequest(BaseModel):
    url: str


@router.post("/securityheadersaudit")
def security_headers_audit(req: SecurityHeadersRequest):
    scan_id = str(uuid.uuid4())

    try:
        r = requests.get(req.url, timeout=10, verify=False, allow_redirects=True)
    except Exception as e:
        return {"scan_id": scan_id, "url": req.url, "error": str(e)}

    score = 100
    missing = []
    present = []
    info_leak = []

    for header, meta in REQUIRED_HEADERS.items():
        val = r.headers.get(header, "")
        if not val:
            score -= meta["score_penalty"]
            missing.append({
                "header": header,
                "severity": meta["severity"],
                "description": meta["description"],
                "recommended_value": meta["recommended"],
            })
        else:
            present.append({"header": header, "value": val})

    for header in INFO_LEAKING_HEADERS:
        val = r.headers.get(header, "")
        if val:
            info_leak.append({"header": header, "value": val,
                              "risk": "Reveals server stack — aids attacker fingerprinting"})

    score = max(0, score)
    grade = "A+" if score == 100 else "A" if score >= 90 else "B" if score >= 75 \
        else "C" if score >= 60 else "D" if score >= 40 else "F"

    return {
        "scan_id": scan_id,
        "url": req.url,
        "score": score,
        "grade": grade,
        "missing_headers": missing,
        "present_headers": present,
        "info_leaking_headers": info_leak,
        "response_headers": dict(r.headers),
    }
