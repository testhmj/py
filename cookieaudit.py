from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Cookie Audit"])


class CookieRequest(BaseModel):
    url: str


def parse_set_cookie(raw: str) -> dict:
    """Parse a single Set-Cookie header value into flags."""
    parts = [p.strip() for p in raw.split(";")]
    name_val = parts[0].split("=", 1)
    name = name_val[0].strip()
    flags = {p.lower().split("=")[0]: p.split("=", 1)[-1] if "=" in p else True
             for p in parts[1:]}
    return {
        "name": name,
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": flags.get("samesite", "Not Set"),
    }


@router.post("/cookieaudit")
def cookie_audit(req: CookieRequest):
    scan_id = str(uuid.uuid4())

    try:
        r = requests.get(req.url, timeout=10, verify=False, allow_redirects=True)
    except Exception as e:
        return {"scan_id": scan_id, "url": req.url, "error": str(e)}

    set_cookie_headers = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") \
        else [v for k, v in r.headers.items() if k.lower() == "set-cookie"]

    if not set_cookie_headers:
        raw_sc = r.headers.get("Set-Cookie", "")
        set_cookie_headers = [raw_sc] if raw_sc else []

    cookie_results = []
    for raw in set_cookie_headers:
        if not raw:
            continue
        parsed = parse_set_cookie(raw)
        issues = []
        if not parsed["secure"]:
            issues.append({"flag": "Secure", "severity": "High",
                           "fix": "Add the Secure flag so cookie is only sent over HTTPS"})
        if not parsed["httponly"]:
            issues.append({"flag": "HttpOnly", "severity": "High",
                           "fix": "Add HttpOnly to block JavaScript access"})
        samesite = str(parsed["samesite"]).lower()
        if samesite not in ("strict", "lax"):
            issues.append({"flag": "SameSite", "value": parsed["samesite"], "severity": "Medium",
                           "fix": "Set SameSite=Strict or SameSite=Lax to prevent CSRF"})
        cookie_results.append({**parsed, "issues": issues})

    return {
        "scan_id": scan_id,
        "url": req.url,
        "total_cookies": len(cookie_results),
        "cookies": cookie_results,
        "vulnerable": any(c["issues"] for c in cookie_results),
    }
