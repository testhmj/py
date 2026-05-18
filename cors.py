from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["CORS"])

ORIGINS_TO_TEST = [
    "https://evil.com",
    "null",
    "https://attacker.example.com",
]


class CORSRequest(BaseModel):
    url: str


@router.post("/cors")
def cors_check(req: CORSRequest):
    scan_id = str(uuid.uuid4())
    findings = []

    for origin in ORIGINS_TO_TEST:
        try:
            r = requests.get(
                req.url,
                headers={"Origin": origin},
                timeout=10,
                verify=False,
                allow_redirects=True,
            )
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()

            issue = None
            severity = "Info"
            if acao == "*":
                issue = "Wildcard ACAO — any origin allowed"
                severity = "Medium"
            elif acao == origin:
                if acac == "true":
                    issue = f"Reflects arbitrary origin WITH credentials — authenticated CORS takeover possible"
                    severity = "Critical"
                else:
                    issue = f"Reflects arbitrary origin: {origin}"
                    severity = "High"
            elif acao.lower() == "null":
                issue = "Allows null origin (exploitable via sandboxed iframe)"
                severity = "High"

            findings.append({
                "tested_origin": origin,
                "acao": acao or "Not Set",
                "acac": acac or "Not Set",
                "issue": issue,
                "severity": severity,
                "status_code": r.status_code,
            })
        except Exception as e:
            findings.append({"tested_origin": origin, "error": str(e)})

    vulnerable = [f for f in findings if f.get("issue")]
    return {
        "scan_id": scan_id,
        "url": req.url,
        "vulnerable": len(vulnerable) > 0,
        "highest_severity": max(
            (f["severity"] for f in vulnerable),
            key=lambda s: {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}.get(s, 0),
            default="None",
        ),
        "findings": findings,
    }
