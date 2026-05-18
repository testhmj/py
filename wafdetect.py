from fastapi import APIRouter
from pydantic import BaseModel
import requests
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["WAF Detection"])

WAF_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cloudflare", "__cfduid", "cf-cache-status", "cloudflare-nginx"],
    "AWS WAF / CloudFront": ["x-amzn-requestid", "x-amz-cf-id", "x-amz-id-2", "awselb"],
    "Akamai": ["akamai", "x-check-cacheable", "x-akamai-request-id", "x-akamai-transformed"],
    "Imperva Incapsula": ["x-iinfo", "incapsula", "incap_ses", "visid_incap"],
    "F5 BIG-IP ASM": ["bigipserver", "x-wa-info", "x-cnection", "ts_"],
    "Sucuri": ["x-sucuri-id", "x-sucuri-cache", "sucuri"],
    "Barracuda": ["barra_counter_session", "barracuda_", "barra_"],
    "ModSecurity": ["mod_security", "modsecurity", "NOYB"],
    "Nginx WAF": ["naxsi"],
    "Fortinet FortiWeb": ["fortiwafsid", "cookiesession1"],
}

ATTACK_PROBES = [
    "?id=1'+OR+'1'='1",
    "?q=<script>alert(1)</script>",
    "?file=../../etc/passwd",
    "?cmd=;id",
]


class WAFRequest(BaseModel):
    url: str


@router.post("/wafdetect")
def waf_detect(req: WAFRequest):
    scan_id = str(uuid.uuid4())
    detected_wafs = []
    normal_status = None

    # Baseline request — check headers/cookies for WAF fingerprints
    try:
        r = requests.get(req.url, timeout=10, verify=False)
        normal_status = r.status_code
        fingerprint_str = (
            str({k.lower(): v.lower() for k, v in r.headers.items()})
            + str({k.lower(): v.lower() for k, v in r.cookies.items()})
            + r.text[:500].lower()
        )
        for waf, sigs in WAF_SIGNATURES.items():
            if any(sig.lower() in fingerprint_str for sig in sigs):
                detected_wafs.append(waf)
    except Exception as e:
        return {"scan_id": scan_id, "url": req.url, "error": str(e)}

    # Active probing — send attack payloads and look for block pages
    blocked = []
    waf_blocking = False
    for probe in ATTACK_PROBES:
        try:
            pr = requests.get(req.url + probe, timeout=8, verify=False)
            if pr.status_code in (400, 403, 406, 429, 503):
                waf_blocking = True
                blocked.append({"probe": probe, "status_code": pr.status_code})
        except Exception:
            pass

    if waf_blocking and not detected_wafs:
        detected_wafs.append("Unknown WAF (detected via blocking behavior)")

    return {
        "scan_id": scan_id,
        "url": req.url,
        "waf_present": bool(detected_wafs),
        "detected_wafs": detected_wafs,
        "waf_actively_blocking": waf_blocking,
        "blocked_probes": blocked,
        "normal_status_code": normal_status,
    }
