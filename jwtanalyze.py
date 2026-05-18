from fastapi import APIRouter
from pydantic import BaseModel
import base64
import json
import hmac
import hashlib
import time
import uuid

router = APIRouter(tags=["JWT Analysis"])

WEAK_SECRETS = [
    "secret", "password", "123456", "test", "key", "jwt", "admin",
    "qwerty", "changeme", "letmein", "mysecret", "supersecret",
    "your-256-bit-secret", "your-secret", "your_jwt_secret_key",
    "jwt_secret", "app_secret", "dev_secret", "production_secret",
    "", "null", "undefined",
]


class JWTRequest(BaseModel):
    token: str


def b64_decode(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def try_crack_hmac(header_b64: str, payload_b64: str, sig: str, secret: str, alg: str) -> bool:
    msg = f"{header_b64}.{payload_b64}".encode()
    hash_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    fn = hash_map.get(alg)
    if not fn:
        return False
    expected = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), msg, fn).digest()
    ).rstrip(b"=").decode()
    return expected == sig


@router.post("/jwtanalyze")
def jwt_analyze(req: JWTRequest):
    scan_id = str(uuid.uuid4())
    token = req.token.strip()

    parts = token.split(".")
    if len(parts) != 3:
        return {"scan_id": scan_id, "error": "Invalid JWT — expected 3 dot-separated parts"}

    header_b64, payload_b64, signature = parts

    try:
        header = json.loads(b64_decode(header_b64))
        payload = json.loads(b64_decode(payload_b64))
    except Exception as e:
        return {"scan_id": scan_id, "error": f"Decoding failed: {e}"}

    issues = []
    alg = header.get("alg", "")

    # Algorithm checks
    if alg.lower() == "none":
        issues.append({"severity": "Critical", "issue": "Algorithm 'none' — signature is never verified"})
    elif alg.upper() not in ("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512"):
        issues.append({"severity": "High", "issue": f"Non-standard algorithm: {alg}"})

    # alg:none bypass attempt
    if alg.upper() != "NONE":
        none_variants = ["none", "None", "NONE", "nOnE"]
        issues.append({
            "severity": "Info",
            "issue": "alg:none bypass — test by forging token with alg set to 'none' and empty signature",
            "test_payloads": [
                f"{header_b64_none}.{payload_b64}."
                for h in none_variants
                for header_b64_none in [
                    base64.urlsafe_b64encode(
                        json.dumps({**header, "alg": h}).encode()
                    ).rstrip(b"=").decode()
                ]
            ][:2],
        })

    # Expiry
    exp = payload.get("exp")
    nbf = payload.get("nbf")
    now = time.time()
    if exp is None:
        issues.append({"severity": "Medium", "issue": "No 'exp' claim — token never expires"})
    elif exp < now:
        issues.append({"severity": "Info", "issue": f"Token expired at {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(exp))}"})

    # Sensitive data in payload
    sensitive_keys = ["password", "passwd", "secret", "key", "credit", "ssn", "cvv"]
    for k in payload:
        if any(s in k.lower() for s in sensitive_keys):
            issues.append({"severity": "High", "issue": f"Sensitive field in payload: '{k}'"})

    # Weak secret brute-force (HMAC only)
    cracked_secret = None
    if alg.startswith("HS"):
        for secret in WEAK_SECRETS:
            if try_crack_hmac(header_b64, payload_b64, signature, secret, alg):
                cracked_secret = secret
                issues.append({
                    "severity": "Critical",
                    "issue": f"Weak HMAC secret cracked: '{secret}' — token can be forged",
                })
                break

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    overall = max(issues, key=lambda i: sev_rank.get(i["severity"], 0), default={"severity": "None"})

    return {
        "scan_id": scan_id,
        "header": header,
        "payload": payload,
        "algorithm": alg,
        "cracked_secret": cracked_secret,
        "overall_risk": overall["severity"],
        "issues": issues,
    }
