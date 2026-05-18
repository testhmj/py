from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import socket
import uuid

router = APIRouter(tags=["DNS Enumeration"])

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


class DNSRequest(BaseModel):
    domain: str


def resolve_with_dnspython(domain: str) -> dict:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.exception

    records = {}
    for rtype in RECORD_TYPES:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []

    # Zone transfer attempt against each NS
    zone_transfer = {"attempted": False, "vulnerable": False, "records": []}
    try:
        ns_list = dns.resolver.resolve(domain, "NS", lifetime=5)
        for ns in ns_list:
            ns_host = str(ns).rstrip(".")
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=5))
                zone_transfer = {
                    "attempted": True,
                    "vulnerable": True,
                    "nameserver": ns_host,
                    "records": sorted(str(n) for n in zone.nodes.keys()),
                }
                break
            except Exception:
                zone_transfer = {"attempted": True, "vulnerable": False}
    except Exception:
        zone_transfer = {"attempted": False, "vulnerable": False}

    return records, zone_transfer


def resolve_fallback(domain: str) -> dict:
    records = {}
    try:
        infos = socket.getaddrinfo(domain, None)
        records["A"] = list(set(i[4][0] for i in infos if ":" not in i[4][0]))
        records["AAAA"] = list(set(i[4][0] for i in infos if ":" in i[4][0]))
    except Exception as e:
        records["A"] = [f"Error: {e}"]
    return records, {"attempted": False, "vulnerable": False, "note": "dnspython not installed"}


@router.post("/dnsenum")
def dns_enum(req: DNSRequest):
    scan_id = str(uuid.uuid4())

    try:
        records, zone_transfer = resolve_with_dnspython(req.domain)
    except ImportError:
        records, zone_transfer = resolve_fallback(req.domain)

    # Basic security checks
    risks = []
    if zone_transfer.get("vulnerable"):
        risks.append({"issue": "Zone Transfer allowed (AXFR)", "severity": "High",
                      "detail": "Full DNS zone exposed — attacker can map all subdomains"})
    spf = next((r for r in records.get("TXT", []) if "v=spf1" in r.lower()), None)
    if not spf:
        risks.append({"issue": "No SPF record", "severity": "Medium",
                      "detail": "Domain can be used for email spoofing"})
    dmarc_records = records.get("TXT", [])
    if not any("v=dmarc1" in r.lower() for r in dmarc_records):
        risks.append({"issue": "No DMARC record", "severity": "Medium",
                      "detail": "No email authentication policy set"})

    return {
        "scan_id": scan_id,
        "domain": req.domain,
        "records": records,
        "zone_transfer": zone_transfer,
        "security_risks": risks,
    }
