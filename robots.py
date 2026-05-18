from fastapi import APIRouter
from pydantic import BaseModel
import requests
import re
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Robots & Sitemap"])


class RobotsRequest(BaseModel):
    url: str


@router.post("/robots")
def robots_check(req: RobotsRequest):
    scan_id = str(uuid.uuid4())
    base = req.url.rstrip("/")
    results = {}

    # --- robots.txt ---
    try:
        r = requests.get(f"{base}/robots.txt", timeout=10, verify=False)
        if r.status_code == 200:
            disallowed = [p.strip() for p in re.findall(r"(?i)Disallow:\s*(.+)", r.text)]
            allowed    = [p.strip() for p in re.findall(r"(?i)Allow:\s*(.+)", r.text)]
            sitemaps   = [s.strip() for s in re.findall(r"(?i)Sitemap:\s*(.+)", r.text)]
            # Flag juicy-looking disallowed paths
            interesting = [p for p in disallowed if any(k in p.lower() for k in
                           ["admin", "backup", "config", "secret", "private", "db", "env", "api"])]
            results["robots_txt"] = {
                "found": True,
                "disallowed_paths": disallowed,
                "allowed_paths": allowed,
                "sitemaps": sitemaps,
                "interesting_paths": interesting,
                "raw": r.text[:3000],
            }
        else:
            results["robots_txt"] = {"found": False, "status_code": r.status_code}
    except Exception as e:
        results["robots_txt"] = {"error": str(e)}

    # --- sitemap.xml ---
    try:
        sr = requests.get(f"{base}/sitemap.xml", timeout=10, verify=False)
        if sr.status_code == 200:
            urls = re.findall(r"<loc>(.*?)</loc>", sr.text)
            results["sitemap_xml"] = {"found": True, "url_count": len(urls), "urls": urls[:100]}
        else:
            results["sitemap_xml"] = {"found": False, "status_code": sr.status_code}
    except Exception as e:
        results["sitemap_xml"] = {"error": str(e)}

    return {"scan_id": scan_id, "target": base, "results": results}
