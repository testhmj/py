from fastapi import APIRouter
from pydantic import BaseModel
import requests
import concurrent.futures
import uuid

requests.packages.urllib3.disable_warnings()

router = APIRouter(tags=["Directory Bruteforce"])

COMMON_PATHS = [
    # Admin / Login
    "admin", "administrator", "login", "dashboard", "panel", "wp-admin",
    "wp-login.php", "phpmyadmin", "admin/login", "admin/dashboard",
    # Config / Secrets
    ".env", ".git", ".git/config", ".git/HEAD", ".svn", "config.php",
    "config.js", "config.json", "web.config", ".htaccess", ".htpasswd",
    "settings.py", "database.yml", "secrets.yml",
    # Backup files
    "backup", "backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
    "www.zip", "site.tar.gz",
    # Server info
    "server-status", "server-info", "phpinfo.php", "info.php", "test.php",
    "debug", "trace.axd", "elmah.axd",
    # API
    "api", "api/v1", "api/v2", "api/v3", "swagger", "swagger-ui",
    "swagger.json", "openapi.json", "graphql", "graphiql",
    # Common files
    "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
    ".DS_Store", "Thumbs.db",
    # Logs
    "logs", "log", "error.log", "access.log", "debug.log",
    # Uploads
    "uploads", "upload", "files", "file", "images", "static", "assets",
    # Console / Shell
    "console", "shell.php", "cmd.php", "webshell.php",
]

STATUS_COLORS = {200: "green", 201: "green", 301: "yellow", 302: "yellow",
                 401: "orange", 403: "orange", 500: "red"}


class DirBustRequest(BaseModel):
    url: str
    extra_paths: list[str] | None = None
    timeout: float = 5.0
    workers: int = 20


def probe_path(base_url: str, path: str, timeout: float) -> dict | None:
    url = f"{base_url.rstrip('/')}/{path}"
    try:
        r = requests.get(url, timeout=timeout, verify=False, allow_redirects=False)
        if r.status_code not in (404, 410, 400):
            return {
                "path": path,
                "url": url,
                "status_code": r.status_code,
                "content_length": len(r.content),
                "content_type": r.headers.get("Content-Type", ""),
                "interesting": r.status_code in (200, 201, 401, 403),
            }
    except Exception:
        pass
    return None


@router.post("/dirbuster")
def dir_bust(req: DirBustRequest):
    scan_id = str(uuid.uuid4())
    paths = COMMON_PATHS + (req.extra_paths or [])
    workers = min(req.workers, 50)

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(probe_path, req.url, p, req.timeout): p for p in paths}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    found.sort(key=lambda x: x["status_code"])
    high_value = [f for f in found if f["status_code"] in (200, 201)]
    auth_required = [f for f in found if f["status_code"] in (401, 403)]

    return {
        "scan_id": scan_id,
        "url": req.url,
        "total_checked": len(paths),
        "found_count": len(found),
        "high_value": high_value,
        "auth_protected": auth_required,
        "all_results": found,
    }
