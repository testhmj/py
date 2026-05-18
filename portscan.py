from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import socket
import concurrent.futures
import uuid

router = APIRouter(tags=["Port Scan"])

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888, 27017,
]

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP-TLS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 27017: "MongoDB",
}


class PortScanRequest(BaseModel):
    host: str
    ports: list[int] | None = None
    timeout: float = 1.0


def scan_port(host: str, port: int, timeout: float) -> dict:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            try:
                s.settimeout(0.5)
                banner = s.recv(1024).decode(errors="ignore").strip()
            except Exception:
                banner = ""
            return {
                "port": port,
                "state": "open",
                "service": PORT_SERVICES.get(port, "unknown"),
                "banner": banner,
            }
    except Exception:
        return {"port": port, "state": "closed", "service": PORT_SERVICES.get(port, "unknown"), "banner": ""}


@router.post("/portscan")
def port_scan(req: PortScanRequest):
    scan_id = str(uuid.uuid4())
    ports_to_scan = req.ports or COMMON_PORTS

    try:
        ip = socket.gethostbyname(req.host)
    except socket.gaierror as e:
        raise HTTPException(status_code=400, detail=f"DNS resolution failed: {e}")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(scan_port, ip, p, req.timeout): p for p in ports_to_scan}
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda x: x["port"])
    open_ports = [r for r in results if r["state"] == "open"]

    risk_ports = {22: "SSH exposed", 23: "Telnet (cleartext)", 3389: "RDP exposed",
                  6379: "Redis (no auth?)", 27017: "MongoDB (no auth?)"}
    risks = [risk_ports[p["port"]] for p in open_ports if p["port"] in risk_ports]

    return {
        "scan_id": scan_id,
        "host": req.host,
        "ip": ip,
        "total_scanned": len(ports_to_scan),
        "open_count": len(open_ports),
        "open_ports": open_ports,
        "risks": risks,
    }
