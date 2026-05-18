# VAPT Automation Platform — API Reference

Base URL: `http://<your-server-ip>:7000`  
Interactive docs: `http://<your-server-ip>:7000/docs`

All POST endpoints accept `Content-Type: application/json`.  
Replace `<TARGET>` with your authorized test target.

---

## Health Check

### GET /health
```bash
curl http://localhost:7000/health
```
**Response:**
```json
{ "status": "ok", "version": "2.0.0" }
```

---

## ── EXISTING ─────────────────────────────────────────────────────────────────

### POST /attack/responseheaders
Fetches raw HTTP response headers using curl.

```bash
curl -X POST http://localhost:7000/attack/responseheaders \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```

---

### POST /attack/sqlinjection
SQL injection scan via sqlmap (level 1, risk 1, batch mode).

```bash
curl -X POST http://localhost:7000/attack/sqlinjection \
  -H "Content-Type: application/json" \
  -d '{"url": "http://testphp.vulnweb.com/artists.php?artist=1"}'
```
**Body:**
```json
{ "url": "http://testphp.vulnweb.com/artists.php?artist=1" }
```

---

### POST /attack/subdomains
Synchronous subdomain enumeration via subfinder.

```bash
curl -X POST http://localhost:7000/attack/subdomains \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```
**Body:**
```json
{ "domain": "example.com" }
```

---

### POST /attack/subdomains/async
Start an async subdomain scan. Returns a `job_id` immediately.

```bash
curl -X POST http://localhost:7000/attack/subdomains/async \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```
**Response:**
```json
{ "job_id": "abc123-...", "status": "started" }
```

### GET /attack/subdomains/logs/{job_id}
Poll live logs for an async scan.

```bash
curl http://localhost:7000/attack/subdomains/logs/abc123-...
```
**Response:**
```json
{
  "job_id": "abc123-...",
  "status": "running",
  "logs": ["sub1.example.com", "sub2.example.com"]
}
```

---

### GET /attack/tlsinfo-full
Full TLS certificate inspection + protocol support check.

```bash
curl "http://localhost:7000/attack/tlsinfo-full?host=example.com"

# Custom port:
curl "http://localhost:7000/attack/tlsinfo-full?host=example.com&port=8443"
```
**Query params:**
| Param | Required | Default | Description |
|---|---|---|---|
| `host` | Yes | — | Hostname to inspect |
| `port` | No | 443 | TLS port |

---

## ── SIMPLE ───────────────────────────────────────────────────────────────────

### POST /attack/portscan
TCP port scan on common or custom ports.

```bash
# Default — scans 25 common ports
curl -X POST http://localhost:7000/attack/portscan \
  -H "Content-Type: application/json" \
  -d '{"host": "192.168.1.1"}'

# Custom port list
curl -X POST http://localhost:7000/attack/portscan \
  -H "Content-Type: application/json" \
  -d '{"host": "192.168.1.1", "ports": [22, 80, 443, 8080, 3306], "timeout": 1.0}'
```
**Body:**
```json
{
  "host": "192.168.1.1",
  "ports": [22, 80, 443],
  "timeout": 1.0
}
```
| Field | Required | Default | Description |
|---|---|---|---|
| `host` | Yes | — | IP or hostname |
| `ports` | No | 25 common ports | List of port numbers |
| `timeout` | No | 1.0 | Per-port timeout (seconds) |

---

### POST /attack/cors
CORS misconfiguration check — tests arbitrary origin reflection.

```bash
curl -X POST http://localhost:7000/attack/cors \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/api/data"}'
```
**Body:**
```json
{ "url": "https://example.com/api/data" }
```

---

### POST /attack/clickjacking
Checks for missing X-Frame-Options / CSP frame-ancestors.

```bash
curl -X POST http://localhost:7000/attack/clickjacking \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```

---

### POST /attack/cookieaudit
Checks all cookies for missing Secure, HttpOnly, SameSite flags.

```bash
curl -X POST http://localhost:7000/attack/cookieaudit \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/login"}'
```
**Body:**
```json
{ "url": "https://example.com/login" }
```

---

### POST /attack/httpmethods
Checks which HTTP methods are allowed (PUT, DELETE, TRACE, etc.).

```bash
curl -X POST http://localhost:7000/attack/httpmethods \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```

---

### POST /attack/robots
Fetches robots.txt and sitemap.xml — flags sensitive disallowed paths.

```bash
curl -X POST http://localhost:7000/attack/robots \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```

---

### POST /attack/openredirect
Tests common redirect parameters with evil.com payloads.

```bash
curl -X POST http://localhost:7000/attack/openredirect \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/login"}'
```
**Body:**
```json
{ "url": "https://example.com/login" }
```

---

## ── MEDIUM ───────────────────────────────────────────────────────────────────

### POST /attack/dirbuster
Bruteforces common hidden paths (admin, .env, .git, backup, api, etc.).

```bash
# Default wordlist only
curl -X POST http://localhost:7000/attack/dirbuster \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

# Add extra custom paths
curl -X POST http://localhost:7000/attack/dirbuster \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://example.com",
    "extra_paths": ["internal", "v2/admin", "api/keys"],
    "timeout": 5.0,
    "workers": 20
  }'
```
**Body:**
```json
{
  "url": "https://example.com",
  "extra_paths": ["internal", "v2/admin"],
  "timeout": 5.0,
  "workers": 20
}
```

---

### POST /attack/wafdetect
Detects WAF by header fingerprinting and attack-payload blocking.

```bash
curl -X POST http://localhost:7000/attack/wafdetect \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```

---

### POST /attack/securityheadersaudit
Full security headers audit with A–F grade and remediation advice.

```bash
curl -X POST http://localhost:7000/attack/securityheadersaudit \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
**Body:**
```json
{ "url": "https://example.com" }
```
**Response includes:** score (0–100), grade (A+ to F), missing headers, info-leaking headers.

---

### POST /attack/ssrf
Tests common URL parameters for Server-Side Request Forgery.

```bash
curl -X POST http://localhost:7000/attack/ssrf \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/fetch"}'
```
**Body:**
```json
{ "url": "https://example.com/fetch" }
```

---

### POST /attack/dnsenum
DNS records enumeration + zone transfer attempt + SPF/DMARC checks.

```bash
curl -X POST http://localhost:7000/attack/dnsenum \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```
**Body:**
```json
{ "domain": "example.com" }
```

---

## ── ADVANCED ─────────────────────────────────────────────────────────────────

### POST /attack/lfi
Local File Inclusion / path traversal — tests common parameters with traversal payloads.

```bash
curl -X POST http://localhost:7000/attack/lfi \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/index.php"}'
```
**Body:**
```json
{ "url": "http://example.com/index.php" }
```

---

### POST /attack/cmdinject
Command injection — tests reflected output and time-based blind injection.

```bash
curl -X POST http://localhost:7000/attack/cmdinject \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/ping"}'
```
**Body:**
```json
{ "url": "http://example.com/ping" }
```

---

### POST /attack/xxe
XML External Entity injection — sends XXE payloads to the endpoint.

```bash
curl -X POST http://localhost:7000/attack/xxe \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/api/xml"}'

# If the target expects a different Content-Type:
curl -X POST http://localhost:7000/attack/xxe \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/api/xml", "content_type": "text/xml"}'
```
**Body:**
```json
{
  "url": "http://example.com/api/xml",
  "content_type": "application/xml"
}
```
| Field | Required | Default | Description |
|---|---|---|---|
| `url` | Yes | — | Endpoint that accepts XML input |
| `content_type` | No | `application/xml` | Override the Content-Type sent |

---

### POST /attack/jwtanalyze
JWT token analysis — decodes, checks algorithm, expiry, sensitive data, and brute-forces weak HMAC secrets.

```bash
curl -X POST http://localhost:7000/attack/jwtanalyze \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}'
```
**Body:**
```json
{ "token": "eyJhbGci..." }
```
> Pass the raw JWT string (the three-part `xxxxx.yyyyy.zzzzz` token), not your API auth — this endpoint *analyzes* the token for weaknesses.

---

### POST /attack/xssscan
XSS scan via dalfox.

```bash
# Basic scan
curl -X POST http://localhost:7000/attack/xssscan \
  -H "Content-Type: application/json" \
  -d '{"url": "http://testphp.vulnweb.com/search.php?test=query"}'

# With blind XSS callback (interactsh / Burp Collaborator)
curl -X POST http://localhost:7000/attack/xssscan \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://example.com/search?q=test",
    "blind_xss_callback": "https://your.interactsh.com/xxxxx",
    "level": 2
  }'
```
**Body:**
```json
{
  "url": "http://example.com/search?q=test",
  "blind_xss_callback": "https://your.interactsh.com/xxxxx",
  "level": 1
}
```
| Field | Required | Default | Description |
|---|---|---|---|
| `url` | Yes | — | Target URL with parameter |
| `blind_xss_callback` | No | — | OOB callback for blind XSS |
| `level` | No | 1 | 1 = normal, 2 = deep DOM XSS |

---

## Quick Reference Table

| Endpoint | Method | Key Input | Tool |
|---|---|---|---|
| `/health` | GET | — | — |
| `/attack/responseheaders` | POST | `url` | curl |
| `/attack/sqlinjection` | POST | `url` | sqlmap |
| `/attack/subdomains` | POST | `domain` | subfinder |
| `/attack/subdomains/async` | POST | `domain` | subfinder |
| `/attack/subdomains/logs/{job_id}` | GET | path param | — |
| `/attack/tlsinfo-full` | GET | `?host=` | Python ssl |
| `/attack/portscan` | POST | `host`, `ports[]` | Python socket |
| `/attack/cors` | POST | `url` | requests |
| `/attack/clickjacking` | POST | `url` | requests |
| `/attack/cookieaudit` | POST | `url` | requests |
| `/attack/httpmethods` | POST | `url` | requests |
| `/attack/robots` | POST | `url` | requests |
| `/attack/openredirect` | POST | `url` | requests |
| `/attack/dirbuster` | POST | `url`, `extra_paths[]` | requests |
| `/attack/wafdetect` | POST | `url` | requests |
| `/attack/securityheadersaudit` | POST | `url` | requests |
| `/attack/ssrf` | POST | `url` | requests |
| `/attack/dnsenum` | POST | `domain` | dnspython |
| `/attack/lfi` | POST | `url` | requests |
| `/attack/cmdinject` | POST | `url` | requests |
| `/attack/xxe` | POST | `url`, `content_type` | requests |
| `/attack/jwtanalyze` | POST | `token` | Python built-in |
| `/attack/xssscan` | POST | `url`, `blind_xss_callback`, `level` | dalfox |
