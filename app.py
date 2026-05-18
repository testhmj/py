import requests as _req
_req.packages.urllib3.disable_warnings()

from fastapi import FastAPI

from routers import (
    # ── Existing ──────────────────────────────────────────────────────────────
    sqlinjection,       # POST /attack/sqlinjection
    subdomains,         # POST /attack/subdomains
    subdomains_ws,      # POST /attack/subdomains/async  |  GET /attack/subdomains/logs/{job_id}
    responseheaders,    # POST /attack/responseheaders
    tlsinfo_api,        # GET  /attack/tlsinfo-full

    # ── Simple ────────────────────────────────────────────────────────────────
    portscan,           # POST /attack/portscan
    cors,               # POST /attack/cors
    clickjacking,       # POST /attack/clickjacking
    cookieaudit,        # POST /attack/cookieaudit
    httpsmethods,       # POST /attack/httpmethods
    robots,             # POST /attack/robots
    openredirect,       # POST /attack/openredirect

    # ── Medium ────────────────────────────────────────────────────────────────
    dirbuster,          # POST /attack/dirbuster
    wafdetect,          # POST /attack/wafdetect
    securityheadersaudit,  # POST /attack/securityheadersaudit
    ssrf,               # POST /attack/ssrf
    dnsenum,            # POST /attack/dnsenum

    # ── Advanced ──────────────────────────────────────────────────────────────
    lfi,                # POST /attack/lfi
    cmdinject,          # POST /attack/cmdinject
    xxe,                # POST /attack/xxe
    jwtanalyze,         # POST /attack/jwtanalyze
    xssscan,            # POST /attack/xssscan
)

app = FastAPI(
    title="VAPT Automation Platform",
    description=(
        "Agent-driven vulnerability automation gateway. "
        "Covers recon → simple misconfigs → advanced injection attacks. "
        "Docs: /docs  |  ReDoc: /redoc"
    ),
    version="2.0.0",
)


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok", "version": "2.0.0"}


# ── Existing ──────────────────────────────────────────────────────────────────
app.include_router(sqlinjection.router,         prefix="/attack")
app.include_router(subdomains.router,           prefix="/attack")
app.include_router(subdomains_ws.router,        prefix="/attack")
app.include_router(responseheaders.router,      prefix="/attack")
app.include_router(tlsinfo_api.router,          prefix="/attack")

# ── Simple ────────────────────────────────────────────────────────────────────
app.include_router(portscan.router,             prefix="/attack")
app.include_router(cors.router,                 prefix="/attack")
app.include_router(clickjacking.router,         prefix="/attack")
app.include_router(cookieaudit.router,          prefix="/attack")
app.include_router(httpsmethods.router,         prefix="/attack")
app.include_router(robots.router,               prefix="/attack")
app.include_router(openredirect.router,         prefix="/attack")

# ── Medium ────────────────────────────────────────────────────────────────────
app.include_router(dirbuster.router,            prefix="/attack")
app.include_router(wafdetect.router,            prefix="/attack")
app.include_router(securityheadersaudit.router, prefix="/attack")
app.include_router(ssrf.router,                 prefix="/attack")
app.include_router(dnsenum.router,              prefix="/attack")

# ── Advanced ──────────────────────────────────────────────────────────────────
app.include_router(lfi.router,                  prefix="/attack")
app.include_router(cmdinject.router,            prefix="/attack")
app.include_router(xxe.router,                  prefix="/attack")
app.include_router(jwtanalyze.router,           prefix="/attack")
app.include_router(xssscan.router,              prefix="/attack")
