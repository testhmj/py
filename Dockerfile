FROM python:3.11-slim

WORKDIR /app

# ── Binary tools (tools/ folder untouched) ────────────────────────────────────
COPY tools/sqlmap              /opt/sqlmap
COPY tools/subfinder/subfinder /usr/local/bin/subfinder
COPY tools/dalfox/dalfox       /usr/local/bin/dalfox

RUN chmod +x /usr/local/bin/subfinder /usr/local/bin/dalfox

ENV PATH="/opt/sqlmap:${PATH}"

# ── System packages ───────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        dnsutils \
    && rm -rf /var/lib/apt/lists/*

# ── Python dependencies ───────────────────────────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Application code ──────────────────────────────────────────────────────────
COPY app.py .
COPY routers ./routers

EXPOSE 7000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "7000", "--workers", "2"]
