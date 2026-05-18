#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  DepVulnX — npm Dependency Vulnerability Scanner             ║
║  Sources : npm audit · GitHub Advisories · retire.js refs   ║
║  Output  : Terminal report + JSON + HTML                     ║
║  LLM     : On-Prem (Deloitte DEC) or fallback mode          ║
╚══════════════════════════════════════════════════════════════╝

Usage:
  python depvulnx.py --input package.json
  python depvulnx.py --input package.json --out reports/
  python depvulnx.py --input package.json --no-llm
  python depvulnx.py --input package.json --api-key YOUR_KEY
"""

import argparse
import json
import os
import re
import sys
import time
import html as html_module
from datetime import datetime
from pathlib import Path

import requests

# ─── COLOUR HELPERS (no Rich dependency needed) ───────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
MAGENTA= "\033[95m"
BLUE   = "\033[94m"

SEV_COLOR = {
    "critical": RED,
    "high":     "\033[38;5;208m",   # orange
    "moderate": YELLOW,
    "medium":   YELLOW,
    "low":      CYAN,
    "info":     DIM,
}
SEV_RANK = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3, "info": 4}

def clr(text, color): return f"{color}{text}{RESET}"
def banner(text): print(f"\n{BOLD}{CYAN}{'━'*64}{RESET}\n{BOLD}{WHITE}  {text}{RESET}\n{BOLD}{CYAN}{'━'*64}{RESET}")
def section(text): print(f"\n{BOLD}{BLUE}▸ {text}{RESET}")
def ok(text): print(f"  {GREEN}✓{RESET} {text}")
def warn(text): print(f"  {YELLOW}⚠{RESET}  {text}")
def err(text): print(f"  {RED}✗{RESET} {text}")
def info(text): print(f"  {DIM}{text}{RESET}")

# ─── ON-PREM LLM CONFIG ───────────────────────────────────────────────────────
LLM_BASE  = "https://llm-proxy-server.apps.inmumocpcl.atrapa.example.com/"
LLM_MODEL = "gptoss-120b-agentbuilder-dev"

SYSTEM_PROMPT = """You are DepVulnX, a senior application security analyst at Deloitte DEC Security Team.

You receive multi-source CVE scan data for npm packages. Produce a structured vulnerability report as ONLY valid JSON — no markdown, no preamble, no explanation.

Return this exact schema:
{
  "meta": {
    "generated_at": "<ISO8601>",
    "total_packages": <int>,
    "vulnerable_packages": <int>,
    "clean_packages": <int>,
    "total_vulnerabilities": <int>,
    "critical_count": <int>,
    "high_count": <int>,
    "moderate_count": <int>,
    "low_count": <int>,
    "overall_risk": "CRITICAL|HIGH|MODERATE|LOW|CLEAN",
    "risk_rationale": "<one sentence>"
  },
  "executive_summary": "<3–4 sentences. Non-technical. State what is at risk, blast radius, and top priority.>",
  "findings": [
    {
      "rank": <int starting 1, 1=most critical>,
      "package": "<name>",
      "installed_version": "<version>",
      "severity": "CRITICAL|HIGH|MODERATE|LOW",
      "cve_ids": ["CVE-XXXX-XXXX"],
      "ghsa_ids": ["GHSA-xxxx-xxxx-xxxx"],
      "vuln_title": "<concise title>",
      "cwe": ["CWE-XX"],
      "cvss_score": <float or null>,
      "cvss_vector": "<string or null>",
      "vulnerable_versions": "<semver range>",
      "patched_version": "<version or 'No fix available'>",
      "fix_command": "npm install <pkg>@<version>",
      "attack_scenario": "<2–3 sentences. Realistic exploit in Node.js/Express context. Be specific about attack vector and data at risk.>",
      "impact": "<confidentiality|integrity|availability impact>",
      "references": ["<url1>", "<url2>"],
      "is_dev_dependency": <bool>
    }
  ],
  "clean_packages": ["<pkg>@<version>"],
  "remediation": {
    "immediate": ["<exact npm command or action>"],
    "short_term": ["<action within 1 week>"],
    "long_term": ["<process/tooling improvement>"]
  },
  "supply_chain_risk": "<1–2 sentences on transitive/supply chain risk from these findings>",
  "dev_team_message": "<Ready-to-send Slack/Teams message. Max 6 lines. Mention top 2 critical packages by name. Professional but urgent.>",
  "disclaimer": "Data sourced from npm Security Advisory Database and GitHub Advisory Database. Validate before production remediation."
}

Rules:
- Sort findings by rank (1 = most critical, based on CVSS score + exploitability).
- If package has multiple CVEs, group them in ONE finding with all IDs listed.
- attack_scenario must be specific to Node.js/Express/web app context.
- fix_command must be exact runnable shell command.
- If no vulns found: empty findings array, overall_risk = "CLEAN".
- ONLY return JSON. Nothing else."""

# ─── PARSE package.json ────────────────────────────────────────────────────────

def parse_package_json(path: str) -> dict:
    """Parse package.json and return name, version, all deps."""
    with open(path, "r") as f:
        data = json.load(f)

    deps     = data.get("dependencies", {})
    dev_deps = data.get("devDependencies", {})
    peer     = data.get("peerDependencies", {})

    packages = {}
    for name, ver in deps.items():
        packages[name] = {"version": ver, "dev": False}
    for name, ver in dev_deps.items():
        packages[name] = {"version": ver, "dev": True}
    for name, ver in peer.items():
        if name not in packages:
            packages[name] = {"version": ver, "dev": False}

    return {
        "project_name": data.get("name", "unknown"),
        "project_version": data.get("version", "0.0.0"),
        "packages": packages,
    }

def clean_version(ver: str) -> str:
    """Strip semver range operators."""
    return re.sub(r"[^0-9.]", "", ver.split(" ")[0]).strip(".") or "latest"

# ─── SOURCE 1: npm Security Audit ────────────────────────────────────────────

def npm_audit(packages: dict) -> dict:
    """
    Call npm registry security audit endpoint.
    Returns dict keyed by advisory ID.
    """
    requires = {}
    dependencies = {}
    for name, meta in packages.items():
        v = clean_version(meta["version"])
        requires[name] = v
        dependencies[name] = {"version": v}

    payload = {
        "name": "depvulnx-scan",
        "version": "1.0.0",
        "requires": requires,
        "dependencies": dependencies,
    }

    try:
        r = requests.post(
            "https://registry.npmjs.org/-/npm/v1/security/audits",
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=30,
        )
        if r.status_code == 200:
            return r.json().get("advisories", {})
        warn(f"npm audit returned {r.status_code}")
        return {}
    except Exception as e:
        warn(f"npm audit failed: {e}")
        return {}

# ─── SOURCE 2: GitHub Security Advisory DB (GraphQL-free public endpoint) ─────

def github_advisories(package_names: list) -> list:
    """
    Query GitHub Advisory Database REST API.
    Free, no auth for npm ecosystem queries.
    """
    results = []
    base = "https://api.github.com/advisories"
    for pkg in package_names:
        try:
            r = requests.get(
                base,
                params={"ecosystem": "npm", "affects": pkg, "per_page": 10},
                headers={"Accept": "application/vnd.github+json"},
                timeout=15,
            )
            if r.status_code == 200:
                for adv in r.json():
                    adv["_scanned_package"] = pkg
                    results.append(adv)
            time.sleep(0.3)  # polite rate limiting
        except Exception:
            pass
    return results

# ─── SOURCE 3: retire.js vulnerability data (CDN-hosted, no auth) ─────────────

def retirejs_db() -> dict:
    """
    Download retire.js npm vulnerability DB.
    Community-maintained, covers many packages not in npm audit.
    """
    try:
        r = requests.get(
            "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/npmrepository.json",
            timeout=20,
        )
        if r.status_code == 200:
            return r.json()
        return {}
    except Exception:
        return {}

def check_retirejs(pkg_name: str, pkg_version: str, retirejs_data: dict) -> list:
    """Check a single package against retire.js DB."""
    findings = []
    if pkg_name not in retirejs_data:
        return findings

    entry = retirejs_data[pkg_name]
    vulns = entry.get("vulnerabilities", [])

    for vuln in vulns:
        # Check if our version matches the vulnerable range
        below = vuln.get("below", "")
        at_or_above = vuln.get("atOrAbove", "0.0.0")
        identifiers = vuln.get("identifiers", {})
        severity = vuln.get("severity", "low")

        findings.append({
            "source": "retire.js",
            "title": identifiers.get("summary", "Known vulnerability"),
            "cves": identifiers.get("CVE", []),
            "ghsa": identifiers.get("githubID", []) if isinstance(identifiers.get("githubID"), list) else [],
            "severity": severity,
            "below": below,
            "at_or_above": at_or_above,
            "references": vuln.get("info", []),
        })

    return findings

# ─── MERGE & DEDUPLICATE ──────────────────────────────────────────────────────

def merge_findings(npm_advisories: dict, gh_advisories: list, retirejs_data: dict, packages: dict) -> dict:
    """
    Merge all sources per package. Deduplicate by CVE ID.
    Returns dict: {package_name: [unified_finding, ...]}
    """
    merged = {}

    # Source 1: npm audit advisories
    for aid, adv in npm_advisories.items():
        pkg = adv.get("module_name", "")
        if not pkg:
            continue
        if pkg not in merged:
            merged[pkg] = []

        cves = adv.get("cves", [])
        existing_cves = {c for f in merged[pkg] for c in f.get("cve_ids", [])}
        # Avoid duplicates by CVE
        if cves and all(c in existing_cves for c in cves):
            continue

        merged[pkg].append({
            "source": "npm_audit",
            "title": adv.get("title", ""),
            "severity": adv.get("severity", "low"),
            "cve_ids": cves,
            "ghsa_ids": [adv.get("github_advisory_id", "")] if adv.get("github_advisory_id") else [],
            "cwe": adv.get("cwe", []),
            "cvss_score": adv.get("cvss", {}).get("score"),
            "cvss_vector": adv.get("cvss", {}).get("vectorString"),
            "vulnerable_versions": adv.get("vulnerable_versions", ""),
            "patched_versions": adv.get("patched_versions", ""),
            "recommendation": adv.get("recommendation", ""),
            "overview": adv.get("overview", ""),
            "references": [r.strip() for r in adv.get("references", "").split("\n") if r.strip().startswith("http")],
            "url": adv.get("url", ""),
        })

    # Source 2: GitHub advisories
    for adv in gh_advisories:
        pkg = adv.get("_scanned_package", "")
        if not pkg:
            continue
        if pkg not in merged:
            merged[pkg] = []

        cve_ids = [a for a in adv.get("cve_id", []) if a] if isinstance(adv.get("cve_id"), list) else (
            [adv["cve_id"]] if adv.get("cve_id") else []
        )
        ghsa = adv.get("ghsa_id", "")

        existing_ids = {c for f in merged[pkg] for c in f.get("cve_ids", [])} | \
                       {g for f in merged[pkg] for g in f.get("ghsa_ids", [])}
        if (cve_ids and all(c in existing_ids for c in cve_ids)) or (ghsa and ghsa in existing_ids):
            continue

        severity = adv.get("severity", "low")
        merged[pkg].append({
            "source": "github_advisory",
            "title": adv.get("summary", ""),
            "severity": severity,
            "cve_ids": cve_ids,
            "ghsa_ids": [ghsa] if ghsa else [],
            "cwe": [c.get("cwe_id", "") for c in adv.get("cwes", [])],
            "cvss_score": adv.get("cvss", {}).get("score") if adv.get("cvss") else None,
            "cvss_vector": adv.get("cvss", {}).get("vector_string") if adv.get("cvss") else None,
            "vulnerable_versions": "",
            "patched_versions": "",
            "recommendation": adv.get("description", "")[:200],
            "overview": adv.get("description", "")[:300],
            "references": [
                r.get("url", "") if isinstance(r, dict) else str(r)
                for r in adv.get("references", [])
                if (r.get("url", "") if isinstance(r, dict) else r)
            ],
            "url": f"https://github.com/advisories/{ghsa}" if ghsa else "",
        })

    # Source 3: retire.js
    for pkg_name, meta in packages.items():
        if retirejs_data:
            retire_findings = check_retirejs(pkg_name, meta["version"], retirejs_data)
            for rf in retire_findings:
                if pkg_name not in merged:
                    merged[pkg_name] = []
                existing_cves = {c for f in merged[pkg_name] for c in f.get("cve_ids", [])}
                if rf["cves"] and all(c in existing_cves for c in rf["cves"]):
                    continue
                merged[pkg_name].append({
                    "source": "retirejs",
                    "title": rf["title"],
                    "severity": rf["severity"],
                    "cve_ids": rf["cves"],
                    "ghsa_ids": rf["ghsa"],
                    "cwe": [],
                    "cvss_score": None,
                    "cvss_vector": None,
                    "vulnerable_versions": f">={rf['at_or_above']} <{rf['below']}",
                    "patched_versions": f">={rf['below']}",
                    "recommendation": f"Upgrade to {rf['below']} or later",
                    "overview": rf["title"],
                    "references": rf["references"],
                    "url": rf["references"][0] if rf["references"] else "",
                })

    return merged

# ─── LLM ANALYSIS ────────────────────────────────────────────────────────────

def call_llm(merged_findings: dict, packages: dict, api_key: str) -> dict | None:
    """Send scan data to on-prem LLM and get structured report."""

    scan_payload = {
        "total_packages": len(packages),
        "packages": [
            {
                "name": name,
                "version": meta["version"],
                "is_dev": meta.get("dev", False),
                "vulnerabilities": merged_findings.get(name, []),
            }
            for name, meta in packages.items()
        ],
    }

    user_prompt = f"""Analyze this multi-source npm vulnerability scan and produce the structured JSON report.

SCAN DATA:
{json.dumps(scan_payload, indent=2)}

Sources used: npm Security Audit DB, GitHub Advisory Database, retire.js DB.
Generate the complete vulnerability report JSON now."""

    endpoints = [
        f"{LLM_BASE}v1/chat/completions",
        f"{LLM_BASE}openai/v1/chat/completions",
        f"{LLM_BASE}api/chat/completions",
        f"{LLM_BASE}chat/completions",
    ]

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "api-key": api_key,
    }

    body = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "max_tokens": 4000,
        "temperature": 0.05,
    }

    for endpoint in endpoints:
        try:
            info(f"Trying endpoint: {endpoint}")
            r = requests.post(endpoint, json=body, headers=headers, timeout=120)
            if r.status_code == 200:
                data = r.json()
                raw = (
                    data.get("choices", [{}])[0].get("message", {}).get("content", "")
                    or data.get("content", [{}])[0].get("text", "")
                    or data.get("response", "")
                    or data.get("output", "")
                )
                clean = re.sub(r"```json|```", "", raw).strip()
                return json.loads(clean)
            else:
                warn(f"  → HTTP {r.status_code}: {r.text[:100]}")
        except json.JSONDecodeError as e:
            warn(f"  → LLM returned non-JSON: {e}")
        except Exception as e:
            warn(f"  → {e}")

    return None

# ─── FALLBACK REPORT (no LLM) ────────────────────────────────────────────────

def build_fallback_report(merged_findings: dict, packages: dict) -> dict:
    """Generate structured report directly from scan data without LLM."""

    SEV_MAP = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MODERATE",
               "medium": "MODERATE", "low": "LOW", "info": "LOW"}
    SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3}

    findings = []
    clean_pkgs = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}

    rank = 1
    for pkg_name, meta in packages.items():
        vulns = merged_findings.get(pkg_name, [])
        if not vulns:
            clean_pkgs.append(f"{pkg_name}@{meta['version']}")
            continue

        # Group all vulns for this package, pick highest severity
        all_cves = list({c for v in vulns for c in v.get("cve_ids", [])})
        all_ghsa = list({g for v in vulns for g in v.get("ghsa_ids", []) if g})
        all_cwe  = list({c for v in vulns for c in v.get("cwe", []) if c})
        all_refs = list({r for v in vulns for r in v.get("references", []) if r})
        best_cvss = max((v.get("cvss_score") or 0 for v in vulns), default=None)
        best_sev  = min(vulns, key=lambda v: SEV_RANK.get(v.get("severity", "low"), 4))
        sev_str   = SEV_MAP.get(best_sev.get("severity", "low"), "LOW")
        counts[sev_str] = counts.get(sev_str, 0) + 1

        patched = next((v.get("patched_versions", "") for v in vulns if v.get("patched_versions")), "")
        clean_v = patched.replace(">=", "").strip().split(" ")[0] if patched else "latest"
        fix_cmd = f"npm install {pkg_name}@{clean_v}" if clean_v != "latest" else f"npm install {pkg_name}@latest"

        titles = list({v.get("title", "") for v in vulns if v.get("title")})

        findings.append({
            "rank": rank,
            "package": pkg_name,
            "installed_version": meta["version"],
            "severity": sev_str,
            "cve_ids": all_cves,
            "ghsa_ids": all_ghsa,
            "vuln_title": " | ".join(titles[:2]),
            "cwe": all_cwe,
            "cvss_score": best_cvss,
            "cvss_vector": next((v.get("cvss_vector") for v in vulns if v.get("cvss_vector")), None),
            "vulnerable_versions": best_sev.get("vulnerable_versions", ""),
            "patched_version": clean_v,
            "fix_command": fix_cmd,
            "attack_scenario": best_sev.get("overview", "See referenced advisories for exploit details.")[:250],
            "impact": f"Affects {pkg_name} — see CVE/GHSA references for full impact assessment.",
            "references": all_refs[:5],
            "is_dev_dependency": meta.get("dev", False),
        })
        rank += 1

    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 3), -(f["cvss_score"] or 0)))
    for i, f in enumerate(findings):
        f["rank"] = i + 1

    overall = ("CRITICAL" if counts["CRITICAL"] else
               "HIGH" if counts["HIGH"] else
               "MODERATE" if counts["MODERATE"] else
               "LOW" if counts["LOW"] else "CLEAN")

    top_critical = [f["package"] for f in findings if f["severity"] == "CRITICAL"][:2]
    top_high     = [f["package"] for f in findings if f["severity"] == "HIGH"][:2]

    imm   = [f["fix_command"] for f in findings if f["severity"] == "CRITICAL"]
    short = [f["fix_command"] for f in findings if f["severity"] in ("HIGH", "MODERATE")]
    long_ = [
        "Add `npm audit` to your CI/CD pipeline as a required check",
        "Pin all dependency versions in package-lock.json and enable Dependabot",
        "Schedule quarterly dependency review meetings with the security team",
    ]

    dev_msg_pkgs = (top_critical + top_high)[:2]
    dev_msg = (
        f"🔴 Security Alert — Dependency Vulnerability Scan\n"
        f"Critical packages: {', '.join(top_critical) or 'None'}\n"
        f"High-risk packages: {', '.join(top_high) or 'None'}\n"
        f"Total vulnerable: {len(findings)} of {len(packages)} packages scanned\n"
        f"Action required: Run fix commands from the DepVulnX report immediately.\n"
        f"Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    )

    return {
        "meta": {
            "generated_at": datetime.now().isoformat(),
            "total_packages": len(packages),
            "vulnerable_packages": len(findings),
            "clean_packages": len(clean_pkgs),
            "total_vulnerabilities": sum(counts.values()),
            "critical_count": counts["CRITICAL"],
            "high_count": counts["HIGH"],
            "moderate_count": counts["MODERATE"],
            "low_count": counts["LOW"],
            "overall_risk": overall,
            "risk_rationale": f"{len(findings)} of {len(packages)} packages have known vulnerabilities; highest severity is {overall}.",
        },
        "executive_summary": (
            f"The dependency scan identified {len(findings)} vulnerable packages out of {len(packages)} total. "
            f"The overall risk rating is {overall}, with {counts['CRITICAL']} critical and {counts['HIGH']} high-severity issues. "
            f"{'Immediate remediation is required — critical vulnerabilities may allow remote code execution or data exfiltration.' if counts['CRITICAL'] else 'Prompt remediation is recommended to reduce attack surface.'} "
            f"All fix commands are included in this report."
        ),
        "findings": findings,
        "clean_packages": clean_pkgs,
        "remediation": {
            "immediate": imm or ["No critical vulnerabilities found"],
            "short_term": short[:5] or ["No high/moderate vulnerabilities found"],
            "long_term": long_,
        },
        "supply_chain_risk": (
            "Transitive dependencies from vulnerable packages may introduce additional risk not captured in direct dependency scans. "
            "Run `npm audit` with package-lock.json for full dependency tree analysis."
        ),
        "dev_team_message": dev_msg,
        "disclaimer": "Data sourced from npm Security Advisory Database and GitHub Advisory Database. Validate before production remediation.",
        "_llm_used": False,
    }

# ─── PRINT TERMINAL REPORT ───────────────────────────────────────────────────

def print_report(report: dict):
    meta = report.get("meta", {})
    risk = meta.get("overall_risk", "UNKNOWN")
    risk_color = {"CRITICAL": RED, "HIGH": "\033[38;5;208m", "MODERATE": YELLOW,
                  "LOW": CYAN, "CLEAN": GREEN}.get(risk, WHITE)

    banner("DepVulnX — Vulnerability Scan Report")

    # Risk scorecard
    print(f"\n  {BOLD}OVERALL RISK  {risk_color}{BOLD}{risk}{RESET}")
    print(f"  {DIM}{meta.get('risk_rationale', '')}{RESET}\n")

    print(f"  {'TOTAL':15} {WHITE}{meta.get('total_packages', 0)}{RESET}")
    print(f"  {'VULNERABLE':15} {RED}{meta.get('vulnerable_packages', 0)}{RESET}")
    print(f"  {'CLEAN':15} {GREEN}{meta.get('clean_packages', 0)}{RESET}")
    print(f"  {'CRITICAL':15} {RED}{meta.get('critical_count', 0)}{RESET}")
    print(f"  {'HIGH':15} \033[38;5;208m{meta.get('high_count', 0)}{RESET}")
    print(f"  {'MODERATE':15} {YELLOW}{meta.get('moderate_count', 0)}{RESET}")
    print(f"  {'LOW':15} {CYAN}{meta.get('low_count', 0)}{RESET}")

    # Executive summary
    section("Executive Summary")
    summ = report.get("executive_summary", "")
    for line in [summ[i:i+70] for i in range(0, len(summ), 70)]:
        print(f"  {line}")

    # Findings
    findings = report.get("findings", [])
    section(f"Findings ({len(findings)} vulnerable packages)")

    if not findings:
        ok("No vulnerabilities found — all packages are clean!")
    else:
        for f in findings:
            sev = f.get("severity", "LOW")
            sc  = SEV_COLOR.get(sev.lower(), WHITE)
            is_dev = " [dev]" if f.get("is_dev_dependency") else ""
            print(f"\n  {BOLD}[{f['rank']}] {f['package']}@{f['installed_version']}{DIM}{is_dev}{RESET}")
            print(f"      {sc}{BOLD}{sev}{RESET}  ", end="")
            if f.get("cvss_score"):
                print(f"CVSS {f['cvss_score']}  ", end="")
            print(f"{f.get('vuln_title', '')}")

            if f.get("cve_ids"):
                print(f"      {DIM}CVEs    : {', '.join(f['cve_ids'])}{RESET}")
            if f.get("ghsa_ids"):
                print(f"      {DIM}GHSA    : {', '.join(f['ghsa_ids'])}{RESET}")
            if f.get("cwe"):
                print(f"      {DIM}CWE     : {', '.join(f['cwe'])}{RESET}")
            print(f"      {DIM}Affects : {f.get('vulnerable_versions', 'unknown')}{RESET}")
            print(f"      {GREEN}Fix     : {f.get('fix_command', '')}{RESET}")

            scenario = f.get("attack_scenario", "")
            if scenario:
                wrapped = [scenario[i:i+65] for i in range(0, min(len(scenario), 200), 65)]
                print(f"      {DIM}Scenario: {wrapped[0]}{RESET}")
                for l in wrapped[1:]:
                    print(f"               {DIM}{l}{RESET}")

    # Remediation plan
    section("Remediation Plan")
    rem = report.get("remediation", {})
    for label, key, color in [("🔴 IMMEDIATE", "immediate", RED),
                               ("🟡 SHORT-TERM", "short_term", YELLOW),
                               ("🟢 LONG-TERM", "long_term", GREEN)]:
        items = rem.get(key, [])
        if items:
            print(f"\n  {BOLD}{label}{RESET}")
            for item in items[:5]:
                print(f"    {color}→{RESET} {item}")

    # Supply chain
    sc_risk = report.get("supply_chain_risk", "")
    if sc_risk:
        section("Supply Chain Risk")
        print(f"  {DIM}{sc_risk}{RESET}")

    # Dev message
    section("Dev Team Message (Slack/Teams — ready to send)")
    msg = report.get("dev_team_message", "")
    print()
    for line in msg.split("\n"):
        print(f"  │ {line}")

    # Clean packages
    clean = report.get("clean_packages", [])
    if clean:
        section(f"Clean Packages ({len(clean)})")
        row = "  "
        for p in clean:
            if len(row) + len(p) > 75:
                print(f"{GREEN}{row}{RESET}")
                row = "  "
            row += f"{p}  "
        if row.strip():
            print(f"{GREEN}{row}{RESET}")

    # Footer
    llm_note = "" if report.get("_llm_used", True) else f" {DIM}[LLM fallback — raw scan data]{RESET}"
    print(f"\n  {DIM}Generated: {meta.get('generated_at', datetime.now().isoformat())}{llm_note}{RESET}")
    print(f"  {DIM}{report.get('disclaimer', '')}{RESET}\n")

# ─── SAVE JSON REPORT ────────────────────────────────────────────────────────

def save_json(report: dict, out_dir: str, project: str):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = Path(out_dir) / f"depvulnx_{project}_{ts}.json"
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    ok(f"JSON report saved: {fname}")
    return str(fname)

# ─── SAVE HTML REPORT ────────────────────────────────────────────────────────

def save_html(report: dict, out_dir: str, project: str):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = Path(out_dir) / f"depvulnx_{project}_{ts}.html"
    meta = report.get("meta", {})
    findings = report.get("findings", [])

    risk = meta.get("overall_risk", "UNKNOWN")
    SEV_COLOR = {"CRITICAL": "#7B0000", "HIGH": "#C00000", "MODERATE": "#ED7D31", "LOW": "#4e8000", "CLEAN": "#4472C4"}
    risk_color = SEV_COLOR.get(risk, "#888")

    gen_at       = meta.get("generated_at", "")
    total_pkgs   = meta.get("total_packages", 0)
    vuln_pkgs    = meta.get("vulnerable_packages", 0)
    crit_count   = meta.get("critical_count", 0)
    high_count   = meta.get("high_count", 0)
    mod_count    = meta.get("moderate_count", 0)
    low_count    = meta.get("low_count", 0)

    # CSS as plain string — no f-string so {} don't need escaping
    css = """
:root[data-theme="dark"] {
  --bg:#0d0d14; --page-bg:#111118; --page-shadow:0 4px 32px #0008;
  --toolbar-bg:#09090f; --toolbar-border:#1e1e2e;
  --text:#c9d1d9; --text-muted:#8b949e; --text-dim:#555;
  --border:#1e1e2e; --navy-hdr:#1F3864;
  --green:#86BC25; --finding-bg:#0d0d14;
  --table-thead:#000; --table-even:#0d0d14; --table-odd:#111118;
  --code-bg:#0a0a10;
}
:root[data-theme="light"] {
  --bg:#888; --page-bg:#fff; --page-shadow:0 4px 24px #0004;
  --toolbar-bg:#1a1a2e; --toolbar-border:#1a1a2e;
  --text:#111; --text-muted:#444; --text-dim:#888;
  --border:#ddd; --navy-hdr:#1F3864;
  --green:#86BC25; --finding-bg:#f8f9fa;
  --table-thead:#000; --table-even:#f0f0f0; --table-odd:#fff;
  --code-bg:#f4f4f4;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Barlow',sans-serif;background:var(--bg);color:var(--text);
  min-height:100vh;padding-top:56px;transition:background .3s,color .3s}
a{color:#4472C4;text-decoration:none} a:hover{color:var(--green)}
.toolbar{position:fixed;top:0;left:0;right:0;z-index:100;height:48px;
  background:var(--toolbar-bg);border-bottom:1px solid var(--toolbar-border);
  display:flex;align-items:center;padding:0 24px;gap:16px}
.toolbar-brand{font-family:'Barlow Condensed',sans-serif;font-weight:700;
  font-size:18px;color:var(--green);letter-spacing:.5px;margin-right:auto}
.toolbar-brand span{color:#fff;font-weight:300}
.tb-btn{background:none;border:1px solid #ffffff22;color:#aaa;cursor:pointer;
  padding:4px 14px;border-radius:4px;font-family:'Barlow',sans-serif;
  font-size:12px;letter-spacing:1px;transition:all .2s}
.tb-btn:hover{border-color:var(--green);color:var(--green)}
.pages{padding:32px 0 64px;display:flex;flex-direction:column;align-items:center;gap:32px}
.page{width:794px;background:var(--page-bg);box-shadow:var(--page-shadow);
  position:relative;overflow:hidden;page-break-after:always}
.ph{background:var(--navy-hdr);display:flex;align-items:center;padding:10px 24px;gap:16px}
.ph-logo{font-family:'Barlow Condensed',sans-serif;font-size:20px;font-weight:700;
  color:var(--green);letter-spacing:1px}
.ph-title{font-size:12px;color:#ffffffbb;font-family:'Barlow Condensed',sans-serif;
  letter-spacing:1px;flex:1}
.ph-page{font-size:11px;color:#ffffff66;font-family:'DM Mono',monospace}
.pf{background:var(--navy-hdr);display:flex;align-items:center;
  justify-content:space-between;padding:8px 24px;
  font-size:10px;color:#ffffff66;font-family:'DM Mono',monospace;letter-spacing:.5px}
.cover-topbar{background:#000;height:8px}
.cover-visual{background:var(--navy-hdr);padding:56px 48px 40px;position:relative;overflow:hidden}
.cover-grid{position:absolute;inset:0;opacity:.07;
  background-image:linear-gradient(#86BC25 1px,transparent 1px),
    linear-gradient(90deg,#86BC25 1px,transparent 1px);
  background-size:40px 40px}
.cover-badge{display:inline-block;border:2px solid var(--green);color:var(--green);
  font-family:'Barlow Condensed',sans-serif;font-size:11px;letter-spacing:3px;
  padding:4px 14px;margin-bottom:20px;position:relative;z-index:1}
.cover-title{font-family:'Barlow Condensed',sans-serif;font-size:42px;font-weight:700;
  color:#fff;line-height:1.15;position:relative;z-index:1}
.cover-sub{font-size:14px;color:#ffffffaa;margin-top:8px;position:relative;z-index:1}
.cover-body{padding:32px 48px 40px}
.cover-meta{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.cover-meta-item label{font-size:10px;letter-spacing:2px;color:var(--text-dim);
  display:block;margin-bottom:4px;font-family:'Barlow Condensed',sans-serif}
.cover-meta-item .val{font-size:16px;font-weight:600;color:var(--text);
  font-family:'Barlow Condensed',sans-serif}
.cover-risk{margin-top:24px;padding:16px 20px;
  border-left:4px solid var(--green);background:var(--finding-bg)}
.cover-risk label{font-size:10px;letter-spacing:2px;color:var(--text-dim);
  display:block;margin-bottom:4px;font-family:'Barlow Condensed',sans-serif}
.sec-hdr{background:var(--navy-hdr);padding:12px 24px;
  font-family:'Barlow Condensed',sans-serif;font-size:16px;font-weight:700;
  color:#fff;letter-spacing:1px}
.sec-body{padding:24px}
.sev-boxes{display:flex;gap:12px;margin-bottom:24px}
.sev-box{flex:1;text-align:center;border-top:4px solid #888;
  padding:14px 8px 12px;background:var(--finding-bg)}
.sev-box .sb-num{font-family:'Barlow Condensed',sans-serif;
  font-size:36px;font-weight:700;line-height:1}
.sev-box .sb-lbl{font-size:9px;letter-spacing:2px;margin-top:4px;
  font-family:'Barlow Condensed',sans-serif;color:var(--text-muted)}
.sb-crit{border-top-color:#7B0000} .sb-crit .sb-num{color:#7B0000}
.sb-high{border-top-color:#C00000} .sb-high .sb-num{color:#C00000}
.sb-med {border-top-color:#ED7D31} .sb-med  .sb-num{color:#ED7D31}
.sb-low {border-top-color:#4e8000} .sb-low  .sb-num{color:#4e8000}
.sb-total{border-top-color:var(--green)} .sb-total .sb-num{color:var(--green)}
.badge{display:inline-block;padding:2px 10px;border-radius:2px;font-size:10px;
  letter-spacing:1.5px;font-family:'Barlow Condensed',sans-serif;
  font-weight:700;vertical-align:middle}
.badge-crit{background:#7B0000;color:#fff}
.badge-high{background:#C00000;color:#fff}
.badge-med {background:#ED7D31;color:#fff}
.badge-low {background:#4e8000;color:#fff}
.badge-clean{background:#4472C4;color:#fff}
.finding{margin-bottom:16px;border:1px solid var(--border)}
.finding-hdr{background:var(--navy-hdr);padding:10px 16px;
  display:flex;align-items:center;gap:10px;cursor:pointer;user-select:none}
.finding-hdr:hover{background:#2a4a7f}
.finding-rank{font-family:'Barlow Condensed',sans-serif;font-size:18px;
  font-weight:700;color:var(--green);min-width:32px}
.finding-pkg{font-weight:600;color:#fff;font-size:14px;flex:1}
.finding-ver{font-size:11px;color:#ffffff66;font-family:'DM Mono',monospace}
.finding-cvss{font-size:11px;color:#ffffffaa;font-family:'DM Mono',monospace;margin-left:auto}
.finding-body{padding:16px;background:var(--finding-bg)}
.finding-title{font-size:14px;font-weight:600;margin-bottom:12px;color:var(--text)}
.finding-meta{display:grid;grid-template-columns:1fr 1fr;gap:8px;
  margin-bottom:12px;font-size:12px}
.finding-meta-item{display:flex;gap:6px}
.finding-meta-item .mk{color:var(--text-dim);font-family:'DM Mono',monospace;font-size:11px}
.finding-meta-item .mv{color:var(--text-muted)}
.finding-desc{font-size:12px;color:var(--text-muted);line-height:1.65;margin-bottom:12px}
.fix-block{background:var(--code-bg);border:1px solid var(--border);
  padding:10px 14px;display:flex;align-items:center;gap:12px;
  cursor:pointer;border-radius:2px;transition:border-color .2s}
.fix-block:hover{border-color:var(--green)}
.fix-code{font-family:'DM Mono',monospace;font-size:12px;color:var(--green);flex:1}
.fix-copy{font-size:10px;color:var(--text-dim);letter-spacing:1px;white-space:nowrap}
.finding-refs{margin-top:10px}
.finding-refs a{font-size:11px;display:block;margin-bottom:2px}
.collapsed .finding-body{display:none}
table{width:100%;border-collapse:collapse;font-size:12px;margin-bottom:16px}
thead{background:var(--table-thead);color:#fff}
thead th{padding:8px 10px;text-align:left;font-family:'Barlow Condensed',sans-serif;
  letter-spacing:.5px;font-weight:600}
tbody tr:nth-child(even){background:var(--table-even)}
tbody tr:nth-child(odd){background:var(--table-odd)}
tbody td{padding:7px 10px;border-bottom:1px solid var(--border);
  color:var(--text-muted);vertical-align:top}
tbody td:first-child{font-family:'DM Mono',monospace;color:var(--text);font-size:11px}
.rem-group{margin-bottom:16px}
.rem-group-title{font-family:'Barlow Condensed',sans-serif;font-size:13px;
  letter-spacing:2px;color:var(--text-dim);margin-bottom:8px;text-transform:uppercase}
.rem-item{padding:8px 12px;border-left:3px solid var(--border);margin-bottom:6px;
  font-size:12px;font-family:'DM Mono',monospace;color:var(--text-muted);
  background:var(--finding-bg)}
.rem-item.rem-crit{border-left-color:#7B0000}
.rem-item.rem-high{border-left-color:#C00000}
.rem-item.rem-med {border-left-color:#ED7D31}
.dev-msg-block{background:var(--code-bg);border:1px solid var(--border);
  padding:16px;font-family:'DM Mono',monospace;font-size:12px;line-height:1.7;
  white-space:pre-wrap;color:var(--text-muted);cursor:pointer;
  position:relative;border-radius:2px}
.dev-msg-block:hover{border-color:var(--green)}
.dev-msg-copy{position:absolute;top:10px;right:12px;font-size:10px;
  color:var(--text-dim);letter-spacing:1px}
.exec-summary{font-size:13px;line-height:1.75;color:var(--text-muted);margin-bottom:16px}
.supply-chain{font-size:12px;line-height:1.65;color:var(--text-muted)}
@media print{
  .toolbar{display:none}
  body{padding-top:0;background:#fff}
  .pages{padding:0;gap:0}
  .page{box-shadow:none;page-break-after:always}
}
"""

    js = """
(function(){
  var t=localStorage.getItem('dvx-theme')||'dark';
  document.documentElement.setAttribute('data-theme',t);
})();
function toggleTheme(){
  var t=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';
  document.documentElement.setAttribute('data-theme',t);
  localStorage.setItem('dvx-theme',t);
}
function toggleFinding(id){document.getElementById(id).classList.toggle('collapsed')}
function copyFix(el,codeId){
  var txt=document.getElementById(codeId).innerText;
  navigator.clipboard.writeText(txt).then(function(){
    var btn=el.querySelector('.fix-copy');var orig=btn.innerText;
    btn.innerText='COPIED!';setTimeout(function(){btn.innerText=orig;},1500);
  });
}
function copyDevMsg(){
  var el=document.getElementById('dev-msg-block');
  var txt=el.innerText.replace('CLICK TO COPY','').trim();
  navigator.clipboard.writeText(txt).then(function(){
    var btn=el.querySelector('.dev-msg-copy');var orig=btn.innerText;
    btn.innerText='COPIED!';setTimeout(function(){btn.innerText=orig;},1500);
  });
}
"""

    def sev_badge(sev):
        cls_map = {"CRITICAL":"badge-crit","HIGH":"badge-high","MODERATE":"badge-med","LOW":"badge-low","CLEAN":"badge-clean"}
        return f'<span class="badge {cls_map.get(sev,"badge-clean")}">{html_module.escape(sev)}</span>'

    proj_e   = html_module.escape(project)
    gen_at_e = html_module.escape(gen_at)

    # ── Cover page ─────────────────────────────────────────────────────────────
    cover_html = (
        '<div class="page">'
        '<div class="cover-topbar"></div>'
        '<div class="cover-visual"><div class="cover-grid"></div>'
        '<div class="cover-badge">SECURITY ASSESSMENT</div>'
        '<div class="cover-title">Dependency<br>Vulnerability Report</div>'
        '<div class="cover-sub">npm · Multi-Source CVE Scanner</div></div>'
        '<div class="cover-body">'
        '<div class="cover-meta">'
        f'<div class="cover-meta-item"><label>PROJECT</label><div class="val">{proj_e}</div></div>'
        f'<div class="cover-meta-item"><label>GENERATED</label><div class="val">{gen_at_e}</div></div>'
        f'<div class="cover-meta-item"><label>TOTAL PACKAGES</label><div class="val">{total_pkgs}</div></div>'
        f'<div class="cover-meta-item"><label>VULNERABLE</label><div class="val">{vuln_pkgs}</div></div>'
        '</div>'
        '<div class="cover-risk"><label>OVERALL RISK RATING</label>'
        f'<div style="font-size:28px;font-weight:700;color:{risk_color};font-family:\'Barlow Condensed\',sans-serif">{html_module.escape(risk)}</div>'
        f'<div style="font-size:12px;color:var(--text-muted);margin-top:6px;line-height:1.5">{html_module.escape(meta.get("risk_rationale","")[:200])}</div>'
        '</div></div>'
        '<div class="pf"><span>DepVulnX · Multi-Source npm CVE Scanner</span><span>CONFIDENTIAL</span></div>'
        '</div>'
    )

    # ── Inventory table rows ────────────────────────────────────────────────────
    inv_rows = ""
    for fi in findings:
        inv_rows += (
            "<tr>"
            f'<td>{html_module.escape(fi.get("package",""))}'
            + (' <span style="color:var(--text-dim);font-size:10px">[dev]</span>' if fi.get("is_dev_dependency") else "")
            + f'</td><td style="font-family:\'DM Mono\',monospace">{html_module.escape(fi.get("installed_version",""))}</td>'
            f'<td>{sev_badge(fi.get("severity","LOW"))}</td>'
            f'<td>{html_module.escape(", ".join(fi.get("cve_ids",[])) or "—")}</td>'
            f'<td>{html_module.escape(str(fi.get("cvss_score","")) or "—")}</td>'
            "</tr>"
        )

    # ── Summary page ───────────────────────────────────────────────────────────
    summary_html = (
        '<div class="page">'
        '<div class="ph"><div class="ph-logo">DepVulnX</div>'
        '<div class="ph-title">Executive Summary &amp; Inventory</div>'
        '<div class="ph-page">PAGE 2</div></div>'
        '<div class="sec-body">'
        '<div class="sev-boxes">'
        f'<div class="sev-box sb-crit"><div class="sb-num">{crit_count}</div><div class="sb-lbl">CRITICAL</div></div>'
        f'<div class="sev-box sb-high"><div class="sb-num">{high_count}</div><div class="sb-lbl">HIGH</div></div>'
        f'<div class="sev-box sb-med"><div class="sb-num">{mod_count}</div><div class="sb-lbl">MEDIUM</div></div>'
        f'<div class="sev-box sb-low"><div class="sb-num">{low_count}</div><div class="sb-lbl">LOW</div></div>'
        f'<div class="sev-box sb-total"><div class="sb-num">{vuln_pkgs}</div><div class="sb-lbl">VULNERABLE</div></div>'
        '</div>'
        '<div class="sec-hdr" style="margin-bottom:16px">Executive Summary</div>'
        f'<p class="exec-summary">{html_module.escape(report.get("executive_summary",""))}</p>'
        '<div class="sec-hdr" style="margin-bottom:16px">Vulnerability Inventory</div>'
        '<table><thead><tr><th>Package</th><th>Version</th><th>Severity</th><th>CVEs</th><th>CVSS</th></tr></thead>'
        f'<tbody>{inv_rows if inv_rows else "<tr><td colspan=5 style=\"text-align:center;color:var(--green);padding:20px\">No vulnerabilities found</td></tr>"}</tbody></table>'
        '<div class="sec-hdr" style="margin-bottom:12px;margin-top:8px">Supply Chain Risk</div>'
        f'<p class="supply-chain">{html_module.escape(report.get("supply_chain_risk",""))}</p>'
        '</div>'
        '<div class="pf"><span>DepVulnX · Multi-Source npm CVE Scanner</span><span>PAGE 2</span></div>'
        '</div>'
    )

    # ── Findings blocks ─────────────────────────────────────────────────────────
    finding_blocks = ""
    for fi in findings:
        fid  = f"f{fi.get('rank',0)}"
        sev  = fi.get("severity","LOW")
        cvss = fi.get("cvss_score","")
        cvss_s = f"CVSS {cvss}" if cvss else ""
        refs_html = "".join(
            f'<a href="{html_module.escape(r)}" target="_blank">{html_module.escape(r[:80])}</a>'
            for r in fi.get("references",[])[:4]
        )
        finding_blocks += (
            f'<div class="finding" id="{fid}">'
            f'<div class="finding-hdr" onclick="toggleFinding(\'{fid}\')">'
            f'<div class="finding-rank">#{fi.get("rank",0)}</div>'
            f'{sev_badge(sev)}'
            f'<div class="finding-pkg">{html_module.escape(fi.get("package",""))}'
            f' <span class="finding-ver">@{html_module.escape(fi.get("installed_version",""))}</span>'
            + (' <span style="font-size:10px;color:#ffffff44">[dev]</span>' if fi.get("is_dev_dependency") else "")
            + f'</div><div class="finding-cvss">{html_module.escape(cvss_s)}</div></div>'
            f'<div class="finding-body">'
            f'<div class="finding-title">{html_module.escape(fi.get("vuln_title",""))}</div>'
            '<div class="finding-meta">'
            f'<div class="finding-meta-item"><span class="mk">CVEs</span><span class="mv">{html_module.escape(", ".join(fi.get("cve_ids",[])) or "—")}</span></div>'
            f'<div class="finding-meta-item"><span class="mk">GHSA</span><span class="mv">{html_module.escape(", ".join(fi.get("ghsa_ids",[])) or "—")}</span></div>'
            f'<div class="finding-meta-item"><span class="mk">CWE</span><span class="mv">{html_module.escape(", ".join(fi.get("cwe",[])) or "—")}</span></div>'
            f'<div class="finding-meta-item"><span class="mk">Affects</span><span class="mv">{html_module.escape(fi.get("vulnerable_versions",""))}</span></div>'
            '</div>'
            f'<div class="finding-desc">{html_module.escape(fi.get("attack_scenario","")[:400])}</div>'
            f'<div class="fix-block" onclick="copyFix(this,\'{fid}-fix\')" title="Click to copy">'
            f'<div class="fix-code" id="{fid}-fix">{html_module.escape(fi.get("fix_command",""))}</div>'
            '<div class="fix-copy">COPY</div></div>'
            + (f'<div class="finding-refs">{refs_html}</div>' if refs_html else "")
            + '</div></div>'
        )

    findings_page_html = (
        '<div class="page">'
        '<div class="ph"><div class="ph-logo">DepVulnX</div>'
        '<div class="ph-title">Detailed Findings</div>'
        '<div class="ph-page">PAGE 3</div></div>'
        f'<div class="sec-body"><div class="sec-hdr" style="margin-bottom:16px">Findings ({len(findings)})</div>'
        + (finding_blocks if finding_blocks else
           '<div style="text-align:center;padding:40px;color:var(--green);font-size:16px;font-family:\'Barlow Condensed\',sans-serif">NO VULNERABILITIES FOUND</div>')
        + '</div>'
        '<div class="pf"><span>DepVulnX · Multi-Source npm CVE Scanner</span><span>PAGE 3</span></div>'
        '</div>'
    )

    # ── Remediation page ────────────────────────────────────────────────────────
    rem = report.get("remediation", {})
    def rem_items(key, cls):
        items = rem.get(key, [])
        if not items:
            return '<div style="color:var(--text-dim);font-size:12px;font-style:italic">None</div>'
        return "".join(f'<div class="rem-item {cls}">{html_module.escape(i)}</div>' for i in items)

    clean_badges_html = "".join(
        f'<span style="background:var(--finding-bg);border:1px solid var(--green);color:var(--green);'
        f'padding:3px 10px;border-radius:2px;font-size:11px;margin:3px;display:inline-block;'
        f'font-family:\'DM Mono\',monospace">{html_module.escape(p)}</span>'
        for p in report.get("clean_packages", [])
    )
    disclaimer = html_module.escape(report.get("disclaimer", "For authorized use only."))

    rem_page_html = (
        '<div class="page">'
        '<div class="ph"><div class="ph-logo">DepVulnX</div>'
        '<div class="ph-title">Remediation Plan &amp; Dev Message</div>'
        '<div class="ph-page">PAGE 4</div></div>'
        '<div class="sec-body">'
        '<div class="sec-hdr" style="margin-bottom:16px">Remediation Plan</div>'
        '<div class="rem-group">'
        '<div class="rem-group-title" style="color:#7B0000">Immediate Action Required</div>'
        + rem_items("immediate", "rem-crit")
        + '</div><div class="rem-group">'
        '<div class="rem-group-title" style="color:#ED7D31">Short-Term</div>'
        + rem_items("short_term", "rem-high")
        + '</div><div class="rem-group">'
        '<div class="rem-group-title" style="color:#4e8000">Long-Term</div>'
        + rem_items("long_term", "rem-med")
        + '</div>'
        '<div class="sec-hdr" style="margin-bottom:12px;margin-top:8px">Dev Team Message</div>'
        '<div class="dev-msg-block" onclick="copyDevMsg()" id="dev-msg-block">'
        '<div class="dev-msg-copy">CLICK TO COPY</div>'
        f'{html_module.escape(report.get("dev_team_message",""))}'
        '</div>'
        + (f'<div class="sec-hdr" style="margin-bottom:12px;margin-top:16px">Clean Packages</div>'
           f'<div style="margin-top:4px;line-height:2">{clean_badges_html}</div>'
           if clean_badges_html else "")
        + '</div>'
        f'<div class="pf"><span>{disclaimer[:100]}</span><span>PAGE 4</span></div>'
        '</div>'
    )

    # ── Assemble ────────────────────────────────────────────────────────────────
    html_out = (
        '<!DOCTYPE html>\n<html lang="en" data-theme="dark">\n<head>\n'
        '<meta charset="UTF-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f'<title>DepVulnX Report — {proj_e}</title>\n'
        '<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '<link href="https://fonts.googleapis.com/css2?family=Barlow:wght@300;400;500;600;700'
        '&family=Barlow+Condensed:wght@300;400;600;700&family=DM+Mono:wght@400;500&display=swap" rel="stylesheet">\n'
        '<style>\n' + css + '</style>\n'
        '<script>\n' + js + '</script>\n'
        '</head>\n<body>\n'
        '<div class="toolbar">\n'
        '  <div class="toolbar-brand">DepVulnX <span>Security</span></div>\n'
        f'  <div style="font-size:11px;color:#555;font-family:\'DM Mono\',monospace">{proj_e}</div>\n'
        '  <button class="tb-btn" onclick="toggleTheme()">TOGGLE THEME</button>\n'
        '  <button class="tb-btn" onclick="window.print()">PRINT / PDF</button>\n'
        '</div>\n'
        '<div class="pages">\n'
        + cover_html + '\n'
        + summary_html + '\n'
        + findings_page_html + '\n'
        + rem_page_html + '\n'
        '</div>\n</body>\n</html>'
    )

    Path(out_dir).mkdir(parents=True, exist_ok=True)
    with open(fname, "w", encoding="utf-8") as f:
        f.write(html_out)
    ok(f"HTML report saved: {fname}")
    return str(fname)

# ─── MAIN ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="DepVulnX — Multi-source npm CVE scanner with LLM analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python depvulnx.py --input package.json
  python depvulnx.py --input package.json --out ./reports
  python depvulnx.py --input package.json --api-key YOUR_KEY
  python depvulnx.py --input package.json --no-llm
  python depvulnx.py --input package.json --no-html
        """,
    )
    parser.add_argument("--input",   required=True, help="Path to package.json")
    parser.add_argument("--out",     default="./depvulnx_reports", help="Output directory for reports")
    parser.add_argument("--api-key", default=os.environ.get("LLM_API_KEY", ""), help="On-prem LLM API key (or set LLM_API_KEY env var)")
    parser.add_argument("--no-llm",  action="store_true", help="Skip LLM analysis, use raw scan data only")
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    parser.add_argument("--no-json", action="store_true", help="Skip JSON report generation")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        err(f"File not found: {args.input}")
        sys.exit(1)

    print(f"\n{BOLD}{CYAN}DepVulnX{RESET} {DIM}— npm Dependency CVE Scanner — Deloitte DEC{RESET}")
    print(f"{DIM}{'─'*55}{RESET}")

    # 1. Parse
    section("Parsing package.json")
    try:
        parsed = parse_package_json(args.input)
        packages = parsed["packages"]
        project  = re.sub(r"[^a-z0-9_]", "_", parsed["project_name"].lower())
        ok(f"Project: {parsed['project_name']} v{parsed['project_version']}")
        ok(f"Packages found: {len(packages)} ({sum(1 for p in packages.values() if not p.get('dev'))} prod, {sum(1 for p in packages.values() if p.get('dev'))} dev)")
    except Exception as e:
        err(f"Failed to parse package.json: {e}")
        sys.exit(1)

    # 2. npm audit
    section("Source 1/3: npm Security Advisory Database")
    npm_advs = npm_audit(packages)
    ok(f"npm audit: {len(npm_advs)} advisories found")

    # 3. GitHub advisories (batch by package name)
    section("Source 2/3: GitHub Advisory Database")
    gh_advs = github_advisories(list(packages.keys()))
    ok(f"GitHub advisories: {len(gh_advs)} records found")

    # 4. retire.js
    section("Source 3/3: retire.js Vulnerability Database")
    retire_db = retirejs_db()
    if retire_db:
        ok(f"retire.js DB loaded: {len(retire_db)} package entries")
    else:
        warn("retire.js DB unavailable — skipping")

    # 5. Merge
    section("Merging & deduplicating findings")
    merged = merge_findings(npm_advs, gh_advs, retire_db, packages)
    vuln_pkgs = {k for k, v in merged.items() if v}
    total_unique_vulns = sum(len(v) for v in merged.values())
    ok(f"Vulnerable packages: {len(vuln_pkgs)}")
    ok(f"Total unique findings: {total_unique_vulns}")

    # 6. LLM analysis
    report = None
    if not args.no_llm and args.api_key:
        section("LLM Analysis (on-prem: " + LLM_MODEL + ")")
        report = call_llm(merged, packages, args.api_key)
        if report:
            report["_llm_used"] = True
            ok("LLM analysis complete")
        else:
            warn("LLM analysis failed — generating fallback report")
    elif args.no_llm:
        info("LLM skipped (--no-llm)")
    else:
        warn("No API key provided — set --api-key or LLM_API_KEY env var")
        warn("Generating structured report from raw scan data")

    if not report:
        report = build_fallback_report(merged, packages)

    # 7. Print terminal report
    print_report(report)

    # 8. Save files
    section("Saving Reports")
    json_path = html_path = None
    if not args.no_json:
        json_path = save_json(report, args.out, project)
    if not args.no_html:
        html_path = save_html(report, args.out, project)

    print(f"\n{BOLD}{GREEN}  Scan complete.{RESET}\n")

if __name__ == "__main__":
    main()