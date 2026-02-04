from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

SEV_WEIGHT = {"info": 0, "low": 20, "medium": 50, "high": 80, "critical": 100}

OWASP_2021 = {
    "A01:2021-Broken Access Control": ["Access Control", "AuthZ", "IDOR"],
    "A02:2021-Cryptographic Failures": ["TLS", "Cookie", "Crypto", "Secrets"],
    "A03:2021-Injection": ["SQLi", "XSS", "Injection"],
    "A04:2021-Insecure Design": ["Design"],
    "A05:2021-Security Misconfiguration": ["Headers", "Misconfig/Vuln", "Exposure", "Service", "Web"],
    "A06:2021-Vulnerable and Outdated Components": ["CVE"],
    "A07:2021-Identification and Authentication Failures": ["AuthN"],
    "A08:2021-Software and Data Integrity Failures": ["Integrity"],
    "A09:2021-Security Logging and Monitoring Failures": ["Logging"],
    "A10:2021-Server-Side Request Forgery (SSRF)": ["SSRF"],
}

@dataclass
class Finding:
    key: str
    title: str
    category: str
    severity: str
    status: str          # CONFIRMED / INDICATOR
    score: int
    url: str
    sources: List[str]
    confidence: str      # HIGH/MED/LOW
    evidence: Dict[str, Any]
    recommendation: str

def _sha_key(*parts: str) -> str:
    return sha1(("|".join(parts)).encode("utf-8", errors="ignore")).hexdigest()[:16]

def _normalize_sev(s: str) -> str:
    s = (s or "").strip().lower()
    for k in ["critical", "high", "medium", "low", "info"]:
        if k in s:
            return k
    if s.startswith("informational"):
        return "info"
    return "info"

def _same_host(url: str, host: str) -> bool:
    try:
        return (urlparse(url).hostname or "") == host
    except Exception:
        return False

def classify_and_correlate(
    final_url: str,
    scope_host: str,
    host_only: bool,
    correlation_required: int,
    nuclei_items: List[Dict[str, Any]],
    zap_alerts: List[Dict[str, Any]],
    header_audit: Dict[str, Any],
    exposure: Dict[str, Any],
    nmap_info: Dict[str, Any],
) -> List[Finding]:
    bucket: Dict[str, Finding] = {}

    def upsert(f: Finding) -> None:
        if f.key in bucket:
            ex = bucket[f.key]
            for s in f.sources:
                if s not in ex.sources:
                    ex.sources.append(s)
            # severity upgrade if needed
            order = ["info", "low", "medium", "high", "critical"]
            if order.index(f.severity) > order.index(ex.severity):
                ex.severity = f.severity
            ex.evidence.update({f"merge_{s}": f.evidence for s in f.sources})
        else:
            bucket[f.key] = f

    # Nuclei => generally strong evidence for CVEs/misconfig
    for it in nuclei_items:
        info = it.get("info", {}) or {}
        name = info.get("name") or it.get("template") or "nuclei finding"
        sev = _normalize_sev(info.get("severity") or it.get("severity") or "info")
        matched = it.get("matched-at") or it.get("matched_at") or it.get("host") or final_url
        cve = (info.get("classification", {}) or {}).get("cve-id")
        cat = "CVE" if cve else "Misconfig/Vuln"

        key = _sha_key("nuclei", str(name), str(matched))
        base = SEV_WEIGHT.get(sev, 0)
        status = "CONFIRMED" if sev in ("high", "critical") else "INDICATOR"
        upsert(Finding(
            key=key,
            title=str(name),
            category=cat,
            severity=sev,
            status=status,
            score=base,
            url=str(matched),
            sources=["nuclei"],
            confidence="HIGH" if sev in ("high", "critical") else "MED",
            evidence={"nuclei": it},
            recommendation="Validate and patch/fix configuration appropriately."
        ))

    # ZAP baseline (passive) => indicators, low false positives
    for a in zap_alerts:
        title = a.get("alert", "ZAP Alert")
        sev = _normalize_sev(a.get("riskdesc", "info"))
        u = a.get("url") or final_url
        if host_only and not _same_host(u, scope_host):
            continue
        low = str(title).lower()
        if "xss" in low:
            cat = "XSS"
        elif "sql" in low:
            cat = "SQLi"
        else:
            cat = "Web"

        key = _sha_key("zap", cat, str(title), str(u))
        base = SEV_WEIGHT.get(sev, 0)
        upsert(Finding(
            key=key,
            title=str(title),
            category=cat,
            severity=sev,
            status="INDICATOR",
            score=base,
            url=str(u),
            sources=["zap"],
            confidence="MED" if sev in ("medium", "high") else "LOW",
            evidence={"zap": {"riskdesc": a.get("riskdesc"), "desc": a.get("desc"), "solution": a.get("solution"), "otherinfo": a.get("otherinfo")}},
            recommendation="Review evidence and verify safely (passive indicator by default)."
        ))

    # Headers audit (custom, deterministic)
    missing = header_audit.get("missing", []) or []
    if missing:
        sev = "medium" if "Content-Security-Policy" in missing else "low"
        key = _sha_key("custom", "headers", ",".join(sorted(missing)), scope_host)
        upsert(Finding(
            key=key,
            title="Missing security headers",
            category="Headers",
            severity=sev,
            status="CONFIRMED",
            score=SEV_WEIGHT.get(sev, 0),
            url=final_url,
            sources=["custom"],
            confidence="HIGH",
            evidence={"missing": missing, "notes": header_audit.get("notes", []), "present": list((header_audit.get("present") or {}).keys())},
            recommendation="Add/adjust security headers (CSP/HSTS/etc.) based on app needs."
        ))

    # Exposure hits (custom, deterministic)
    for h in (exposure.get("hits", []) or []):
        u = h.get("url", final_url)
        if host_only and not _same_host(u, scope_host):
            continue
        p = urlparse(u).path
        sev = "high" if p in ("/.env", "/.git/HEAD") else "medium"
        key = _sha_key("custom", "exposure", str(u))
        upsert(Finding(
            key=key,
            title=f"Potential sensitive file exposed: {p}",
            category="Exposure",
            severity=sev,
            status="CONFIRMED",
            score=SEV_WEIGHT.get(sev, 0),
            url=str(u),
            sources=["custom"],
            confidence="HIGH",
            evidence={"status": h.get("status"), "content_length": h.get("content_length")},
            recommendation="Block access to sensitive files; harden server routing and access control."
        ))

    # Nmap services (informational, deterministic)
    open_services = (nmap_info or {}).get("open_services", []) or []
    if open_services:
        key = _sha_key("nmap", "services", scope_host)
        upsert(Finding(
            key=key,
            title="Open services detected (Nmap)",
            category="Service",
            severity="info",
            status="CONFIRMED",
            score=5,
            url=scope_host,
            sources=["nmap"],
            confidence="HIGH",
            evidence={"open_services": open_services},
            recommendation="Reduce attack surface: only expose required ports/services."
        ))

    # Correlation + score + upgrade
    for f in bucket.values():
        corr = len(set(f.sources))
        f.score = min(100, f.score + (corr - 1) * 10)
        if corr >= correlation_required and f.status != "CONFIRMED":
            f.status = "CONFIRMED"
            f.confidence = "HIGH" if f.severity in ("high", "critical") else "MED"

    return sorted(bucket.values(), key=lambda x: (x.score, SEV_WEIGHT.get(x.severity, 0)), reverse=True)

def build_html_report(target: str, findings: List[Finding], soc_meta: Dict[str, Any]) -> str:
    def esc(s: str) -> str:
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    rows = []
    for f in findings:
        rows.append(f"""
<tr>
  <td class="sev {esc(f.severity)}">{esc(f.severity.upper())}</td>
  <td class="st {esc(f.status.lower())}">{esc(f.status)}</td>
  <td>{esc(f.category)}</td>
  <td><b>{esc(f.title)}</b><br><span class="muted">{esc(f.url)}</span></td>
  <td>{esc(", ".join(f.sources))}</td>
  <td class="score">{f.score}</td>
</tr>
""".strip())

    excerpt = json.dumps(soc_meta, indent=2, ensure_ascii=False)[:8000]
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<title>alen report - {esc(target)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;margin:24px;background:#0b0f14;color:#e8eef7;}}
h1{{margin:0 0 6px 0;}}
.muted{{color:#a8b3c7;font-size:12px;}}
.card{{background:#101826;border:1px solid #1f2a3a;border-radius:14px;padding:16px;margin:14px 0;}}
table{{width:100%;border-collapse:collapse;}}
th,td{{border-bottom:1px solid #1f2a3a;padding:10px;vertical-align:top;}}
th{{text-align:left;color:#cfe0ff;font-weight:700;}}
.sev{{font-weight:800;font-size:12px;}}
.sev.critical{{color:#ff6b6b;}} .sev.high{{color:#ffb86b;}} .sev.medium{{color:#ffd66b;}} .sev.low{{color:#77dd77;}} .sev.info{{color:#8aa2ff;}}
.st{{font-weight:800;font-size:12px;}}
.st.confirmed{{color:#7CFFB2;}} .st.indicator{{color:#8aa2ff;}}
.score{{text-align:right;font-weight:800;}}
pre{{white-space:pre-wrap;background:#0b1220;border:1px solid #1f2a3a;border-radius:12px;padding:12px;overflow:auto;}}
.small{{font-size:12px;line-height:1.4}}
</style>
</head>
<body>
  <h1>alen report</h1>
  <div class="muted">{esc(datetime.now().isoformat(timespec="seconds"))} • Target: {esc(target)}</div>

  <div class="card">
    <h2>Executive summary</h2>
    <div class="small">
      Total reported: <b>{len(findings)}</b> • Confirmed: <b>{sum(1 for f in findings if f.status=="CONFIRMED")}</b> •
      Indicators: <b>{sum(1 for f in findings if f.status=="INDICATOR")}</b>
    </div>
  </div>

  <div class="card">
    <h2>Findings (dedup + correlation)</h2>
    <table>
      <thead><tr><th>Severity</th><th>Status</th><th>Category</th><th>Title / URL</th><th>Sources</th><th style="text-align:right">Score</th></tr></thead>
      <tbody>{"".join(rows)}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>SOC quick report (JSON excerpt)</h2>
    <pre>{esc(excerpt)}</pre>
    <div class="muted">Full SOC JSON saved as soc-quick.json</div>
  </div>
</body>
</html>
"""

def build_attack_surface_mermaid(soc: Dict[str, Any], findings: List[Finding]) -> str:
    # Mermaid graph for GitHub rendering
    target = soc.get("http_probe", {}).get("final_url") or soc.get("target") or "target"
    host = urlparse(target).hostname or "host"
    nodes = [f'  Internet["Internet"] --> App["{host}"]']
    # services
    open_services = soc.get("nmap", {}) and (soc.get("nmap_info", {}) if isinstance(soc.get("nmap_info", {}), dict) else {})
    # add categories
    cat_counts: Dict[str, int] = {}
    for f in findings:
        cat_counts[f.category] = cat_counts.get(f.category, 0) + 1
    for cat, cnt in sorted(cat_counts.items(), key=lambda x: (-x[1], x[0])):
        nid = cat.replace("/", "_").replace(" ", "_")
        nodes.append(f'  App --> {nid}["{cat} ({cnt})"]')
    return "```mermaid\ngraph TD\n" + "\n".join(nodes) + "\n```\n"

def _map_owasp_for_finding(f: Finding) -> List[str]:
    hits = []
    for owasp, cats in OWASP_2021.items():
        if f.category in cats:
            hits.append(owasp)
        else:
            # injection categories
            if f.category in ("XSS", "SQLi") and "A03:2021-Injection" == owasp:
                hits.append(owasp)
    return sorted(set(hits))

def build_owasp_mapping(findings: List[Finding]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    mapping: Dict[str, List[str]] = {}
    for f in findings:
        o = _map_owasp_for_finding(f)
        mapping[f.key] = o
        for k in o:
            counts[k] = counts.get(k, 0) + 1

    # markdown table
    md = ["# OWASP Top 10 (2021) mapping\n", "## Summary\n"]
    for k, v in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        md.append(f"- **{k}**: {v}")
    md.append("\n## Findings mapping\n")
    md.append("| Severity | Status | Category | Title | OWASP |\n|---|---|---|---|---|")
    for f in findings[:200]:
        o = ", ".join(mapping.get(f.key, [])) or "-"
        md.append(f"| {f.severity.upper()} | {f.status} | {f.category} | {f.title} | {o} |")

    out = {"counts": counts, "by_finding_key": mapping, "_md": "\n".join(md) + "\n"}
    return out

def build_verification_checklist(findings: List[Finding]) -> str:
    lines = ["# Manual Verification Checklist (per finding)\n",
             "> Tujuan: memastikan minim false positive. Checklist ini membantu verifikasi manual berbasis bukti.\n"]
    for idx, f in enumerate(findings, start=1):
        lines.append(f"---\n## {idx}) {f.title}\n")
        lines.append(f"- Key: `{f.key}`\n- Category: **{f.category}**\n- Severity: **{f.severity.upper()}**\n- Status: **{f.status}**\n- URL: `{f.url}`\n- Sources: {', '.join(f.sources)}\n")
        steps = []
        evidence = []
        if f.category in ("XSS",):
            steps = [
                "Pastikan parameter/input benar-benar direfleksikan di response.",
                "Cek konteks refleksi (HTML body / attribute / JS string).",
                "Cek encoding/escaping (HTML entities, JS escaping).",
                "Cek CSP dan apakah memitigasi eksekusi.",
                "Pastikan bukan halaman error/redirect yang menipu."
            ]
            evidence = ["Capture request/response (dari proxy/log).", "Screenshot browser (context).", "Response headers (CSP, content-type)."]
        elif f.category in ("SQLi",):
            steps = [
                "Pastikan indikator bukan error generik/stacktrace palsu.",
                "Cek apakah response berubah konsisten untuk variasi input 'aman' (tanpa payload agresif).",
                "Validasi query parameter/endpoint benar-benar memengaruhi backend.",
                "Konfirmasi dengan log aplikasi/DB (jika akses internal tersedia)."
            ]
            evidence = ["Request/response pair", "App logs (jika tersedia)", "DB logs (jika tersedia)"]
        elif f.category in ("Headers",):
            steps = [
                "Konfirmasi header hilang pada halaman utama dan endpoint sensitif.",
                "Konfirmasi tidak ada header set di reverse proxy/CDN.",
                "Uji dampak: clickjacking (X-Frame-Options), MIME sniffing, referer policy."
            ]
            evidence = ["Response headers dari beberapa endpoint", "Konfigurasi proxy/CDN (jika ada)"]
        elif f.category in ("Exposure",):
            steps = [
                "Konfirmasi endpoint benar-benar bisa diakses tanpa auth.",
                "Pastikan isi file sensitif tidak ter-cache publik.",
                "Cari root cause (misrouting, misconfig web server)."
            ]
            evidence = ["HTTP status & length", "Screenshot/headers cache-control", "Server config snippet (jika ada)"]
        elif f.category in ("CVE", "Misconfig/Vuln"):
            steps = [
                "Baca template/ID temuan (CVE/misconfig) dan verifikasi versi komponen.",
                "Konfirmasi endpoint yang terdeteksi benar-benar milik aplikasi.",
                "Tentukan mitigasi: patch, config, WAF rule (jika relevan)."
            ]
            evidence = ["Versi komponen (banner/headers/build info)", "Link patch notes/vendor advisory (manual)", "Config evidence"]
        else:
            steps = [
                "Kumpulkan bukti request/response dan pastikan konsisten.",
                "Pastikan scope sesuai dan bukan third-party domain."
            ]
            evidence = ["Request/response", "Screenshot", "Config scope"]

        lines.append("### Verification steps\n")
        for s in steps:
            lines.append(f"- [ ] {s}")
        lines.append("\n### Evidence to collect\n")
        for e in evidence:
            lines.append(f"- [ ] {e}")
        lines.append("\n### Final verdict\n- [ ] CONFIRMED\n- [ ] FALSE POSITIVE\n- [ ] NEEDS MORE INFO\n")
    return "\n".join(lines) + "\n"

def build_risk_score(app: str, findings: List[Finding], soc: Dict[str, Any]) -> Dict[str, Any]:
    # Simple, explainable model:
    # score = weighted sum by severity of CONFIRMED issues + partial weight for INDICATOR
    high = sum(1 for f in findings if f.severity == "high" and f.status == "CONFIRMED")
    critical = sum(1 for f in findings if f.severity == "critical" and f.status == "CONFIRMED")
    medium = sum(1 for f in findings if f.severity == "medium" and f.status == "CONFIRMED")
    low = sum(1 for f in findings if f.severity == "low" and f.status == "CONFIRMED")
    ind = sum(1 for f in findings if f.status == "INDICATOR")

    base = critical * 25 + high * 18 + medium * 10 + low * 4 + min(ind, 10) * 1
    # Attack surface factor: open services + exposure hits + missing headers
    exposure_hits = len((soc.get("exposures", {}) or {}).get("hits", []) or [])
    missing_headers = len((soc.get("header_audit", {}) or {}).get("missing", []) or [])
    open_services = 0
    # we don't persist nmap_info into soc; best effort from finding category "Service"
    open_services = sum(1 for f in findings if f.category == "Service")
    factor = 1.0 + min(0.5, (exposure_hits * 0.1 + missing_headers * 0.03 + open_services * 0.05))
    score = int(min(100, round(base * factor)))

    if score <= 20:
        rating = "LOW"
    elif score <= 50:
        rating = "MEDIUM"
    elif score <= 80:
        rating = "HIGH"
    else:
        rating = "CRITICAL"

    reasons = []
    if critical: reasons.append(f"{critical} critical confirmed")
    if high: reasons.append(f"{high} high confirmed")
    if exposure_hits: reasons.append(f"{exposure_hits} exposure hits")
    if missing_headers: reasons.append(f"{missing_headers} missing security headers")
    if ind: reasons.append(f"{ind} indicators (verify)")

    return {
        "app": app,
        "risk_score": score,
        "rating": rating,
        "breakdown": {"critical": critical, "high": high, "medium": medium, "low": low, "indicator": ind},
        "attack_surface_factor": round(factor, 2),
        "reasons": reasons[:8],
        "note": "Score is a prioritization aid. Always validate indicators and consider business context."
    }

def build_trend_report(baseline_dir: Path, current_dir: Path) -> str:
    base_f = baseline_dir / "findings.json"
    cur_f = current_dir / "findings.json"
    if not base_f.exists() or not cur_f.exists():
        return "# Trend Report\n\nBaseline/current findings.json not found.\n"

    base = json.loads(base_f.read_text(encoding="utf-8", errors="ignore"))
    cur = json.loads(cur_f.read_text(encoding="utf-8", errors="ignore"))

    def keyset(items):
        out = {}
        for it in items:
            k = it.get("key")
            if k:
                out[k] = it
        return out

    b = keyset(base)
    c = keyset(cur)

    fixed = sorted([k for k in b.keys() if k not in c])
    new = sorted([k for k in c.keys() if k not in b])
    still = sorted([k for k in c.keys() if k in b])

    def fmt_item(it):
        return f"- **{it.get('severity','').upper()}** / {it.get('status')} — {it.get('title')} — `{it.get('url')}`"

    lines = ["# Security Trend Report (scan1 vs scan2)\n"]
    lines.append(f"- Baseline: `{baseline_dir}`")
    lines.append(f"- Current: `{current_dir}`\n")
    lines.append("## Changes\n")
    lines.append(f"✅ Fixed: **{len(fixed)}**")
    for k in fixed[:20]:
        lines.append(fmt_item(b[k]))
    if len(fixed) > 20:
        lines.append(f"- …and {len(fixed)-20} more fixed")
    lines.append("")
    lines.append(f"🆕 New: **{len(new)}**")
    for k in new[:20]:
        lines.append(fmt_item(c[k]))
    if len(new) > 20:
        lines.append(f"- …and {len(new)-20} more new")
    lines.append("")
    lines.append(f"➖ Still present: **{len(still)}**")
    for k in still[:20]:
        lines.append(fmt_item(c[k]))
    if len(still) > 20:
        lines.append(f"- …and {len(still)-20} more still present")

    # Simple metrics
    def stats(items):
        conf = sum(1 for it in items if it.get("status") == "CONFIRMED")
        ind = sum(1 for it in items if it.get("status") == "INDICATOR")
        return len(items), conf, ind

    b_total, b_conf, b_ind = stats(base)
    c_total, c_conf, c_ind = stats(cur)
    lines.append("\n## Metrics\n")
    lines.append(f"- Total findings: {b_total} → {c_total}")
    lines.append(f"- Confirmed: {b_conf} → {c_conf}")
    lines.append(f"- Indicators: {b_ind} → {c_ind}")

    return "\n".join(lines) + "\n"
