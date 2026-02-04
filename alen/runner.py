from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import asdict
from datetime import datetime
from hashlib import sha1
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
import yaml
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from .reporting import (
    Finding,
    classify_and_correlate,
    build_html_report,
    build_attack_surface_mermaid,
    build_owasp_mapping,
    build_verification_checklist,
    build_risk_score,
    build_trend_report,
)

console = Console()

EYE = r"""
      ,ggggggggggg,
   ,gg:::::::::::::gg,
 ,g:::::::::::::::::::g,
,g::::::g::::g::::::g::g,
g:::::::ggggg:::::::g::g
g:::::::::::::::::::g::g   ALEN • Authorized Web Audit (low FP)
g::::::ggggg:::::::g::g    evidence-first • correlation • scope tight
,g:::::g::::g::::::g,g
 ,g:::::::::::::::::g,
  ,gg:::::::::::::gg,
     ,ggggggggggg,
"""

SEC_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

LIGHT_EXPOSURE_PATHS = [
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/.git/HEAD",
    "/.env",
]

def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None

def ts() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")

def normalize_target(t: str) -> str:
    t = (t or "").strip()
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    return t

def host_of(url: str) -> str:
    return urlparse(url).hostname or ""

def same_host(url: str, host: str) -> bool:
    try:
        return (urlparse(url).hostname or "") == host
    except Exception:
        return False

def should_exclude(url: str, exclude_paths: List[str]) -> bool:
    p = urlparse(url).path or "/"
    return any(p.startswith(x) for x in exclude_paths if x)

def run_cmd(cmd: List[str], cwd: Optional[Path] = None, timeout: Optional[int] = None) -> Tuple[int, str, str]:
    p = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout
    )
    return p.returncode, p.stdout, p.stderr

def make_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": "alen/2.0 (authorized audit)"})
    return s

def load_policy(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}

def http_probe(session: requests.Session, url: str, timeout: int, max_redirects: int) -> Dict[str, Any]:
    out: Dict[str, Any] = {"input": url}
    try:
        r = session.get(url, timeout=timeout, allow_redirects=True)
        if len(getattr(r, "history", [])) > max_redirects:
            out["warning"] = f"Redirect chain too long ({len(r.history)}) > max_redirects ({max_redirects})"
        out["final_url"] = r.url
        out["status_code"] = r.status_code
        out["headers"] = dict(r.headers)
        out["redirects"] = [h.url for h in r.history] if getattr(r, "history", None) else []
    except Exception as e:
        out["error"] = str(e)
    return out

def check_headers(session: requests.Session, url: str, timeout: int) -> Dict[str, Any]:
    res = {"missing": [], "present": {}, "cookies": [], "notes": []}
    try:
        r = session.get(url, timeout=timeout, allow_redirects=True)
    except Exception as e:
        res["error"] = str(e)
        return res

    hdrs = r.headers
    for h in SEC_HEADERS:
        v = hdrs.get(h)
        if v:
            res["present"][h] = v
        else:
            res["missing"].append(h)

    set_cookies: List[str] = []
    if "Set-Cookie" in hdrs:
        set_cookies.append(hdrs.get("Set-Cookie", ""))

    try:
        raw = r.raw.headers.get_all("Set-Cookie")  # type: ignore[attr-defined]
        if raw:
            set_cookies = list(raw)
    except Exception:
        pass

    def parse_cookie(sc: str) -> Dict[str, Any]:
        parts = [p.strip() for p in sc.split(";")]
        attrs = set(p.lower() for p in parts[1:])
        return {
            "cookie": parts[0],
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), None),
        }

    res["cookies"] = [parse_cookie(c) for c in set_cookies if c]

    if url.startswith("https://") and "Strict-Transport-Security" not in res["present"]:
        res["notes"].append("HSTS missing (enable after confirming HTTPS-only).")
    if "Content-Security-Policy" not in res["present"]:
        res["notes"].append("CSP missing (reduces XSS impact; tailor to app).")
    return res

def light_exposures(session: requests.Session, base_url: str, scope_host: str, host_only: bool,
                    exclude_paths: List[str], timeout: int) -> Dict[str, Any]:
    out = {"checked": [], "hits": []}
    for p in LIGHT_EXPOSURE_PATHS:
        u = urljoin(base_url.rstrip("/") + "/", p.lstrip("/"))
        if host_only and not same_host(u, scope_host):
            continue
        if should_exclude(u, exclude_paths):
            continue
        try:
            r = session.get(u, timeout=timeout, allow_redirects=True)
            out["checked"].append({"url": u, "status": r.status_code})
            if r.status_code in (200, 206):
                out["hits"].append({"url": r.url, "status": r.status_code, "content_length": len(r.content)})
        except Exception as e:
            out["checked"].append({"url": u, "error": str(e)})
    return out

def parse_nuclei_jsonl(path: Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except Exception:
            continue
    return items

def parse_zap_json(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return []
    alerts: List[Dict[str, Any]] = []
    for site in data.get("site", []):
        for a in site.get("alerts", []) or []:
            alerts.append(a)
    return alerts

def parse_nmap(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    txt = path.read_text(encoding="utf-8", errors="ignore")
    open_lines = []
    for line in txt.splitlines():
        if "/tcp" in line and " open " in line:
            open_lines.append(line.strip())
    return {"open_services": open_lines, "raw_tail": "\n".join(txt.splitlines()[-160:])}

def make_layout(status_lines: List[str], summary_lines: List[str]) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=10),
        Layout(name="body"),
        Layout(name="footer", size=6),
    )
    layout["body"].split_row(
        Layout(name="left", ratio=2),
        Layout(name="right", ratio=3),
    )
    layout["header"].update(Panel.fit(Text(EYE, style="cyan"), border_style="cyan"))
    layout["left"].update(Panel("\n".join(status_lines) or "…", title="Status", border_style="blue"))
    layout["right"].update(Panel("\n".join(summary_lines) or "…", title="Config & Live Summary", border_style="green"))
    layout["footer"].update(Panel("Tip: gunakan --baseline <report_dir> untuk trend • gunakan --strict untuk CONFIRMED saja", border_style="magenta"))
    return layout

def run_alen(
    policy_path: Path,
    target_override: Optional[str],
    outdir_override: Optional[Path],
    strict_override: Optional[bool],
    disable_zap: bool,
    disable_nuclei: bool,
    disable_nmap: bool,
    baseline_dir: Optional[Path],
) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    target = normalize_target(target_override or policy.get("target") or "")
    if not target or target == "https://":
        raise SystemExit("Target kosong. Isi alen.yml atau pakai --target.")

    scope = policy.get("scope", {}) or {}
    scan = policy.get("scan", {}) or {}
    nuclei_cfg = policy.get("nuclei", {}) or {}
    http_cfg = policy.get("http", {}) or {}
    rep_cfg = policy.get("report", {}) or {}

    host_only = bool(scope.get("host_only", True))
    max_redirects = int(scope.get("max_redirects", 5))
    exclude_paths = list(scope.get("exclude_paths", []) or [])

    run_nuclei = bool(scan.get("run_nuclei", True)) and (not disable_nuclei)
    run_zap = bool(scan.get("run_zap_baseline", True)) and (not disable_zap)
    run_nmap = bool(scan.get("run_nmap", True)) and (not disable_nmap)

    nuclei_sev = nuclei_cfg.get("severity", ["medium", "high", "critical"])
    nuclei_rate = int(nuclei_cfg.get("rate_limit", 10))
    nuclei_timeout = int(nuclei_cfg.get("timeout_sec", 8))
    nuclei_retries = int(nuclei_cfg.get("retries", 1))
    http_timeout = int(http_cfg.get("timeout_sec", 12))

    strict = bool(strict_override if strict_override is not None else rep_cfg.get("strict", False))
    min_score = int(rep_cfg.get("min_score", 0))
    corr_required = int(rep_cfg.get("correlation_required_for_confirmed", 2))

    outdir = (outdir_override if outdir_override else Path(rep_cfg.get("output_dir") or "")).resolve() if (outdir_override or rep_cfg.get("output_dir")) else Path(f"alen-report-{ts()}").resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    scope_host = host_of(target)
    session = make_session()

    nuclei_out = outdir / "nuclei.jsonl"
    zap_json = outdir / "zap-baseline.json"
    zap_html = outdir / "zap-baseline.html"
    nmap_out = outdir / "nmap.txt"

    status_lines: List[str] = []
    summary_lines: List[str] = [
        f"Target: {target}",
        f"Host-only: {host_only} (scope_host={scope_host})",
        f"Exclude paths: {len(exclude_paths)}",
        f"Timeout: http={http_timeout}s",
        f"Nuclei: {run_nuclei} (sev={','.join(nuclei_sev)} rate={nuclei_rate})",
        f"ZAP baseline: {run_zap} (passive)",
        f"Nmap: {run_nmap}",
        f"Strict: {strict} min_score={min_score} corr_confirm={corr_required}",
    ]

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        transient=True
    )

    soc: Dict[str, Any] = {
        "tool": "alen",
        "version": "2.0",
        "time": datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "policy_file": str(policy_path),
        "scope": {"host_only": host_only, "exclude_paths": exclude_paths, "max_redirects": max_redirects},
        "settings": {
            "run_nuclei": run_nuclei, "run_zap_baseline": run_zap, "run_nmap": run_nmap,
            "nuclei": {"severity": nuclei_sev, "rate_limit": nuclei_rate, "timeout_sec": nuclei_timeout, "retries": nuclei_retries},
            "http_timeout_sec": http_timeout,
            "report": {"strict": strict, "min_score": min_score, "correlation_required_for_confirmed": corr_required},
        },
        "notes": [
            "Evidence-first: prefer concrete evidence; passive scanning reduces false positives for injection indicators.",
            "No bypass/exploit automation included."
        ],
    }

    nuclei_items: List[Dict[str, Any]] = []
    zap_alerts: List[Dict[str, Any]] = []
    nmap_info: Dict[str, Any] = {}

    t0 = time.time()
    with Live(make_layout(status_lines, summary_lines), refresh_per_second=12, screen=False) as live:
        with progress:
            # HTTP probe
            task = progress.add_task("HTTP probe", total=1)
            status_lines[:] = [f"Probing: {target}"]
            live.update(make_layout(status_lines, summary_lines))
            probe = http_probe(session, target, timeout=http_timeout, max_redirects=max_redirects)
            soc["http_probe"] = probe
            progress.advance(task)

            final_url = probe.get("final_url") or target
            # Header audit
            task = progress.add_task("Security header audit", total=1)
            status_lines[:] = [f"Headers: {final_url}"]
            live.update(make_layout(status_lines, summary_lines))
            headers = check_headers(session, final_url, timeout=http_timeout)
            soc["header_audit"] = headers
            progress.advance(task)

            # Exposure
            task = progress.add_task("Light exposure checks", total=1)
            status_lines[:] = ["Exposure checks (small list)…"]
            live.update(make_layout(status_lines, summary_lines))
            exposure = light_exposures(session, final_url, scope_host, host_only, exclude_paths, timeout=http_timeout)
            soc["exposures"] = exposure
            progress.advance(task)

            # Nuclei
            if run_nuclei:
                task = progress.add_task("Nuclei (evidence templates)", total=1)
                if not tool_exists("nuclei"):
                    soc["nuclei"] = {"skipped": True, "reason": "nuclei not found in PATH"}
                    status_lines[:] = ["Nuclei: skipped (not found in PATH)"]
                else:
                    status_lines[:] = ["Nuclei scanning…"]
                    live.update(make_layout(status_lines, summary_lines))
                    cmd = [
                        "nuclei", "-u", final_url,
                        "-severity", ",".join(nuclei_sev),
                        "-rate-limit", str(nuclei_rate),
                        "-retries", str(nuclei_retries),
                        "-timeout", str(nuclei_timeout),
                        "-silent", "-jsonl", "-o", str(nuclei_out),
                    ]
                    rc, _out, err = run_cmd(cmd, cwd=outdir)
                    soc["nuclei"] = {"returncode": rc, "stderr_tail": err[-1200:]}
                    nuclei_items = parse_nuclei_jsonl(nuclei_out)
                    status_lines[:] = [f"Nuclei done. items={len(nuclei_items)}"]
                progress.advance(task)

            # ZAP baseline (passive)
            if run_zap:
                task = progress.add_task("ZAP baseline (passive)", total=1)
                zap_cmd = "zap-baseline.py" if tool_exists("zap-baseline.py") else ("zap-baseline" if tool_exists("zap-baseline") else "")
                if not zap_cmd:
                    soc["zap"] = {"skipped": True, "reason": "zap-baseline not found in PATH"}
                    status_lines[:] = ["ZAP: skipped (not found in PATH)"]
                else:
                    status_lines[:] = ["ZAP baseline running (passive)…"]
                    live.update(make_layout(status_lines, summary_lines))
                    cmd = [zap_cmd, "-t", final_url, "-r", zap_html.name, "-J", zap_json.name, "-d"]
                    rc, _out, err = run_cmd(cmd, cwd=outdir)
                    soc["zap"] = {"returncode": rc, "stderr_tail": err[-1200:]}
                    zap_alerts = parse_zap_json(zap_json)
                    status_lines[:] = [f"ZAP done. alerts={len(zap_alerts)}"]
                progress.advance(task)

            # Nmap
            if run_nmap:
                task = progress.add_task("Nmap quick", total=1)
                if not tool_exists("nmap"):
                    soc["nmap"] = {"skipped": True, "reason": "nmap not found in PATH"}
                    status_lines[:] = ["Nmap: skipped (not found)"]
                else:
                    host = host_of(final_url) or scope_host
                    status_lines[:] = [f"Nmap scanning host: {host}"]
                    live.update(make_layout(status_lines, summary_lines))
                    cmd = ["nmap", "-sV", "-Pn", "-p", "80,443,8080,8443", "--script=http-title,http-headers", host, "-oN", nmap_out.name]
                    rc, _out, err = run_cmd(cmd, cwd=outdir)
                    soc["nmap"] = {"returncode": rc, "stderr_tail": err[-1200:]}
                    nmap_info = parse_nmap(nmap_out)
                    status_lines[:] = [f"Nmap done. open={len(nmap_info.get('open_services', []))}"]
                progress.advance(task)

            # Correlate + score + dedup
            task = progress.add_task("Correlate + score + dedup", total=1)
            status_lines[:] = ["Correlating results…"]
            live.update(make_layout(status_lines, summary_lines))
            findings_all: List[Finding] = classify_and_correlate(
                final_url=final_url,
                scope_host=scope_host,
                host_only=host_only,
                correlation_required=corr_required,
                nuclei_items=nuclei_items,
                zap_alerts=zap_alerts,
                header_audit=headers,
                exposure=exposure,
                nmap_info=nmap_info,
            )
            progress.advance(task)

            # Filter for reporting
            findings: List[Finding] = []
            for f in findings_all:
                if f.score < min_score:
                    continue
                if strict and f.status != "CONFIRMED":
                    continue
                findings.append(f)

            soc["stats"] = {
                "total": len(findings_all),
                "reported": len(findings),
                "confirmed": sum(1 for f in findings_all if f.status == "CONFIRMED"),
                "indicator": sum(1 for f in findings_all if f.status == "INDICATOR"),
                "runtime_seconds": round(time.time() - t0, 2),
            }

    # Write core exports
    (outdir / "soc-quick.json").write_text(json.dumps(soc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (outdir / "findings.json").write_text(json.dumps([asdict(f) for f in findings_all], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Summary md
    md = []
    md.append("# alen summary\n")
    md.append(f"- Target: `{target}`")
    md.append(f"- Final URL: `{soc.get('http_probe', {}).get('final_url') or target}`")
    md.append(f"- Host-only: `{host_only}`")
    md.append(f"- Total findings: **{soc['stats']['total']}** (Confirmed: **{soc['stats']['confirmed']}**, Indicators: **{soc['stats']['indicator']}**)")
    md.append(f"- Reported findings: **{soc['stats']['reported']}** (strict={strict}, min_score={min_score})\n")
    md.append("## Top reported findings\n")
    for f in findings[:25]:
        md.append(f"- **{f.severity.upper()}** / **{f.status}** / score **{f.score}** — {f.title} — `{f.url}` (sources: {', '.join(f.sources)})")
    (outdir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # PRO artifacts
    # HTML combined
    (outdir / "report.html").write_text(build_html_report(target=soc.get("http_probe", {}).get("final_url") or target, findings=findings, soc_meta=soc), encoding="utf-8")

    # Attack surface (Mermaid)
    (outdir / "attack-surface.mmd").write_text(build_attack_surface_mermaid(soc=soc, findings=findings_all), encoding="utf-8")

    # OWASP mapping
    owasp = build_owasp_mapping(findings_all)
    (outdir / "owasp-mapping.json").write_text(json.dumps(owasp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (outdir / "owasp-mapping.md").write_text(owasp.get("_md", ""), encoding="utf-8")

    # Verification checklist per finding
    (outdir / "verification-checklist.md").write_text(build_verification_checklist(findings_all), encoding="utf-8")

    # Risk score per app
    risk = build_risk_score(app=str(soc.get("http_probe", {}).get("final_url") or target), findings=findings_all, soc=soc)
    (outdir / "risk-score.json").write_text(json.dumps(risk, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Trend compare (optional)
    trend_path = None
    if baseline_dir:
        trend = build_trend_report(baseline_dir=baseline_dir, current_dir=outdir)
        (outdir / "trend-report.md").write_text(trend, encoding="utf-8")
        trend_path = str(outdir / "trend-report.md")

    # Console table (top)
    table = Table(title="alen results (reported)", show_lines=False)
    table.add_column("Sev", style="bold")
    table.add_column("Status", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Category")
    table.add_column("Title")
    for f in findings[:15]:
        table.add_row(f.severity, f.status, str(f.score), f.category, f.title)
    console.print(table)

    return {"outdir": str(outdir), "trend_report": trend_path}
