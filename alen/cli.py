#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel

from .runner import run_alen

console = Console()

MENU_ITEMS = [
    ("Quick Scan (safe)", "quick"),
    ("Full Scan (nuclei + zap + nmap)", "full"),
    ("Strict Mode (CONFIRMED only)", "strict"),
    ("XSS & SQLi Indicators (passive)", "xss_sqli"),
    ("Security Header & TLS Audit", "headers"),
    ("Attack Surface Map (visual) + Reports", "map"),
    ("OWASP Top 10 Mapping + Reports", "owasp"),
    ("Risk Score (application) + Reports", "risk"),
    ("Trend Compare (scan1 vs scan2)", "trend"),
    ("Export Report (HTML / SOC / JSON) (re-run minimal)", "export"),
    ("Edit Policy (open alen.yml)", "edit"),
    ("Exit", "exit"),
]

def _menu_select_curses() -> str:
    """Arrow-key + Enter menu using stdlib curses."""
    import curses

    def draw(stdscr, idx: int) -> None:
        stdscr.clear()
        stdscr.border()
        title = " ALEN MENU "
        stdscr.addstr(0, max(2, (curses.COLS - len(title)) // 2), title, curses.A_BOLD)
        stdscr.addstr(1, 2, "↑ ↓ pilih  |  Enter OK", curses.A_DIM)

        start_y = 3
        for i, (label, _mode) in enumerate(MENU_ITEMS):
            prefix = "▶ " if i == idx else "  "
            line = f"{prefix}{i+1}. {label}"
            attr = curses.A_REVERSE if i == idx else curses.A_NORMAL
            stdscr.addstr(start_y + i, 3, line[:max(1, curses.COLS-6)], attr)

        stdscr.refresh()

    def run(stdscr):
        curses.curs_set(0)
        idx = 0
        draw(stdscr, idx)
        while True:
            key = stdscr.getch()
            if key in (curses.KEY_UP, ord("k")):
                idx = (idx - 1) % len(MENU_ITEMS)
            elif key in (curses.KEY_DOWN, ord("j")):
                idx = (idx + 1) % len(MENU_ITEMS)
            elif key in (curses.KEY_ENTER, 10, 13):
                return MENU_ITEMS[idx][1]
            elif key in (ord("q"), 27):  # q or ESC
                return "exit"
            draw(stdscr, idx)

    return curses.wrapper(run)

def _menu_select_simple() -> str:
    console.print(Panel.fit("[bold cyan]ALEN MENU[/bold cyan]\nPilih angka 1-12", border_style="cyan"))
    for i, (label, _mode) in enumerate(MENU_ITEMS, start=1):
        console.print(f"{i:>2}. {label}")
    while True:
        s = console.input("\nPilih menu [1-12] (q=exit): ").strip().lower()
        if s in ("q", "quit", "exit"):
            return "exit"
        if s.isdigit():
            n = int(s)
            if 1 <= n <= len(MENU_ITEMS):
                return MENU_ITEMS[n-1][1]
        console.print("[red]Input tidak valid.[/red]")

def select_menu() -> str:
    try:
        return _menu_select_curses()
    except Exception:
        return _menu_select_simple()

def main() -> None:
    p = argparse.ArgumentParser(
        prog="alen",
        description="alen — evidence-first, low false-positive web security audit (authorized only)."
    )
    p.add_argument("--menu", action="store_true", help="Open interactive menu (arrow keys + Enter).")
    p.add_argument("--target", default="", help="Target URL (override policy target).")
    p.add_argument("--policy", default="alen.yml", help="Policy YAML file (default: alen.yml)")
    p.add_argument("--out", default="", help="Output directory (override policy output_dir)")
    p.add_argument("--baseline", default="", help="Previous report directory for trend compare (scan1 vs scan2)")
    p.add_argument("--strict", action="store_true", help="Show CONFIRMED only (override policy)")
    p.add_argument("--no-zap", action="store_true", help="Disable ZAP baseline integration")
    p.add_argument("--no-nuclei", action="store_true", help="Disable nuclei integration")
    p.add_argument("--no-nmap", action="store_true", help="Disable nmap quick scan")
    p.add_argument("--i-have-authorization", action="store_true", help="Required confirmation of authorization")
    args = p.parse_args()

    if not args.i_have_authorization:
        console.print(Panel.fit(
            "[red]Refused[/red]: You must confirm authorization.\n"
            "Run with: [bold]--i-have-authorization[/bold]\n\n"
            "Use alen only on systems you own or have explicit permission to test.",
            title="alen"
        ))
        raise SystemExit(2)

    mode: Optional[str] = None
    baseline_dir: Optional[Path] = Path(args.baseline).resolve() if args.baseline else None

    if args.menu:
        mode = select_menu()
        if mode == "exit":
            return
        if mode == "edit":
            console.print("[yellow]Edit policy:[/yellow] buka file alen.yml dengan editor favoritmu.")
            console.print("Contoh: nano alen.yml  |  vim alen.yml")
            return
        if mode == "trend" and not baseline_dir:
            b = console.input("Masukkan path baseline report (contoh: ./alen-report-YYYYMMDD-HHMMSS): ").strip()
            baseline_dir = Path(b).resolve() if b else None

    policy_path = Path(args.policy).resolve()
    outdir = Path(args.out).resolve() if args.out else None

    # mode presets (safe + easy)
    disable_zap = bool(args.no_zap)
    disable_nuclei = bool(args.no_nuclei)
    disable_nmap = bool(args.no_nmap)
    strict_override: Optional[bool] = True if args.strict else None

    if mode == "quick":
        disable_zap = True
        disable_nuclei = True
        disable_nmap = True
    elif mode == "full":
        disable_zap = False
        disable_nuclei = False
        disable_nmap = False
    elif mode == "strict":
        strict_override = True
        disable_zap = False
        disable_nuclei = False
        disable_nmap = False
    elif mode == "xss_sqli":
        disable_zap = False
        disable_nuclei = True
        disable_nmap = True
        strict_override = False
    elif mode == "headers":
        disable_zap = True
        disable_nuclei = True
        disable_nmap = True
        strict_override = True
    elif mode in ("map", "owasp", "risk", "export"):
        disable_zap = True
        disable_nuclei = True
        disable_nmap = True

    res = run_alen(
        policy_path=policy_path,
        target_override=args.target or None,
        outdir_override=outdir,
        strict_override=strict_override,
        disable_zap=disable_zap,
        disable_nuclei=disable_nuclei,
        disable_nmap=disable_nmap,
        baseline_dir=baseline_dir
    )

    console.print(Panel.fit(
        f"[green]Done[/green]\n"
        f"Output folder: [bold]{res['outdir']}[/bold]\n"
        f"- report.html\n- summary.md\n- findings.json\n- soc-quick.json\n"
        f"- attack-surface.mmd\n- owasp-mapping.md\n- verification-checklist.md\n"
        f"- risk-score.json\n"
        f"{'- trend-report.md\n' if res.get('trend_report') else ''}",
        title="alen"
    ))

if __name__ == "__main__":
    main()
