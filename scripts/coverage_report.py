#!/usr/bin/env python3
"""Merge NVC coverage databases, generate HTML/Cobertura reports, and print an RTL table."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

METRIC_RE = re.compile(r"([0-9.]+)\s*%\s*\((\d+)/(\d+)\)")


def run_cmd(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )


def parse_metric(cell: str) -> tuple[int, int] | None:
    m = METRIC_RE.search(cell)
    if not m:
        return None
    return int(m.group(2)), int(m.group(3))


def parse_html_rtl(html_index: Path, rtl_names: set[str]) -> list[dict[str, object]]:
    """Parse per-file Statement, Branch, Toggle, Expression, and FSM State metrics from NVC HTML."""
    html = html_index.read_text(encoding="utf-8")
    rows: list[dict[str, object]] = []
    seen: set[str] = set()

    for m in re.finditer(r"<tr>(.*?)</tr>", html, re.S):
        cells = [
            re.sub(r"<[^>]+>", "", c).strip()
            for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", m.group(1), re.S)
        ]
        if len(cells) < 6:
            continue
        fname = Path(cells[0]).name
        if fname not in rtl_names or fname in seen:
            continue
        seen.add(fname)
        rows.append(
            {
                "file": fname,
                "stmt": parse_metric(cells[1]),
                "branch": parse_metric(cells[2]),
                "toggle": parse_metric(cells[3]),
                "expr": parse_metric(cells[4]),
                "fsm": parse_metric(cells[5]),
            }
        )

    rows.sort(key=lambda r: str(r["file"]))
    return rows


def fmt_metric(val: tuple[int, int] | None) -> str:
    if val is None or val[1] == 0:
        return "   N/A"
    hit, tot = val
    pct = 100.0 * hit / tot
    return f"{pct:5.1f}% ({hit}/{tot})"


def print_table(rows: list[dict[str, object]], html_dir: Path, xml_path: Path) -> None:
    headers = [
        ("RTL File", "<", 31),
        ("Statement", ">", 16),
        ("Branch", ">", 16),
        ("Toggle", ">", 19),
        ("Expression", ">", 16),
        ("FSM State", ">", 14),
    ]

    def fmt_row(vals: list[str]) -> str:
        parts = [f"{v:{a}{w}}" for v, (_, a, w) in zip(vals, headers)]
        return "| " + " | ".join(parts) + " |"

    sep = "+-" + "-+-".join("-" * w for _, _, w in headers) + "-+"
    print("\nRTL Code Coverage Summary (NVC --cover)")
    print(sep)
    print(fmt_row([h for h, _, _ in headers]))
    print(sep)

    totals: dict[str, list[int]] = {k: [0, 0] for k in ("stmt", "branch", "toggle", "expr", "fsm")}
    for r in rows:
        for k in totals:
            v = r[k]
            if isinstance(v, tuple):
                totals[k][0] += v[0]
                totals[k][1] += v[1]
        print(
            fmt_row(
                [
                    str(r["file"]),
                    fmt_metric(r["stmt"]),
                    fmt_metric(r["branch"]),
                    fmt_metric(r["toggle"]),
                    fmt_metric(r["expr"]),
                    fmt_metric(r["fsm"]),
                ]
            )
        )

    print(sep)
    print(
        fmt_row(
            [
                "TOTAL (rtl/src/*.vhd)",
                fmt_metric(tuple(totals["stmt"])),
                fmt_metric(tuple(totals["branch"])),
                fmt_metric(tuple(totals["toggle"])),
                fmt_metric(tuple(totals["expr"])),
                fmt_metric(tuple(totals["fsm"])),
            ]
        )
    )
    print(sep)
    print(f"HTML report : {html_dir / 'index.html'}")
    print(f"Cobertura   : {xml_path}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cov-dir", default="coverage", help="Coverage output directory")
    parser.add_argument("--rtl-dir", default="rtl/src", help="RTL source directory")
    args = parser.parse_args()

    cov_dir = Path(args.cov_dir).resolve()
    rtl_dir = Path(args.rtl_dir).resolve()
    rtl_names = {p.name for p in rtl_dir.glob("*.vhd")}

    raw_dir = cov_dir / "raw"
    ncdbs = sorted(raw_dir.glob("*.ncdb"))
    if not ncdbs:
        raise RuntimeError(f"No .ncdb coverage databases found in {raw_dir}")

    merged = cov_dir / "merged.ncdb"
    html_dir = cov_dir / "html"
    xml_path = cov_dir / "cobertura.xml"

    print(f"[coverage] Merging {len(ncdbs)} NVC coverage database(s)...", flush=True)
    run_cmd(
        [
            "nvc",
            "--cover-merge",
            "--merge-mode=union",
            "-o",
            str(merged),
            *map(str, ncdbs),
        ]
    )

    print(f"[coverage] Generating per-file HTML report in {html_dir}...", flush=True)
    run_cmd(["nvc", "--cover-report", "--per-file", "-o", str(html_dir), str(merged)])

    print(f"[coverage] Exporting Cobertura XML to {xml_path}...", flush=True)
    run_cmd(
        [
            "nvc",
            "--cover-export",
            "--format=cobertura",
            "-o",
            str(xml_path),
            str(merged),
        ]
    )

    rows = parse_html_rtl(html_dir / "index.html", rtl_names)
    print_table(rows, html_dir, xml_path)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
