#!/usr/bin/env python3
"""GHDL --synth + Yosys synthesis readiness check and resource overview table.

Synthesizes multiple hardware configurations of aes_gcm_axi_top (or aes_gcm),
asserts zero structural errors, zero combinational loops (scc -expect 0), and
zero inferred latches, then prints a formatted resource summary table.

Supports both fast RTL-level checks (--tech rtl, default) and FPGA technology
mapping estimates (--tech xilinx|ecp5|ice40).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_LOG_LOCK = threading.Lock()


def log_step(msg: str) -> None:
    with _LOG_LOCK:
        print(msg, flush=True)


FF_CELL_RE = re.compile(r"^\$(a|s)?dffe?_(\d+)$")
RAM_NOTE_RE = re.compile(r'found RAM "([^"]+)", width:\s*(\d+) bits, depth:\s*(\d+)')
ROM_NOTE_RE = re.compile(r'found ROM "([^"]+)", width:\s*(\d+) bits, depth:\s*(\d+)')

DEFAULT_CONFIGS = [
    (
        "iter32_min",
        "Iter 32b R=16 (no 192)",
        {
            "G_PIPELINED": "false",
            "G_AXIS_DATA_W": "32",
            "G_GHASH_RADIX": "16",
            "G_ENABLE_AES192": "false",
        },
    ),
    (
        "iter128",
        "Iter 128b R=16",
        {
            "G_PIPELINED": "false",
            "G_AXIS_DATA_W": "128",
            "G_GHASH_RADIX": "16",
            "G_ENABLE_AES192": "true",
        },
    ),
    (
        "pipe128",
        "Pipe 128b R=128",
        {
            "G_PIPELINED": "true",
            "G_AXIS_DATA_W": "128",
            "G_GHASH_RADIX": "128",
            "G_ENABLE_AES192": "true",
        },
    ),
    (
        "pipe256",
        "Pipe 256b R=128",
        {
            "G_PIPELINED": "true",
            "G_AXIS_DATA_W": "256",
            "G_GHASH_RADIX": "128",
            "G_ENABLE_AES192": "true",
        },
    ),
]

TECH_FLOWS = {
    "rtl": None,
    "xilinx": "synth_xilinx -family xc7 -flatten -top {top} -noclkbuf -noiopad",
    "ecp5": "synth_ecp5 -top {top} -noiopad",
    "ice40": "synth_ice40 -top {top}",
}


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def summarize_fpga_cells(tech: str, cells: dict[str, int]) -> dict[str, int]:
    """Aggregate technology-mapped cells into LUTs, FFs, BRAMs, LUTRAMs, Carry, Mux."""
    luts = ffs = brams = lutrams = carry = mux = 0
    for ctype, cnt in cells.items():
        if tech == "xilinx":
            if ctype in ("LUT1", "LUT2", "LUT3", "LUT4", "LUT5", "LUT6"):
                luts += cnt
            elif ctype in ("FDRE", "FDSE", "FDCE", "FDPE"):
                ffs += cnt
            elif ctype.startswith("RAMB"):
                brams += cnt
            elif ctype.startswith(("RAM32", "RAM64", "RAM128", "RAM256", "SRL")):
                lutrams += cnt
            elif ctype == "CARRY4":
                carry += cnt
            elif ctype in ("MUXF7", "MUXF8"):
                mux += cnt
        elif tech == "ecp5":
            if ctype == "LUT4":
                luts += cnt
            elif ctype == "TRELLIS_FF":
                ffs += cnt
            elif ctype == "DP16KD":
                brams += cnt
            elif ctype.startswith("TRELLIS_DPR"):
                lutrams += cnt
            elif ctype == "CCU2C":
                carry += cnt
            elif ctype in ("PFUMX", "L6MUX21"):
                mux += cnt
        elif tech == "ice40":
            if ctype == "SB_LUT4":
                luts += cnt
            elif ctype.startswith("SB_DFF"):
                ffs += cnt
            elif ctype.startswith("SB_RAM40"):
                brams += cnt
            elif ctype == "SB_CARRY":
                carry += cnt
    return {
        "luts": luts,
        "ffs": ffs,
        "brams": brams,
        "lutrams": lutrams,
        "carry": carry,
        "mux": mux,
    }


def synth_one(
    repo_root: Path,
    work_dir: Path,
    top: str,
    tech: str,
    idx: int,
    total: int,
    cfg_id: str,
    label: str,
    generics: dict[str, str],
) -> dict[str, object]:
    t0 = time.monotonic()
    tag = f"[{idx}/{total}] {cfg_id}"
    verilog_path = work_dir / f"{top}_{cfg_id}.v"
    json_path = work_dir / f"{top}_{cfg_id}_{tech}_stat.json"

    log_step(f"{tag}: synthesizing with GHDL ({label})...")
    ghdl_cmd = [
        "ghdl",
        "--synth",
        "--std=08",
        f"--workdir={work_dir}",
        "--out=verilog",
        *[f"-g{k}={v}" for k, v in generics.items()],
        top,
    ]
    ghdl_proc = run_cmd(ghdl_cmd, repo_root)
    verilog_path.write_text(ghdl_proc.stdout, encoding="utf-8")
    t_ghdl = time.monotonic() - t0

    ram_info = "-"
    rom_count = 0
    for line in ghdl_proc.stderr.splitlines():
        m_ram = RAM_NOTE_RE.search(line)
        if m_ram:
            ram_info = f"{m_ram.group(2)}b x {m_ram.group(3)}"
        if ROM_NOTE_RE.search(line):
            rom_count += 1

    yosys_desc = (
        "Yosys structural/latch/loop checks"
        if tech == "rtl"
        else f"Yosys checks + {tech} FPGA tech-mapping"
    )
    log_step(f"{tag}: GHDL done ({t_ghdl:.1f}s) -> running {yosys_desc}...")
    t_y0 = time.monotonic()

    # Always run strict RTL structural, combinational-loop, and latch assertions first
    yosys_checks = (
        f"read_verilog {verilog_path}; "
        f"hierarchy -check -top {top}; "
        "flatten; proc; opt -fast; opt_clean -purge; "
        "check -assert; "
        "scc -expect 0; "
        "select -assert-none t:$dlatch t:$adlatch t:$dlatchsr; "
    )
    if tech == "rtl":
        yosys_script = yosys_checks + f"tee -q -o {json_path} stat -width -json"
    else:
        flow_cmd = TECH_FLOWS[tech].format(top=top)
        # Pre-map multi-port async ROMs (AES_SBOX_C, WR_PORTS=0) to LUT logic so
        # Yosys memory_libmap does not blow up RAM trying to map 16-224 async read
        # ports onto BRAM/LUTRAM, while keeping synchronous RAMs (sync_fifo) intact.
        yosys_script = (
            yosys_checks
            + "memory_collect; memory_map t:$mem_v2 r:WR_PORTS=0 %i; "
            + f"{flow_cmd}; tee -q -o {json_path} stat -json"
        )

    run_cmd(["yosys", "-q", "-p", yosys_script], repo_root)
    t_yosys = time.monotonic() - t_y0
    t_total = time.monotonic() - t0
    log_step(f"{tag}: PASS (Yosys {t_yosys:.1f}s, total {t_total:.1f}s)")

    stat_data = json.loads(json_path.read_text(encoding="utf-8"))
    design = stat_data["design"]
    cells_by_type: dict[str, int] = design.get("num_cells_by_type", {})

    if tech == "rtl":
        ff_bits = 0
        for ctype, count in cells_by_type.items():
            m = FF_CELL_RE.match(ctype)
            if m:
                ff_bits += int(m.group(2)) * count
            elif ctype in ("$dff", "$dffe", "$adff", "$adffe", "$sdff", "$sdffe"):
                ff_bits += count

        memrd_ports = sum(
            count for ctype, count in cells_by_type.items() if ctype.startswith("$memrd")
        )
        return {
            "cfg": label,
            "cells": design.get("num_cells", 0),
            "ff_bits": ff_bits,
            "memories": design.get("num_memories", 0),
            "mem_bits": design.get("num_memory_bits", 0),
            "memrd": memrd_ports,
            "fifo_ram": ram_info,
            "roms": rom_count,
            "status": "PASS",
        }

    fpga = summarize_fpga_cells(tech, cells_by_type)
    return {
        "cfg": label,
        "cells": design.get("num_cells", 0),
        "luts": fpga["luts"],
        "ffs": fpga["ffs"],
        "brams": fpga["brams"],
        "lutrams": fpga["lutrams"],
        "carry": fpga["carry"],
        "mux": fpga["mux"],
        "status": "PASS",
    }


def print_table(top: str, tech: str, rows: list[dict[str, object]]) -> None:
    if tech == "rtl":
        headers = [
            ("Config", "<", 23),
            ("RTL Cells", ">", 9),
            ("FF Bits", ">", 8),
            ("Mems", ">", 4),
            ("Mem Bits", ">", 8),
            ("$memrd", ">", 6),
            ("FIFO RAM", "<", 10),
            ("Latches", ">", 7),
            ("Loops", ">", 5),
            ("Check", "<", 5),
        ]

        def row_fn(r):
            return [
                str(r["cfg"]),
                f"{r['cells']:,}",
                f"{r['ff_bits']:,}",
                str(r["memories"]),
                f"{r['mem_bits']:,}",
                str(r["memrd"]),
                str(r["fifo_ram"]),
                "0",
                "0",
                str(r["status"]),
            ]

        title = f"Synthesis Readiness & Flattened RTL Overview (top: {top})"
    else:
        lut_lbl = "LUT1-6" if tech == "xilinx" else "LUT4"
        headers = [
            ("Config", "<", 23),
            (lut_lbl, ">", 8),
            ("FFs", ">", 7),
            ("BRAM", ">", 5),
            ("LUTRAM", ">", 6),
            ("Carry", ">", 5),
            ("Mux", ">", 5),
            ("Total", ">", 8),
            ("Check", "<", 5),
        ]

        def row_fn(r):
            return [
                str(r["cfg"]),
                f"{r['luts']:,}",
                f"{r['ffs']:,}",
                str(r["brams"]),
                str(r["lutrams"]),
                str(r["carry"]),
                str(r["mux"]),
                f"{r['cells']:,}",
                str(r["status"]),
            ]

        title = f"FPGA Technology-Mapped Synthesis Overview (top: {top}, tech: {tech})"

    def fmt_row(vals: list[str]) -> str:
        parts = [f"{val:{align}{width}}" for val, (_, align, width) in zip(vals, headers)]
        return "| " + " | ".join(parts) + " |"

    sep = "+-" + "-+-".join("-" * w for _, _, w in headers) + "-+"
    print(f"\n{title}")
    print(sep)
    print(fmt_row([h for h, _, _ in headers]))
    print(sep)
    for r in rows:
        print(fmt_row(row_fn(r)))
    print(sep)
    print(
        "All configurations passed GHDL --synth + Yosys "
        "(0 inferred latches, 0 combinational loops, 0 structural errors).\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", default="aes_gcm_axi_top", help="Top-level entity name")
    parser.add_argument(
        "--tech",
        choices=sorted(TECH_FLOWS.keys()),
        default="rtl",
        help="Synthesis target: rtl (fast structural/FF check) or xilinx|ecp5|ice40",
    )
    parser.add_argument(
        "--configs",
        default="",
        help="Optional comma-separated config IDs (e.g. iter32_min,iter128,pipe128,pipe256)",
    )
    parser.add_argument(
        "--workdir",
        default="/tmp/aes_gcm_synth_check",
        help="Temporary GHDL/Yosys directory",
    )
    parser.add_argument("sources", nargs="+", help="Ordered VHDL-2008 source files")
    args = parser.parse_args()

    selected = DEFAULT_CONFIGS
    if args.configs.strip():
        wanted = {c.strip() for c in args.configs.split(",") if c.strip()}
        selected = [c for c in DEFAULT_CONFIGS if c[0] in wanted]
        if not selected:
            valid = ", ".join(c[0] for c in DEFAULT_CONFIGS)
            raise ValueError(f"No matching configs for '{args.configs}'. Valid IDs: {valid}")

    t_all = time.monotonic()
    repo_root = Path.cwd()
    work_dir = Path(args.workdir)
    work_dir.mkdir(parents=True, exist_ok=True)

    log_step(
        f"[init] Analyzing {len(args.sources)} VHDL-2008 sources with GHDL "
        f"(top={args.top}, tech={args.tech}, configs={len(selected)})..."
    )
    t_a0 = time.monotonic()
    run_cmd(["ghdl", "-a", "--std=08", f"--workdir={work_dir}", *args.sources], repo_root)
    log_step(f"[init] GHDL analysis complete ({time.monotonic() - t_a0:.1f}s)")

    # Run fast RTL checks in parallel; run FPGA tech-mapping sequentially to keep RAM <1 GiB
    workers = len(selected) if args.tech == "rtl" else 1
    mode_str = f"parallel ({workers} workers)" if workers > 1 else "sequential (low-RAM mode)"
    log_step(f"[run] Starting {len(selected)} synthesis configuration(s) in {mode_str}...")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                synth_one,
                repo_root,
                work_dir,
                args.top,
                args.tech,
                idx,
                len(selected),
                cid,
                label,
                generics,
            )
            for idx, (cid, label, generics) in enumerate(selected, start=1)
        ]
        rows = [f.result() for f in futures]

    print_table(args.top, args.tech, rows)
    log_step(f"Total elapsed time: {time.monotonic() - t_all:.1f}s")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
