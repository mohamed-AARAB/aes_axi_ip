#!/usr/bin/env python3
"""Generate FuseSoC CAPI=2 core descriptor (aes_gcm_axi.core) directly from VHDL entities.

Parses the generic blocks of aes_gcm_axi_top.vhd and aes_gcm.vhd (names, types,
defaults, and Doxygen --!< descriptions), verifies all RTL/constraint files exist
on disk, and writes a valid CAPI=2 YAML descriptor (or verifies it is up to date
with --check).
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

RGGEN_FILES = [
    "rtl/rggen-vhdl-rtl/rggen_rtl.vhd",
    "rtl/rggen-vhdl-rtl/rggen_or_reducer.vhd",
    "rtl/rggen-vhdl-rtl/rggen_mux.vhd",
    "rtl/rggen-vhdl-rtl/rggen_bit_field.vhd",
    "rtl/rggen-vhdl-rtl/rggen_bit_field_w01trg.vhd",
    "rtl/rggen-vhdl-rtl/rggen_address_decoder.vhd",
    "rtl/rggen-vhdl-rtl/rggen_backdoor_dummy.vhd",
    "rtl/rggen-vhdl-rtl/rggen_register_common.vhd",
    "rtl/rggen-vhdl-rtl/rggen_default_register.vhd",
    "rtl/rggen-vhdl-rtl/rggen_adapter_common.vhd",
    "rtl/rggen-vhdl-rtl/rggen_native_adapter.vhd",
    "rtl/generated/aes_axi.vhd",
]

CORE_FILES = [
    "rtl/src/aes_pkg.vhd",
    "rtl/src/aes_funcs.vhd",
    "rtl/src/inc32.vhd",
    "rtl/src/sync_fifo.vhd",
    "rtl/src/stream_fork.vhd",
    "rtl/src/stream_join.vhd",
    "rtl/src/byte_enable_masker.vhd",
    "rtl/src/axis_register.vhd",
    "rtl/src/axis_upsizer.vhd",
    "rtl/src/axis_downsizer.vhd",
    "rtl/src/axis_width_converter.vhd",
    "rtl/src/aes_key_expansion.vhd",
    "rtl/src/aes_cipher_block.vhd",
    "rtl/src/aes_cipher_block_pipelined.vhd",
    "rtl/src/aes_ecb_cipher_block.vhd",
    "rtl/src/aes_gctr.vhd",
    "rtl/src/gf128_mul.vhd",
    "rtl/src/ghash.vhd",
    "rtl/src/aes_gcm.vhd",
]

TOP_FILES = [
    "rtl/src/aes_gcm_csr_core.vhd",
    "rtl/src/axil_to_csr.vhd",
    "rtl/src/aes_gcm_axi_top.vhd",
]
XDC_FILES = ["constraints/aes_gcm_axi_top.xdc"]
SDC_FILES = ["constraints/aes_gcm_axi_top.sdc"]


@dataclass
class VhdlGeneric:
    name: str
    fusesoc_type: str
    default: str
    description: str


def extract_generic_block(vhdl_text: str, entity_name: str) -> str:
    """Extract the balanced generic (...) body of the specified VHDL entity."""
    ent_re = re.compile(
        rf"\bentity\s+{re.escape(entity_name)}\s+is\b(.*?)\bend\s+(?:entity\s+)?{re.escape(entity_name)}\b",
        re.IGNORECASE | re.DOTALL,
    )
    m_ent = ent_re.search(vhdl_text)
    if not m_ent:
        raise ValueError(f"Entity '{entity_name}' not found")

    body = m_ent.group(1)
    m_gen = re.search(r"\bgeneric\s*\(", body, re.IGNORECASE)
    if not m_gen:
        return ""

    idx = m_gen.end()
    depth = 1
    in_line_comment = False
    in_string = False
    out_chars: list[str] = []

    while idx < len(body) and depth > 0:
        ch = body[idx]
        nxt = body[idx + 1] if idx + 1 < len(body) else ""
        if in_line_comment:
            out_chars.append(ch)
            if ch == "\n":
                in_line_comment = False
            idx += 1
            continue
        if in_string:
            out_chars.append(ch)
            if ch == '"':
                in_string = False
            idx += 1
            continue
        if ch == "-" and nxt == "-":
            in_line_comment = True
            out_chars.append("--")
            idx += 2
            continue
        if ch == '"':
            in_string = True
            out_chars.append(ch)
            idx += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        out_chars.append(ch)
        idx += 1

    if depth != 0:
        raise ValueError(f"Unbalanced parentheses in generic block of '{entity_name}'")
    return "".join(out_chars)


def map_vhdl_type(vhdl_type: str, default_raw: str) -> tuple[str, str]:
    """Map VHDL generic type and default expression to FuseSoC CAPI=2 (datatype, default)."""
    t_norm = re.sub(r"\s+", " ", vhdl_type.strip().lower())
    d_clean = default_raw.strip()
    if t_norm == "boolean":
        val = d_clean.lower()
        if val not in ("true", "false"):
            raise ValueError(f"Unsupported boolean default: {default_raw!r}")
        return "bool", val
    if t_norm in ("integer", "natural", "positive") or t_norm.startswith(
        ("integer ", "natural ", "positive ")
    ):
        # Validate integer literal (supports underscores like 1_000)
        int_val = int(d_clean.replace("_", ""), 0)
        return "int", str(int_val)
    if t_norm == "string":
        return "str", d_clean
    # Fallback for std_logic_vector or custom types
    return "str", f'"{d_clean.strip(chr(34))}"'


def parse_generics(vhdl_path: Path, entity_name: str) -> list[VhdlGeneric]:
    """Parse all generics from a VHDL entity with their Doxygen --!< descriptions."""
    text = vhdl_path.read_text(encoding="utf-8")
    block = extract_generic_block(text, entity_name)

    generics: list[VhdlGeneric] = []
    decl_re = re.compile(
        r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*([^:=;]+?)\s*(?::=\s*([^;]+?))?\s*;?\s*$"
    )

    for raw_line in block.splitlines():
        comment = ""
        code = raw_line
        if "--" in raw_line:
            code, cpart = raw_line.split("--", 1)
            cpart = cpart.strip()
            if cpart.startswith("!<"):
                comment = cpart[2:].strip()
            elif cpart.startswith("!"):
                comment = cpart[1:].strip()
            else:
                comment = cpart
        code = code.strip()
        if not code:
            continue

        m = decl_re.match(code)
        if not m:
            raise ValueError(f"Could not parse generic line in {vhdl_path}: {raw_line!r}")

        name = m.group(1)
        vtype = m.group(2).strip()
        vdef = (m.group(3) or "").strip()
        if not vdef:
            raise ValueError(f"Generic '{name}' in {vhdl_path} has no default value")
        fs_type, fs_def = map_vhdl_type(vtype, vdef)
        desc = comment or f"VHDL generic {name}"
        generics.append(
            VhdlGeneric(name=name, fusesoc_type=fs_type, default=fs_def, description=desc)
        )

    return generics


def yaml_quote(s: str) -> str:
    """Safely double-quote a YAML scalar string."""
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_core(
    top_generics: list[VhdlGeneric],
    core_generics: list[VhdlGeneric],
) -> str:
    """Render deterministic FuseSoC CAPI=2 YAML text."""
    lines: list[str] = [
        "CAPI=2:",
        "# Auto-generated by scripts/gen_fusesoc_core.py from VHDL entity generics.",
        "# Do not edit manually; run `make core` after changing top-level generics.",
        "name: myips:crypto:aes_gcm_axi:1.0.0",
        "license: Apache-2.0 WITH SHL-2.1",
        "description: Configurable AXI4-Stream / AXI4-Lite NIST SP 800-38D AES-GCM IP Core "
        "(Iterative & 1-Block/Cycle Pipelined)",
        "",
        "filesets:",
        "  rggen_rtl:",
        "    files:",
        *[f"      - {f}" for f in RGGEN_FILES],
        "    file_type: vhdlSource-2008",
        "",
        "  core_rtl:",
        "    files:",
        *[f"      - {f}" for f in CORE_FILES],
        "    file_type: vhdlSource-2008",
        "",
        "  top_rtl:",
        "    files:",
        *[f"      - {f}" for f in TOP_FILES],
        "    file_type: vhdlSource-2008",
        "",
        "  xdc:",
        "    files:",
        *[f"      - {f}" for f in XDC_FILES],
        "    file_type: xdc",
        "",
        "  sdc:",
        "    files:",
        *[f"      - {f}" for f in SDC_FILES],
        "    file_type: SDC",
        "",
        "parameters:",
    ]

    # Emit union of top + core generics preserving top order
    all_gens: list[VhdlGeneric] = list(top_generics)
    seen = {g.name for g in all_gens}
    for g in core_generics:
        if g.name not in seen:
            all_gens.append(g)
            seen.add(g.name)

    for g in all_gens:
        lines.extend(
            [
                f"  {g.name}:",
                f"    datatype: {g.fusesoc_type}",
                f"    default: {g.default}",
                "    paramtype: generic",
                f"    description: {yaml_quote(g.description)}",
            ]
        )

    lines.extend(
        [
            "",
            "targets:",
            "  default: &default",
            "    filesets:",
            "      - rggen_rtl",
            "      - core_rtl",
            "      - top_rtl",
            "    toplevel: aes_gcm_axi_top",
            "",
            "  core_only:",
            "    description: Standalone streaming aes_gcm core without AXI4-Lite CSRs",
            "    filesets:",
            "      - core_rtl",
            "    toplevel: aes_gcm",
            "    parameters:",
            *[f"      - {g.name}" for g in core_generics],
            "",
            "  vivado_ooc:",
            "    <<: *default",
            "    description: Vivado Out-of-Context synthesis target",
            "    filesets_append:",
            "      - xdc",
            "    default_tool: vivado",
            "    parameters:",
            *[f"      - {g.name}" for g in top_generics],
            "    tools:",
            "      vivado:",
            "        part: xc7a100tcsg324-1",
            "",
            "  lint_ghdl:",
            "    <<: *default",
            "    description: GHDL VHDL-2008 analysis target",
            "    default_tool: ghdl",
            "    tools:",
            "      ghdl:",
            '        analyze_options: ["--std=08"]',
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify aes_gcm_axi.core is up to date without modifying it",
    )
    parser.add_argument(
        "--output",
        default="aes_gcm_axi.core",
        help="Output FuseSoC .core file path",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    out_path = repo_root / args.output

    # Verify all static fileset paths exist on disk
    all_files = RGGEN_FILES + CORE_FILES + TOP_FILES + XDC_FILES + SDC_FILES
    missing = [f for f in all_files if not (repo_root / f).exists()]
    if missing:
        raise FileNotFoundError(f"Missing fileset entries: {', '.join(missing)}")

    top_generics = parse_generics(repo_root / "rtl/src/aes_gcm_axi_top.vhd", "aes_gcm_axi_top")
    core_generics = parse_generics(repo_root / "rtl/src/aes_gcm.vhd", "aes_gcm")

    if not top_generics or not core_generics:
        raise RuntimeError("Failed to parse generics from top or core entity")

    rendered = render_core(top_generics, core_generics)

    if args.check:
        if not out_path.exists() or out_path.read_text(encoding="utf-8") != rendered:
            print(
                f"ERROR: {out_path.name} is out of sync with VHDL generics. Run `make core`.",
                file=sys.stderr,
            )
            return 1
        print(
            f"[core] {out_path.name} is up to date "
            f"({len(top_generics)} top generics, {len(core_generics)} core generics)."
        )
        return 0

    out_path.write_text(rendered, encoding="utf-8")
    print(
        f"[core] Generated {out_path.name} "
        f"({len(top_generics)} top generics, {len(core_generics)} core generics, "
        f"{len(all_files)} verified files)."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
