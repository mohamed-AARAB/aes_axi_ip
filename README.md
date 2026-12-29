# AXI4-Stream / AXI4-Lite AES-GCM IP Core

[![License: SHL-2.1](https://img.shields.io/badge/License-SHL--2.1-blue.svg)](LICENSE)

Configurable, vendor-independent VHDL-2008 **NIST SP 800-38D AES-GCM** authenticated encryption and decryption IP core designed for both **FPGA** and **ASIC** targets.

## Key Features

- **Full NIST SP 800-38D AES-GCM** (authenticated encryption, authenticated decryption, GMAC/AAD-only, empty frames, arbitrary byte lengths).
- **Runtime-selectable key sizes:** AES-128, optional AES-192 (`G_ENABLE_AES192`), and AES-256, with key-error reporting that preserves previously loaded keys.
- **Selectable AES & GHASH performance / area profiles:**
  - **Compact iterative mode (`G_PIPELINED = false`, `G_GHASH_RADIX = 1..64`):** Single shared iterative AES round engine (11/13/15 cycles/block) + radix-$R$ `gf128_mul`.
  - **Line-rate pipelined mode (`G_PIPELINED = true`, `G_GHASH_RADIX = 128`):** 15-stage unrolled AES pipeline + single-cycle 128-bit GF($2^{128}$) multiplier sustaining **128 bits/cycle (0 bubble cycles)** on packet bodies.
  - **Optional Canright composite-field S-box (`G_COMPACT_SBOX = true`):** Replaces all 256-entry S-box ROMs with GF($((2^2)^2)^2$) combinational logic for ASIC / ultra-compact FPGA targets.
- **Configurable AXI4-Stream data width (`G_AXIS_DATA_W`):** `8, 16, 32, 64, 128, 256` bits via parameterized `axis_upsizer` / `axis_downsizer` / `axis_width_converter` gearboxes with skid buffers (`G_IN_REG_TYPE`, `G_OUT_REG_TYPE`) and selectable byte order (`G_AXIS_BIG_ENDIAN`).
- **Dual control modes (`aes_gcm_axi_top`):**
  - **Streaming DMA mode (`CTRL.IV_SRC = 0`):** Zero-overhead per-packet 96-bit IV (`s_axis_iv_*`), expected tag (`s_axis_exp_tag_*`), and 128-bit tag output (`m_axis_tag_*`) with optional `TID`/`TDEST` propagation and optional prefetch FIFOs (`G_IV_FIFO_DEPTH`).
  - **CPU/CSR-driven mode (`CTRL.IV_SRC = 1`, `TAG_AUTO_ACCEPT = 1`):** Program `IV[0..2]` and `EXP_TAG[0..3]` via AXI4-Lite, trigger `CMD.START_PKT`, and read tags from `TAG[0..3]`.
- **Optional security & NIST extension generics (zero area overhead when disabled):**
  - **1-cycle cryptographic zeroization (`G_ENABLE_ZEROIZE`):** `CMD.ZEROIZE` / `zeroize_i` synchronously wipes all key schedules, CSRs (`KEY`, `IV`, `EXP_TAG`), $H$, $E_K(J_0)$, GHASH state, and pipeline registers.
  - **Truncated authentication tags (`G_ENABLE_TAG_TRUNC`):** Supports all 7 NIST SP 800-38D tag lengths (128, 120, 112, 104, 96, 64, 32 bits) via `CTRL.TAG_LEN` with masked constant-time verification.
  - **Arbitrary IV lengths (`G_ENABLE_ARB_IV`):** Accepts pre-padded arbitrary-length IV streams on `s_axis_arb_iv_*` and reuses `u_ghash` to compute $J_0 = \text{GHASH}_H(\text{IV} \| 0^{s+64} \| [\text{len}(\text{IV})]_{64})$ with zero extra multipliers.
- **Constant-time tag comparison** (`G_VERIFY_TAG = true`), **write-only secret key/expected-tag CSRs**, maskable sticky W1C interrupts (`irq_o`), hardware capability discovery (`CAPS`), and glitch-free datapath `SOFT_RST`.
- **FPGA & ASIC ready:** Pure portable VHDL-2008, single active-low top-level reset (`aresetn`), active-high synchronous internal resets, power-of-2 synchronous-read FIFO RAM inference, zero inferred latches, zero combinational `valid -> ready` loops, SDC/XDC constraints, auto-generated FuseSoC `CAPI=2` core, and Vivado IP packager.

---

## Architecture Overview

### Encrypt vs. Decrypt Dataflow

```mermaid
flowchart LR
  subgraph ENC["Encrypt Path (IV tuser = 0 | CTRL.DECRYPT = 0) — Post-GCTR GHASH Tap"]
    direction LR
    EIN["s_axis_*\nAAD + PT"] --> EGBI["u_in_gearbox\n8..256b to 128b BE\n(flush on AAD)"]
    EGBI --> EINF["u_in_fork\n(tap inactive)"]
    EINF --> EGCTR["aes_gctr\nAAD: bypass\nPT XOR E_K(ICB)"]
    EGCTR --> EOUTF["u_out_fork\n(ACTIVE TAP)"]
    EOUTF --> EGBO["u_out_gearbox\n128b BE to 8..256b"]
    EGBO --> EOUT["m_axis_*\nAAD + CT"]

    EICB["ICB = inc_32(J0)"] -.-> EGCTR
    EOUTF -->|"post-GCTR AAD + CT"| EGHASH["ghash\nRadix 1..128"]
    EEJ0["E_K(J0) + Mask"] -.-> EXOR["XOR E_K(J0)\n& tag_len_mask"]
    EGHASH --> EXOR
    EXOR --> ETAG["m_axis_tag_*\nTAG (tuser = 0)"]
  end

  subgraph DEC["Decrypt Path (IV tuser = 1 | CTRL.DECRYPT = 1) — Pre-GCTR GHASH Tap"]
    direction LR
    DIN["s_axis_*\nAAD + CT"] --> DGBI["u_in_gearbox\n8..256b to 128b BE\n(flush on AAD)"]
    DGBI --> DINF["u_in_fork\n(ACTIVE TAP)"]
    DINF --> DGCTR["aes_gctr\nAAD: bypass\nCT XOR E_K(ICB)"]
    DGCTR --> DOUTF["u_out_fork\n(tap inactive)"]
    DOUTF --> DGBO["u_out_gearbox\n128b BE to 8..256b"]
    DGBO --> DOUT["m_axis_*\nAAD + PT"]

    DICB["ICB = inc_32(J0)"] -.-> DGCTR
    DINF -->|"pre-GCTR AAD + CT"| DGHASH["ghash\nRadix 1..128"]
    DEJ0["E_K(J0) + Mask"] -.-> DXOR["XOR E_K(J0)\n& tag_len_mask"]
    DGHASH --> DXOR
    DEXP["EXP_TAG (128b)"] -.-> DCMP["Constant-Time Compare\n((calc XOR exp) & mask) == 0"]
    DXOR --> DCMP
    DCMP --> DTAG["m_axis_tag_*\nTAG (tuser = match)"]
  end
```

### Zynq-7010 AXI DMA SoC Integration

```mermaid
flowchart LR
  subgraph PS_TX["Zynq-7010 PS7 (TX Memory & CPU)"]
    DDR_TX["DDR3 Memory\nTX Buffer (AAD + PT/CT)\nvia S_AXI_HP0"]
    CPU["ARM Cortex-A9\nsw/zynq_dma_demo.c"]
  end

  subgraph PL["Zynq-7010 PL (Iterative Mode ~41.4% LUTs)"]
    IC["AXI SmartConnect\n(M_AXI_GP0)"]
    MM2S["AXI DMA MM2S\n(no tuser sideband)"]
    TAGGER["axis_aad_tagger\n0x0 AAD_LEN_BYTES\n0x4 FRAME_COUNT\nmid-beat split"]
    GCM["aes_gcm_axi_top\nIter 128b, Radix-16, ROM\n117.84 MHz | 1.37 Gbps"]
    S2MM["AXI DMA S2MM\n(same AXI DMA IP)"]
    SB["IV / Exp-Tag / Tag\nCSR (IV_SRC=1) or\ns_axis_iv / m_axis_tag"]
  end

  subgraph PS_RX["Zynq-7010 PS7 (RX Memory & GIC)"]
    DDR_RX["DDR3 Memory\nRX Buffer (AAD + CT/PT)\nvia S_AXI_HP0"]
    GIC["PS7 GIC\nIRQ_F2P"]
  end

  DDR_TX -->|"MM2S AXI4"| MM2S
  MM2S -->|"m_axis_mm2s"| TAGGER
  TAGGER -->|"tuser(0): 1=AAD"| GCM
  GCM -->|"AAD + CT/PT"| S2MM
  S2MM -->|"S2MM AXI4"| DDR_RX

  CPU -.->|"M_AXI_GP0"| IC
  IC -.->|"DMA CSRs"| MM2S
  IC -.->|"AAD_LEN"| TAGGER
  IC -.->|"KEY, CTRL, CMD, TAG"| GCM
  SB <-.-> GCM

  GCM -.->|"irq_o"| GIC
  S2MM -.->|"mm2s/s2mm introut"| GIC
```

### Design Highlights

- **Single shared `aes_gctr` engine:** Reused for $H = E_K(0^{128})$ during key setup, $E_K(J_0)$ at packet start, and payload GCTR encryption/decryption (no duplicate AES hardware).
- **AAD vs. Payload boundary signaling:** `s_axis_tuser(0) = '1'` marks AAD beats and `'0'` marks payload beats. AAD beats pass through `aes_gctr` without consuming keystream and feed `ghash`; `axis_upsizer` (`FLUSH_ON_USER_CHANGE = true`) guarantees AAD and payload never mix inside a single 128-bit core beat.
- **Empty & AAD-only (GMAC) frames:** Send a single null beat (`tkeep = 0`, `tlast = 1`) for empty packets (NIST TC1) or AAD beats ending with `tlast = 1` for GMAC.

---

## Top-Level Generics (`aes_gcm_axi_top` / `aes_gcm`)

| Generic | Type | Default | Description |
| --- | --- | --- | --- |
| `G_ENABLE_AES192` | `boolean` | `true` (`false` on `aes_gcm`) | Include AES-192 key-expansion & pipeline muxing logic. |
| `G_PIPELINED` | `boolean` | `false` | `false` = iterative AES core; `true` = 15-stage 1-block/cycle pipelined AES core (auto-scales internal FIFO depth 4 $\rightarrow$ 32). |
| `G_AXIS_DATA_W` | `positive` | `128` | External AXI4-Stream `TDATA` width (`8, 16, 32, 64, 128, 256`). |
| `G_AXIS_BIG_ENDIAN` | `boolean` | `false` | `false` = standard AXI4-Stream little-endian bytes; `true` = NIST big-endian bytes. |
| `G_GHASH_RADIX` | `positive` | `16` | GF($2^{128}$) multiplier bits/cycle (must divide 128; use `128` with `G_PIPELINED=true` for full 1-block/cycle line rate). |
| `G_VERIFY_TAG` | `boolean` | `true` | Enable constant-time decrypt tag verification against `s_axis_exp_tag_*` / `EXP_TAG[0..3]`. |
| `G_ID_EN` / `G_ID_W` | `boolean` / `positive` | `false` / `1` | Propagate `TID` through data and tag streams. |
| `G_DEST_EN` / `G_DEST_W` | `boolean` / `positive` | `false` / `1` | Propagate `TDEST` through data and tag streams. |
| `G_IN_REG_TYPE` / `G_OUT_REG_TYPE` | `natural` | `2` / `2` | Input/output gearbox register slices (`0`=bypass, `1`=simple, `>=2`=skid). |
| `G_IV_FIFO_DEPTH` | `natural` | `0` | Optional power-of-2 prefetch FIFO depth for `s_axis_iv_*` and `s_axis_exp_tag_*` (`0` = disabled, `>= 2` = enabled). |
| `G_COMPACT_SBOX` | `boolean` | `false` | `false` = 256-entry ROM S-box; `true` = Canright GF($((2^2)^2)^2$) composite-field combinational S-box (0 S-box ROMs). |
| `G_ENABLE_ZEROIZE` | `boolean` | `false` | Enable 1-cycle synchronous cryptographic zeroization via `CMD.ZEROIZE` / `zeroize_i`. |
| `G_ENABLE_TAG_TRUNC` | `boolean` | `false` | Enable NIST SP 800-38D truncated tag lengths (128..32 bits) via `CTRL.TAG_LEN` / `tag_len_i`. |
| `G_ENABLE_ARB_IV` | `boolean` | `false` | Enable arbitrary IV lengths via `s_axis_arb_iv_*` (reuses `u_ghash` to compute $J_0$). |
| `G_AXI_ADDR_W` | `positive` | `8` | AXI4-Lite slave address width (`aes_gcm_axi_top` only, $\ge 8$). |

---

## AXI4-Lite Register Map (`registers/aes_axi.yml`)

Generated automatically via RgGen into `rtl/generated/aes_axi.vhd`, `sw/generated/aes_axi.h`, and `rtl/generated/aes_axi.md`. A freestanding bare-metal C99 driver wrapper is provided in [sw/aes_gcm_driver.h](sw/aes_gcm_driver.h).

| Offset | Name | Access | Description |
| --- | --- | --- | --- |
| `0x00` | `VERSION` | RO | Fixed `0xAE560100` (IP ID `0xAE56`, v1.0). |
| `0x04` | `CAPS` | RO | Hardware straps: `[0]` `PIPELINED`, `[1]` `AES192_EN`, `[2]` `VERIFY_TAG_EN`, `[3]` `BIG_ENDIAN`, `[4]` `ZEROIZE_EN`, `[5]` `TAG_TRUNC_EN`, `[6]` `ARB_IV_EN`, `[15:8]` `DATA_WIDTH_BYTES`, `[23:16]` `GHASH_RADIX`. |
| `0x08` | `CTRL` | RW | `[1:0]` `KEY_SIZE` (`0`=128, `1`=192, `2`=256), `[2]` `IV_SRC`, `[3]` `DECRYPT`, `[4]` `TAG_AUTO_ACCEPT`, `[7:5]` `TAG_LEN` (`0`=128b .. `6`=32b). |
| `0x0C` | `CMD` | W1TRG | `[0]` `LOAD_KEY`, `[1]` `START_PKT`, `[2]` `SOFT_RST`, `[3]` `ZEROIZE` (reads return 0). |
| `0x10` | `STATUS` | RO | `[0]` `KEY_READY`, `[1]` `KEY_EXPANDED`, `[2]` `KEY_ERROR`, `[3]` `IV_PENDING`, `[4]` `EXP_TAG_PENDING`, `[5]` `TAG_CAPTURED`, `[6]` `LAST_TAG_MATCH`. |
| `0x14` | `IRQ_STATUS` | W1C | Sticky hardware-set flags: `[0]` `KEY_DONE`, `[1]` `KEY_ERR`, `[2]` `PKT_DONE`, `[3]` `TAG_MISMATCH`. |
| `0x18` | `IRQ_ENABLE` | RW | Per-bit enable mask driving `irq_o`. |
| `0x1C` | `PKT_COUNT` | RO | Completed packet counter (cleared on `aresetn` or `CMD.SOFT_RST`). |
| `0x20..0x3C` | `KEY[0..7]` | WO | 256-bit big-endian key (`KEY[0]` = MSB; reads always return `0`). |
| `0x40..0x48` | `IV[0..2]` | RW | 96-bit big-endian IV for CSR mode (`IV[0]` = MSB). |
| `0x50..0x5C` | `EXP_TAG[0..3]` | WO | 128-bit big-endian expected tag for CSR decrypt mode (`EXP_TAG[0]` = MSB). |
| `0x60..0x6C` | `TAG[0..3]` | RO | 128-bit big-endian most recently computed tag (`TAG[0]` = MSB). |

---

## Synthesis & FPGA Implementation Footprint

### Flattened RTL (GHDL `--synth` + Yosys, `make synth-check`)

Verified with **0 inferred latches, 0 combinational loops, 0 structural errors**:

| `aes_gcm` Configuration | RTL Cells | Memories | Memory Bits | `$memrd` Ports | `sync_fifo` RAM |
| --- | ---: | ---: | ---: | ---: | --- |
| Iterative 32-bit, Radix-16 | 1,818 | 3 | 4,684 | 21 | 147b × 4 |
| Iterative 128-bit, Radix-16 | 1,708 | 3 | 4,684 | 21 | 147b × 4 |
| Pipelined 128-bit, Radix-128, AES-192 | 4,132 | 3 | 8,800 | 229 | 147b × 32 |
| Pipelined 256-bit, Radix-128, AES-192 | 4,226 | 3 | 8,800 | 229 | 147b × 32 |

### AMD Vivado 2025.2 Place-and-Route Benchmarks (Xilinx 7-Series, `make vivado-bench`)

| Target / Configuration | Part | Slice LUTs | Slice FFs | BRAM36 | DSP | Achieved $F_{\max}$ | Throughput | Power |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `aes_gcm_hw_bist` (Iter 128b, Radix-16, ROM) | Zynq-7010 (`xc7z010-1`) | 6,312 (35.9%) | 5,740 (16.3%) | 4.0 (6.7%) | 0 | **124.81 MHz** | — | 0.237 W |
| `aes_gcm_axi_top` (Iter 128b, Radix-16, ROM) | Zynq-7010 (`xc7z010-1`) | 7,284 (41.4%) | 6,981 (19.8%) | 0.5 (0.8%) | 0 | **117.84 MHz** | **1.37 Gbps** (AES-128) | 0.229 W |
| `aes_gcm_axi_top` (Iter 128b, Radix-16, Canright) | Zynq-7010 (`xc7z010-1`) | 7,853 (44.6%) | 6,873 (19.5%) | 0.0 (0.0%) | 0 | 89.01 MHz | 1.04 Gbps (AES-128) | 0.398 W |
| `aes_gcm_axi_top` (Pipe 128b, Radix-128, ROM) | Zynq-7020 (`xc7z020-1`) | 25,164 (47.3%) | 6,553 (6.2%) | 56.0 (40.0%) | 0 | **111.57 MHz** | **14.28 Gbps** (1 blk/cyc) | 0.456 W |

> **7-Series Design Notes:** Iterative mode fits comfortably on a Zynq-7010 (~41% LUTs, leaving ~58% for PS7 + AXI DMA + `axis_aad_tagger`). Pipelined 1-block/cycle mode reaches **14.28 Gbps** at `0.456 W` on a speed-grade `-1` Zynq-7020 (exceeds Zynq-7010's 17,600-LUT budget). On 6-LUT Xilinx FPGAs, the ROM S-box outperforms Canright (`117.8` vs `89.0 MHz`, fewer LUTs, lower power), while `G_COMPACT_SBOX=true` eliminates BRAM usage (`0.0%`) and targets ASIC standard-cell libraries.

---

## Quick Start & Verification

```bash
# List all build, lint, test, and synthesis targets
make help

# Regenerate AXI4-Lite CSR RTL, C header, and Markdown register doc (requires RgGen)
make regs

# Auto-generate FuseSoC CAPI=2 core file from VHDL entity generics (and check drift)
make core
make core-check

# Run VSG (all 38 VHDL files, summary totals) and Ruff PEP 8 lint/format checks (5 Python files)
make lint
make format

# Run GHDL --synth + Yosys synthesis overview & latch/loop/structural checks
make synth-check
make synth-check SYNTH_TECH=xilinx    # Optional FPGA tech-mapped estimates (xilinx|ecp5|ice40)

# Run full 327-test VUnit VHDL regression suite (NVC or GHDL, includes hardware BIST & AAD tagger)
make test-nvc
make test-ghdl

# Collect NVC code coverage (HTML + Cobertura XML + per-file RTL summary table)
make coverage

# Run 18-test cocotb system-level testbench + live C99 driver co-simulation (GHDL or NVC)
make test-cocotb SIM=ghdl
make -C test SIM=ghdl G_PIPELINED=true G_AXIS_DATA_W=128 G_GHASH_RADIX=128 \
  G_IV_FIFO_DEPTH=4 G_COMPACT_SBOX=true G_ENABLE_ZEROIZE=true \
  G_ENABLE_TAG_TRUNC=true G_ENABLE_ARB_IV=true G_ID_EN=true G_DEST_EN=true
make -C test SIM=nvc  G_PIPELINED=true G_AXIS_DATA_W=128 G_GHASH_RADIX=128

# Vivado 2025.2 IP packaging, Zynq-7010 AXI DMA Block Design, and synth/impl benchmark
vivado -mode batch -source scripts/package_vivado_ip.tcl
vivado -mode batch -source scripts/build_zynq7010_bd.tcl
make vivado-bench VIVADO_PART=xc7z010clg400-1 VIVADO_TOP=aes_gcm_hw_bist VIVADO_CLK=125.0

# Generate HTML Doxygen documentation (docs/build/html/index.html)
make docs

# Full CI gate (lint + core-check + sw-check + synth-check + VUnit + cocotb/C-driver co-sim)
make check
```

---

## Repository Structure

```text
aes_axi_ip/
├── Makefile                    # Build, lint, format, synth-check, coverage, core, vivado-bench, test
├── aes_gcm_axi.core            # Auto-generated FuseSoC CAPI=2 core file
├── vsg_config.yaml             # VHDL Style Guide (VSG) coding standard configuration
├── ruff.toml                   # Ruff PEP 8 linting & formatting configuration for Python
├── constraints/                # Portable SDC (ASIC/Synopsys) & XDC (Vivado) timing constraints
├── registers/                  # RgGen AXI4-Lite register map & bus configuration
├── scripts/
│   ├── build_regs.sh           # RgGen regeneration script
│   ├── synth_check.py          # Parallel GHDL + Yosys RTL/FPGA synthesis checker & summary table
│   ├── coverage_report.py      # NVC coverage HTML/Cobertura parser & RTL summary table
│   ├── gen_fusesoc_core.py     # Automated VHDL-to-FuseSoC CAPI=2 core generator (--check)
│   ├── package_vivado_ip.tcl   # AMD Vivado IP-XACT packager script
│   ├── vivado_hw_bench.tcl     # Parameterized Vivado synth/place/route/timing/power benchmark
│   └── build_zynq7010_bd.tcl   # Zynq-7010 PS7 + AXI DMA + axis_aad_tagger Block Design script
├── rtl/
│   ├── src/                    # 21 portable VHDL-2008 RTL modules (aes_gcm_axi_top + axis_aad_tagger)
│   ├── bist/                   # Generic synthesizable hardware BIST (aes_gcm_hw_bist.vhd)
│   ├── generated/              # RgGen-generated VHDL CSR block & Markdown doc (gitignored)
│   └── rggen-vhdl-rtl/         # RgGen VHDL runtime primitives
├── sw/
│   ├── aes_gcm_driver.h        # Freestanding C99 bare-metal AXI4-Lite driver (with cosim MMIO hooks)
│   ├── zynq_dma_demo.c         # Bare-metal Zynq-7010 ARM Cortex-A9 AXI DMA demo application
│   └── generated/              # RgGen-generated aes_axi.h C header (gitignored)
├── docs/Doxyfile               # Doxygen VHDL documentation configuration
└── test/
    ├── Makefile                # cocotb system-level simulation Makefile (GHDL & NVC)
    ├── c_driver_cosim.c        # ctypes shared-library harness co-simulating sw/aes_gcm_driver.h
    ├── test_aes_axi.py         # 18 AXI4-Lite + AXI4-Stream cocotb tests (NIST, OpenSSL, C driver)
    └── vhdl/                   # 16 VUnit testbenches + run.py (328 test cases, NVC & GHDL)
```

---

## License

Licensed under the **Solderpad Hardware License, Version 2.1** (`Apache-2.0 WITH SHL-2.1`) — see [LICENSE](LICENSE) for full terms. Third-party RgGen VHDL runtime primitives under `rtl/rggen-vhdl-rtl/` are licensed under the **MIT License**.
