# AES-GCM AXI4-Stream / AXI4-Lite IP Core

Configurable, vendor-independent **VHDL-2008 NIST SP 800-38D AES-GCM** authenticated encryption and decryption IP core targeting both **FPGA** and **ASIC** flows. This reference site documents the streaming core (`aes_gcm`), AXI4-Lite SoC wrapper (`aes_gcm_axi_top`), AXI DMA AAD boundary tagger (`axis_aad_tagger`), and synthesizable hardware BIST (`aes_gcm_hw_bist` in `rtl/bist`).

---

## 1. Overview & Key Capabilities

- **Full NIST SP 800-38D AES-GCM:** Supports authenticated encryption, authenticated decryption, AAD-only (GMAC), empty frames, and arbitrary byte-aligned payload lengths with a single shared `aes_gctr` engine (reused for hash subkey `H = E_K(0^128)`, tag mask `E_K(J0)`, and payload keystream).
- **Selectable AES key sizes:** AES-128, optional AES-192 (`G_ENABLE_AES192`), and AES-256. Invalid or disabled key-size requests assert `key_error_o` / `STATUS.KEY_ERROR` while preserving any previously loaded valid key and `H`.
- **Two performance / area architectures:**
  - **Compact iterative (`G_PIPELINED = false`, `G_GHASH_RADIX = 1..64`):** Shared iterative AES round engine (11 / 13 / 15 cycles per block) paired with a radix-R `gf128_mul` multiplier.
  - **Line-rate pipelined (`G_PIPELINED = true`, `G_GHASH_RADIX = 128`):** 15-stage unrolled AES pipeline with single-cycle 128-bit GF(2<sup>128</sup>) multiply sustaining **1 block/cycle (128 bits/cycle, 0 bubble cycles)** on packet bodies (internal FIFO auto-scales 4 to 32 deep).
- **Configurable AXI4-Stream gearboxes (`G_AXIS_DATA_W = 8, 16, 32, 64, 128, 256`):** Parameterized `axis_width_converter` input/output gearboxes with selectable byte order (`G_AXIS_BIG_ENDIAN`), skid register slices (`G_IN_REG_TYPE`, `G_OUT_REG_TYPE`), optional `TID`/`TDEST` propagation, and `FLUSH_ON_USER_CHANGE = true` so AAD and payload never mix inside a single 128-bit core beat.
- **Dual control modes (`aes_gcm_axi_top`):**
  - **Streaming DMA mode (`CTRL.IV_SRC = 0`):** Per-packet 96-bit IV (`s_axis_iv_*`), expected tag (`s_axis_exp_tag_*`), and 128-bit tag output (`m_axis_tag_*`).
  - **CPU/CSR-driven mode (`CTRL.IV_SRC = 1`, `CTRL.TAG_AUTO_ACCEPT = 1`):** Program `IV[0..2]` and `EXP_TAG[0..3]` over AXI4-Lite, trigger `CMD.START_PKT`, and read `TAG[0..3]`.
- **Optional generics (zero area overhead when disabled):**
  - `G_IV_FIFO_DEPTH`: Power-of-2 prefetch FIFOs (`>= 2`) buffering `s_axis_iv_*` and `s_axis_exp_tag_*` (`0` = bypass).
  - `G_COMPACT_SBOX`: Replaces 256x8 ROM S-boxes with Canright GF(((2<sup>2</sup>)<sup>2</sup>)<sup>2</sup>) composite-field combinational logic (eliminates BRAMs; suited for ASIC and BRAM-free FPGA builds).
  - `G_ENABLE_ZEROIZE`: 1-cycle synchronous wipe via `CMD.ZEROIZE` / `zeroize_i`, clearing secret CSRs (`KEY[0..7]`, `IV[0..2]`, `EXP_TAG[0..3]`), round keys, `H`, `E_K(J0)`, GHASH state, and pipeline registers.
  - `G_ENABLE_TAG_TRUNC`: Supports all 7 NIST SP 800-38D tag lengths (128, 120, 112, 104, 96, 64, 32 bits) via `CTRL.TAG_LEN` / `tag_len_i` with LSB zero-masking and masked constant-time verification.
  - `G_ENABLE_ARB_IV`: Accepts pre-padded arbitrary-length IV streams on `s_axis_arb_iv_*` and reuses `u_ghash` to derive J<sub>0</sub> with zero extra multipliers.
- **Verification & portability:** Pure VHDL-2008, single active-low top-level reset (`aresetn`), write-only key and expected-tag CSRs, constant-time tag compare (`G_VERIFY_TAG = true`), maskable W1C interrupts (`irq_o`), zero inferred latches, zero combinational `valid -> ready` loops, and FuseSoC / Vivado IP-XACT packaging.

---

## 2. System Architecture & Control/Data Plane

`aes_gcm_axi_top` wraps the streaming `aes_gcm` core with the RgGen-generated AXI4-Lite register block (`aes_axi`), source muxing for streaming vs. CSR mode, tag snooping, packet counting, and interrupt generation.

- **Solid blue edges:** AXI4-Stream data path (`8..256b` external adapted to `128b` big-endian internal blocks).
- **Solid green edges:** GHASH authentication and 128-bit tag emission / verification path.
- **Dashed purple edges:** Control plane (AXI4-Lite CSRs, base/round keys, IV/mode/expected-tag control, status snooping, and `irq_o`).

@dotfile arch.dot "System Architecture and Control/Data/Auth Planes"

> **Note:** Within `aes_gcm_axi_top`, `CMD.SOFT_RST` and `CMD.ZEROIZE` drive `w_core_aresetn = 0` synchronously for one cycle while `aes_axi` clears `KEY[0..7]`, `IV[0..2]`, and `EXP_TAG[0..3]` via `hw_clear` on `CMD.ZEROIZE`.

---

## 3. Encrypt vs. Decrypt Dataflow

In AES-GCM, **GHASH always authenticates ciphertext (never plaintext)** plus AAD. Two `stream_fork` instances bracket `u_aes_gctr` so the core switches seamlessly between post-GCTR tapping (encrypt) and pre-GCTR tapping (decrypt):

- **Encrypt:** `u_out_fork` taps **post-GCTR** ciphertext + AAD into `u_ghash` (`u_in_fork` branch 1 is tied ready and unused).
- **Decrypt:** `u_in_fork` taps **pre-GCTR** incoming ciphertext + AAD directly into `u_ghash` in parallel with decryption (`u_out_fork` branch 1 is tied ready and unused).
- **AAD bypass:** Beats flagged with `s_axis_tuser(0) = '1'` pass straight through `u_aes_gctr` untouched without incrementing the counter or consuming keystream, yet still feed `u_ghash`.

@dotfile enc_dec.dot "Encrypt vs. Decrypt Dataflow"

---

## 4. Packet Lifecycle & Arbitrary-IV J<sub>0</sub> FSM

The main control FSM (`p_main_fsm` in `rtl/src/aes_gcm.vhd`) has seven RTL states: `ST_UNINIT`, `ST_KEY_EXP`, `ST_CALC_H`, `ST_READY`, `ST_CALC_J0_GHASH`, `ST_CALC_EJ0`, and `ST_PROCESS_PKT` (shown below split conceptually into data-streaming and final-tag phases).

- **Key-load priority:** In `ST_READY`, `key_valid_i = '1'` always preempts starting a new packet. An invalid/disabled key size returns to `ST_READY` with the prior key and `H` intact if a valid key already existed.
- **96-bit fast path vs. arbitrary IV:** When `G_ENABLE_ARB_IV = true` and `key_valid_i = '0'`, `s_axis_arb_iv_tvalid = '1'` enters `ST_CALC_J0_GHASH`, reusing `u_ghash` to compute `J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64)` before advancing to `ST_CALC_EJ0`.
- **Reset & zeroization:** `aresetn = '0'`, `CMD.SOFT_RST`, and `CMD.ZEROIZE` (via `w_core_aresetn` in `aes_gcm_axi_top`) synchronously return the FSM to `ST_UNINIT` in 1 cycle. On standalone `aes_gcm`, `zeroize_i` resets all submodules via `w_rst` while `aresetn = '0'` resets `r_state` to `ST_UNINIT`.

@dotfile fsm.dot "Packet Lifecycle and Arbitrary-IV J0 FSM"

---

## 5. Zynq-7010 AXI DMA Integration

Standard AMD AXI DMA MM2S streams do not carry a per-beat `TUSER` sideband. The `axis_aad_tagger` shim (`rtl/src/axis_aad_tagger.vhd`) sits between `AXI DMA MM2S` and `aes_gcm_axi_top/s_axis`, tagging the first `AAD_LEN_BYTES` of each frame with `tuser = "1"` (AAD) and all remaining bytes with `tuser = "0"` (Payload). When the AAD/Payload boundary falls mid-beat, its 2-state FSM (`ST_PASS`, `ST_SPLIT_REM`) splits the beat into a masked AAD beat (`tlast = 0`) followed by a right-shifted, LSB-aligned Payload beat with zero data loss and zero combinational `tvalid -> tready` paths.

@dotfile zynq.dot "Zynq-7010 AXI DMA SoC Integration"

---

## 6. Generics Reference Table

### `aes_gcm_axi_top` / `aes_gcm`

| Generic | Type | Default | Description |
| --- | --- | --- | --- |
| `G_ENABLE_AES192` | `boolean` | `true` (`false` on `aes_gcm`) | Include AES-192 key-expansion and pipeline muxing logic. |
| `G_PIPELINED` | `boolean` | `false` | `false` = iterative AES engine; `true` = 15-stage 1-block/cycle pipelined AES engine (auto-scales internal FIFO depth 4 to 32). |
| `G_AXIS_DATA_W` | `positive` | `128` | External AXI4-Stream `TDATA` width (`8, 16, 32, 64, 128, 256` bits). |
| `G_AXIS_BIG_ENDIAN` | `boolean` | `false` | `false` = standard AXI4-Stream little-endian bytes; `true` = NIST big-endian bytes. |
| `G_GHASH_RADIX` | `positive` | `16` | GF(2<sup>128</sup>) multiplier bits per cycle (must divide 128; use `128` with `G_PIPELINED = true` for 1-block/cycle throughput). |
| `G_VERIFY_TAG` | `boolean` | `true` | Enable constant-time decrypt tag verification against `s_axis_exp_tag_*` / `EXP_TAG[0..3]`. |
| `G_ID_EN` / `G_ID_W` | `boolean` / `positive` | `false` / `1` | Propagate `TID` through data and tag streams. |
| `G_DEST_EN` / `G_DEST_W` | `boolean` / `positive` | `false` / `1` | Propagate `TDEST` through data and tag streams. |
| `G_IN_REG_TYPE` / `G_OUT_REG_TYPE` | `natural` | `2` / `2` | Input / output gearbox `axis_register` mode (`0` = bypass, `1` = simple, `>= 2` = skid). |
| `G_IV_FIFO_DEPTH` | `natural` | `0` | Optional power-of-2 prefetch FIFO depth for `s_axis_iv_*` and `s_axis_exp_tag_*` (`0` = bypass, `>= 2` = enabled). |
| `G_COMPACT_SBOX` | `boolean` | `false` | `false` = 256x8 ROM S-box; `true` = Canright GF(((2<sup>2</sup>)<sup>2</sup>)<sup>2</sup>) composite-field combinational S-box (0 S-box ROMs). |
| `G_ENABLE_ZEROIZE` | `boolean` | `false` | Enable 1-cycle synchronous cryptographic zeroization via `CMD.ZEROIZE` / `zeroize_i`. |
| `G_ENABLE_TAG_TRUNC` | `boolean` | `false` | Enable NIST SP 800-38D truncated tag lengths (`128..32` bits) via `CTRL.TAG_LEN` / `tag_len_i`. |
| `G_ENABLE_ARB_IV` | `boolean` | `false` | Enable arbitrary-length IV stream (`s_axis_arb_iv_*`) reusing `u_ghash` to compute J<sub>0</sub>. |
| `G_AXI_ADDR_W` | `positive` | `8` | AXI4-Lite slave address width (`aes_gcm_axi_top` only, `>= 8`). |

### `axis_aad_tagger`

| Generic | Type | Default | Description |
| --- | --- | --- | --- |
| `G_AXIS_DATA_W` | `positive` | `128` | AXI4-Stream data width in bits (`32, 64, 128`). |
| `G_AXI_ADDR_W` | `positive` | `4` | AXI4-Lite slave address width in bits (`>= 4`). |

---

## 7. AXI4-Lite Register Map Summary

Generated automatically via RgGen from `registers/aes_axi.yml` into `rtl/generated/aes_axi.vhd`, `sw/generated/aes_axi.h`, and `rtl/generated/aes_axi.md`. A freestanding bare-metal C99 driver wrapper lives in `sw/aes_gcm_driver.h`.

### `aes_gcm_axi_top` CSR Map (Base + 256-Byte Space)

| Offset | Name | Access | Reset / Description |
| --- | --- | --- | --- |
| `0x00` | `VERSION` | ROF | Fixed `0xAE560100` (`ip_id = 0xAE56`, `major = 0x01`, `minor = 0x00`). |
| `0x04` | `CAPS` | RO | Hardware straps: `[0]` `pipelined`, `[1]` `aes192_en`, `[2]` `verify_tag_en`, `[3]` `big_endian`, `[4]` `zeroize_en`, `[5]` `tag_trunc_en`, `[6]` `arb_iv_en`, `[15:8]` `data_width_bytes` (`1..32`), `[23:16]` `ghash_radix` (`1..128`). |
| `0x08` | `CTRL` | RW | `[1:0]` `KEY_SIZE` (`0` = 128b, `1` = 192b, `2` = 256b), `[2]` `IV_SRC` (`0` = stream, `1` = CSR), `[3]` `DECRYPT` (CSR mode: `0` = enc, `1` = dec), `[4]` `TAG_AUTO_ACCEPT` (`1` = auto-sink into `TAG[0..3]`), `[7:5]` `TAG_LEN` (see below). |
| `0x0C` | `CMD` | W1TRG | One-shot triggers (reads return `0`): `[0]` `LOAD_KEY`, `[1]` `START_PKT`, `[2]` `SOFT_RST`, `[3]` `ZEROIZE`. |
| `0x10` | `STATUS` | RO | `[0]` `KEY_READY`, `[1]` `KEY_EXPANDED`, `[2]` `KEY_ERROR`, `[3]` `IV_PENDING`, `[4]` `EXP_TAG_PENDING`, `[5]` `TAG_CAPTURED`, `[6]` `LAST_TAG_MATCH`. |
| `0x14` | `IRQ_STATUS` | W1C | Sticky hardware-set flags: `[0]` `KEY_DONE`, `[1]` `KEY_ERR`, `[2]` `PKT_DONE`, `[3]` `TAG_MISMATCH`. |
| `0x18` | `IRQ_ENABLE` | RW | Per-bit enable mask driving active-high level `irq_o`. |
| `0x1C` | `PKT_COUNT` | RO | Completed packet counter (cleared on `aresetn` or `CMD.SOFT_RST`). |
| `0x20..0x3C` | `KEY[0..7]` | WO | 256-bit big-endian base key (`KEY[0]` = MSB; reads always return `0`; `hw_clear` on `CMD.ZEROIZE`). |
| `0x40..0x48` | `IV[0..2]` | RW | 96-bit big-endian IV for CSR mode (`IV[0]` = MSB; `hw_clear` on `CMD.ZEROIZE`). |
| `0x50..0x5C` | `EXP_TAG[0..3]` | WO | 128-bit big-endian expected tag for CSR decrypt mode (`EXP_TAG[0]` = MSB; reads return `0`; `hw_clear` on `CMD.ZEROIZE`). |
| `0x60..0x6C` | `TAG[0..3]` | RO | 128-bit big-endian most recently captured authentication tag (`TAG[0]` = MSB). |

`CTRL.TAG_LEN` encoding when `G_ENABLE_TAG_TRUNC = true`: `0` = 128-bit, `1` = 120-bit, `2` = 112-bit, `3` = 104-bit, `4` = 96-bit, `5` = 64-bit, `6` = 32-bit, `7` = 128-bit (default fallback).

### `axis_aad_tagger` CSR Map

| Offset | Name | Access | Description |
| --- | --- | --- | --- |
| `0x00` | `AAD_LEN_BYTES` | RW | Leading bytes per DMA frame tagged `m_axis_tuser = "1"` (supports byte strobes `s_axi_wstrb`). |
| `0x04` | `FRAME_COUNT` | RO | Completed output frame counter incremented on `m_axis_tvalid & m_axis_tready & m_axis_tlast`. |

---

## 8. Handshake & Byte-Ordering Contracts

- **Data stream byte order (`s_axis_*`, `m_axis_*`):**
  - `G_AXIS_BIG_ENDIAN = false` (default): Standard AXI4-Stream little-endian bytes (`tdata[7:0]` = byte 0, `tkeep[0]` = byte 0). Converted internally to NIST big-endian 128-bit blocks (`byte 0` at MSB `[127:120]`) after `u_in_gearbox`, and converted back before `u_out_gearbox`.
  - `G_AXIS_BIG_ENDIAN = true`: External NIST big-endian bytes (`tdata[W-1:W-8]` = byte 0, `tkeep[W/8-1]` = byte 0), adapted symmetrically at the top-level boundaries.
- **Control, key, IV, and tag byte order (always big-endian):** `key_i` (MSB-aligned for 128/192-bit keys), `s_axis_iv_tdata`, `s_axis_arb_iv_tdata` (`byte 0` at MSB `[127:120]`, `s_axis_arb_iv_tkeep[15]` = byte 0), `s_axis_exp_tag_tdata`, `m_axis_tag_tdata`, and CSR arrays `KEY[0..7]`, `IV[0..2]`, `EXP_TAG[0..3]`, `TAG[0..3]` (word 0 = MSB) are always big-endian regardless of `G_AXIS_BIG_ENDIAN`.
- **AAD vs. Payload boundary (`s_axis_tuser(0)`):** `'1'` marks AAD beats and `'0'` marks Payload beats. `axis_width_converter` uses `FLUSH_ON_USER_CHANGE = true` and `SKIP_NULL_SLICES = true` so AAD and Payload never pack into the same 128-bit block.
- **Empty & GMAC (AAD-only) frames:** Send a single null beat (`tkeep = 0`, `tlast = 1`, `tuser = 0`) for empty packets (NIST TC1), or send AAD beats (`tuser = 1`) ending with `tlast = 1` for GMAC.
- **Expected-tag timing & tag output (`m_axis_tag_*`):** Always emits 1 beat per packet (`m_axis_tag_tlast = '1'`). On decrypt with `G_VERIFY_TAG = true`, `s_axis_exp_tag_*` is eagerly latched during `ST_PROCESS_PKT` (supports early or late arrival). `m_axis_tag_tuser(0)` is `'1'` on a masked decrypt tag match and `'0'` on mismatch or encrypt.

---

## 9. Synthesis & Vivado 2025.2 Benchmarks

### Flattened RTL (GHDL `--synth` + Yosys, `make synth-check`)

Verified with **0 inferred latches, 0 combinational loops, and 0 structural errors**:

| `aes_gcm` Configuration | RTL Cells | Memories | Memory Bits | `$memrd` Ports | `sync_fifo` RAM |
| --- | ---: | ---: | ---: | ---: | --- |
| Iterative 32-bit, Radix-16 | 1,818 | 3 | 4,684 | 21 | 147b x 4 |
| Iterative 128-bit, Radix-16 | 1,708 | 3 | 4,684 | 21 | 147b x 4 |
| Pipelined 128-bit, Radix-128, AES-192 | 4,132 | 3 | 8,800 | 229 | 147b x 32 |
| Pipelined 256-bit, Radix-128, AES-192 | 4,226 | 3 | 8,800 | 229 | 147b x 32 |

### AMD Vivado 2025.2 Place-and-Route Benchmarks (Zynq-7010 & Zynq-7020, `make vivado-bench`)

| Target / Configuration | Part | Slice LUTs | Slice FFs | BRAM36 | DSP | Achieved Fmax | Throughput | Power |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `aes_gcm_hw_bist` (Iter 128b, Radix-16, ROM) | Zynq-7010 (`xc7z010-1`) | 6,312 (35.9%) | 5,740 (16.3%) | 4.0 (6.7%) | 0 | **124.81 MHz** | N/A | 0.237 W |
| `aes_gcm_axi_top` (Iter 128b, Radix-16, ROM) | Zynq-7010 (`xc7z010-1`) | 7,284 (41.4%) | 6,981 (19.8%) | 0.5 (0.8%) | 0 | **117.84 MHz** | **1.37 Gbps** (AES-128) | 0.229 W |
| `aes_gcm_axi_top` (Iter 128b, Radix-16, Canright) | Zynq-7010 (`xc7z010-1`) | 7,853 (44.6%) | 6,873 (19.5%) | 0.0 (0.0%) | 0 | 89.01 MHz | 1.04 Gbps (AES-128) | 0.398 W |
| `aes_gcm_axi_top` (Pipe 128b, Radix-128, ROM) | Zynq-7020 (`xc7z020-1`) | 25,164 (47.3%) | 6,553 (6.2%) | 56.0 (40.0%) | 0 | **111.57 MHz** | **14.28 Gbps** (1 blk/cyc) | 0.456 W |

- **Zynq-7010:** Iterative mode with ROM S-boxes uses 41.4% of PL LUTs (117.84 MHz, 1.37 Gbps AES-128), leaving comfortable fabric headroom for AXI Interconnect, AXI DMA, and `axis_aad_tagger`.
- **Zynq-7020:** Pipelined 1-block/cycle mode reaches 14.28 Gbps at 0.456 W (exceeds Zynq-7010's 17,600-LUT budget).
- **ROM vs. Canright S-box:** On 6-LUT Xilinx 7-Series devices, ROM S-boxes achieve higher Fmax, fewer LUTs, and lower power; `G_COMPACT_SBOX = true` eliminates BRAM usage (0.0%) for BRAM-constrained FPGAs and ASIC standard-cell libraries.

---

## 10. Quick Start Commands

```bash
# List all build, lint, format, synthesis, coverage, and verification targets
make help

# Regenerate AXI4-Lite CSR RTL, C header, and Markdown register map (RgGen)
make regs

# Auto-generate FuseSoC CAPI=2 core descriptor & check for generic drift
make core
make core-check

# Lint & format all 38 VHDL files (VSG summary) and 5 Python files (Ruff PEP 8)
make lint
make format

# Run GHDL --synth + Yosys structural/latch/loop checks (RTL or FPGA tech-mapped)
make synth-check
make synth-check SYNTH_TECH=xilinx

# Run full 327-test VUnit VHDL regression suite (NVC or GHDL)
make test-nvc
make test-ghdl

# Collect NVC code coverage (HTML + Cobertura XML + per-file RTL summary)
make coverage

# Run 18-test cocotb system-level suite + live C99 driver co-simulation
make test-cocotb SIM=ghdl
make -C test SIM=ghdl G_PIPELINED=true G_AXIS_DATA_W=128 G_GHASH_RADIX=128 \
  G_IV_FIFO_DEPTH=4 G_COMPACT_SBOX=true G_ENABLE_ZEROIZE=true \
  G_ENABLE_TAG_TRUNC=true G_ENABLE_ARB_IV=true G_ID_EN=true G_DEST_EN=true

# AMD Vivado 2025.2 IP packaging, Zynq-7010 DMA Block Design, and P&R benchmark
vivado -mode batch -source scripts/package_vivado_ip.tcl
vivado -mode batch -source scripts/build_zynq7010_bd.tcl
make vivado-bench VIVADO_PART=xc7z010clg400-1 VIVADO_TOP=aes_gcm_hw_bist VIVADO_CLK=125.0

# Build this Doxygen HTML documentation (docs/build/html/index.html)
make docs

# Run full local CI gate (lint + core-check + sw-check + synth-check + VUnit + cocotb)
make check
```

---

## 11. License

Licensed under the **Solderpad Hardware License, Version 2.1** (`Apache-2.0 WITH SHL-2.1`). See `LICENSE` in the IP root directory for details. Third-party RgGen VHDL runtime primitives under `rtl/rggen-vhdl-rtl/` are licensed under the **MIT License**.


