import shutil
from pathlib import Path

from vunit import VUnit, VUnitCLI

cli = VUnitCLI()
cli.parser.add_argument(
    "--coverage",
    action="store_true",
    help="Enable NVC code coverage collection into ../../coverage/raw/*.ncdb",
)
args = cli.parse_args()
vu = VUnit.from_args(args=args, compile_builtins=False)

COV_RAW_DIR = Path(__file__).resolve().parents[2] / "coverage" / "raw"
if args.coverage:
    if COV_RAW_DIR.exists():
        shutil.rmtree(COV_RAW_DIR)
    COV_RAW_DIR.mkdir(parents=True, exist_ok=True)


def add_tb_config(tb, name, generics):
    """Add a VUnit configuration, giving each test a unique NVC .ncdb file under --coverage."""
    if not args.coverage:
        tb.add_config(name=name, generics=generics)
        return
    for test in tb.get_tests():
        ncdb = COV_RAW_DIR / f"{tb.name}__{name}__{test.name}.ncdb"
        test.add_config(
            name=name,
            generics=generics,
            sim_options={
                "nvc.elab_flags": [
                    "--cover=statement,branch,toggle,expression,fsm-state",
                    f"--cover-file={ncdb}",
                ]
            },
        )


# Optionally add VUnit's builtin HDL utilities for checking, logging, communication...
# See http://vunit.github.io/hdl_libraries.html.
vu.add_vhdl_builtins()
vu.add_com()
vu.add_verification_components()
vu.add_osvvm()
# vu.add_verilog_builtins()

# Create library 'lib'
lib = vu.add_library("lib")

# Add RgGen runtime, generated CSR block, RTL sources, and testbenches
rggen_rtl = "../../rtl/rggen-vhdl-rtl"
for f in [
    "rggen_rtl.vhd",
    "rggen_or_reducer.vhd",
    "rggen_mux.vhd",
    "rggen_bit_field.vhd",
    "rggen_bit_field_w01trg.vhd",
    "rggen_address_decoder.vhd",
    "rggen_backdoor_dummy.vhd",
    "rggen_register_common.vhd",
    "rggen_default_register.vhd",
    "rggen_adapter_common.vhd",
    "rggen_axi4lite_skid_buffer.vhd",
    "rggen_axi4lite_adapter.vhd",
]:
    lib.add_source_files(f"{rggen_rtl}/{f}")
lib.add_source_files("../../rtl/generated/aes_axi.vhd")
lib.add_source_files("../../rtl/src/*.vhd")
lib.add_source_files("../../rtl/bist/*.vhd")
lib.add_source_files("*.vhd")

# Set simulator options before add_config() so all configurations inherit them
vu.set_compile_option("nvc.a_flags", ["--relaxed"])
vu.set_sim_option("nvc.heap_size", "256m")
vu.set_sim_option(
    "ghdl.sim_flags",
    [
        "--backtrace-severity=warning",
        # "--assert-level=warning",
    ],
)

# Multi-configuration matrix for AXI-Stream gearboxes
tb_upsizer = lib.test_bench("tb_axis_upsizer")
for name, generics in [
    (
        "32_to_128_flush",
        {"S_DATA_W": 32, "M_DATA_W": 128, "FLUSH_ON_USER_CHANGE": True},
    ),
    (
        "64_to_128_flush",
        {"S_DATA_W": 64, "M_DATA_W": 128, "FLUSH_ON_USER_CHANGE": True},
    ),
    (
        "128_to_256_flush",
        {"S_DATA_W": 128, "M_DATA_W": 256, "FLUSH_ON_USER_CHANGE": True},
    ),
    ("8_to_128_flush", {"S_DATA_W": 8, "M_DATA_W": 128, "FLUSH_ON_USER_CHANGE": True}),
    (
        "32_to_128_noflush_stalls",
        {
            "S_DATA_W": 32,
            "M_DATA_W": 128,
            "FLUSH_ON_USER_CHANGE": False,
            "MASTER_STALL_PCT": 30,
            "SLAVE_STALL_PCT": 40,
        },
    ),
]:
    add_tb_config(tb_upsizer, name, generics)

tb_downsizer = lib.test_bench("tb_axis_downsizer")
for name, generics in [
    ("128_to_32_skip", {"S_DATA_W": 128, "M_DATA_W": 32, "SKIP_NULL_SLICES": True}),
    ("128_to_64_skip", {"S_DATA_W": 128, "M_DATA_W": 64, "SKIP_NULL_SLICES": True}),
    ("256_to_128_skip", {"S_DATA_W": 256, "M_DATA_W": 128, "SKIP_NULL_SLICES": True}),
    ("128_to_8_skip", {"S_DATA_W": 128, "M_DATA_W": 8, "SKIP_NULL_SLICES": True}),
    (
        "128_to_32_noskip_stalls",
        {
            "S_DATA_W": 128,
            "M_DATA_W": 32,
            "SKIP_NULL_SLICES": False,
            "MASTER_STALL_PCT": 30,
            "SLAVE_STALL_PCT": 40,
        },
    ),
]:
    add_tb_config(tb_downsizer, name, generics)

tb_wconv = lib.test_bench("tb_axis_width_converter")
for name, generics in [
    (
        "ext32_core128_skid",
        {
            "EXT_DATA_W": 32,
            "CORE_DATA_W": 128,
            "IN_REG_TYPE": 2,
            "OUT_REG_TYPE": 2,
            "MASTER_STALL_PCT": 25,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "ext64_core128_skid",
        {
            "EXT_DATA_W": 64,
            "CORE_DATA_W": 128,
            "IN_REG_TYPE": 2,
            "OUT_REG_TYPE": 2,
            "MASTER_STALL_PCT": 25,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "ext128_core128_bypass",
        {
            "EXT_DATA_W": 128,
            "CORE_DATA_W": 128,
            "IN_REG_TYPE": 0,
            "OUT_REG_TYPE": 0,
            "MASTER_STALL_PCT": 25,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "ext256_core128_skid",
        {
            "EXT_DATA_W": 256,
            "CORE_DATA_W": 128,
            "IN_REG_TYPE": 2,
            "OUT_REG_TYPE": 2,
            "MASTER_STALL_PCT": 25,
            "SLAVE_STALL_PCT": 25,
        },
    ),
]:
    add_tb_config(tb_wconv, name, generics)

# Multi-radix matrix for GF(2^128) multiplier and GHASH engine
tb_gf128 = lib.test_bench("tb_gf128_mul")
tb_ghash = lib.test_bench("tb_ghash")
for bits in (8, 16, 32, 128):
    add_tb_config(tb_gf128, f"radix_{bits}b", {"G_BITS_PER_CYCLE": bits})
    add_tb_config(tb_ghash, f"radix_{bits}b", {"G_BITS_PER_CYCLE": bits})

# Pipelined AES cipher block configs (with and without AES-192)
tb_aes_pipe = lib.test_bench("tb_aes_cipher_block_pipelined")
add_tb_config(tb_aes_pipe, "aes192_en", {"G_ENABLE_AES192": True})
add_tb_config(tb_aes_pipe, "aes192_dis", {"G_ENABLE_AES192": False})

# AES-GCTR configs: iterative and fully pipelined
tb_gctr = lib.test_bench("tb_aes_gctr")
add_tb_config(tb_gctr, "iterative", {"G_PIPELINED": False, "G_ENABLE_AES192": True})
add_tb_config(tb_gctr, "pipelined", {"G_PIPELINED": True, "G_ENABLE_AES192": True})

# Multi-width, endianness, pipeline, and stall matrix for top-level AES-GCM IP
tb_gcm = lib.test_bench("tb_aes_gcm")
for name, generics in [
    (
        "w32_le_stalls",
        {
            "G_AXIS_DATA_W": 32,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": False,
            "G_GHASH_RADIX": 16,
            "MASTER_STALL_PCT": 20,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "w64_le_no192_stalls",
        {
            "G_AXIS_DATA_W": 64,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": False,
            "G_PIPELINED": False,
            "G_GHASH_RADIX": 16,
            "MASTER_STALL_PCT": 20,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "w128_le_fast",
        {
            "G_AXIS_DATA_W": 128,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": False,
            "G_GHASH_RADIX": 16,
            "G_IN_REG_TYPE": 0,
            "G_OUT_REG_TYPE": 0,
        },
    ),
    (
        "w128_be_radix32",
        {
            "G_AXIS_DATA_W": 128,
            "G_AXIS_BIG_ENDIAN": True,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": False,
            "G_GHASH_RADIX": 32,
        },
    ),
    (
        "w256_le_stalls",
        {
            "G_AXIS_DATA_W": 256,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": False,
            "G_GHASH_RADIX": 16,
            "MASTER_STALL_PCT": 20,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "w128_pipe_radix128_linerate",
        {
            "G_AXIS_DATA_W": 128,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": True,
            "G_GHASH_RADIX": 128,
            "G_IN_REG_TYPE": 2,
            "G_OUT_REG_TYPE": 2,
        },
    ),
    (
        "w32_pipe_stalls",
        {
            "G_AXIS_DATA_W": 32,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": True,
            "G_GHASH_RADIX": 128,
            "MASTER_STALL_PCT": 20,
            "SLAVE_STALL_PCT": 25,
        },
    ),
    (
        "w256_pipe_stalls",
        {
            "G_AXIS_DATA_W": 256,
            "G_AXIS_BIG_ENDIAN": False,
            "G_ENABLE_AES192": True,
            "G_PIPELINED": True,
            "G_GHASH_RADIX": 128,
            "MASTER_STALL_PCT": 20,
            "SLAVE_STALL_PCT": 25,
        },
    ),
]:
    add_tb_config(tb_gcm, name, generics)

# Generic synthesizable hardware BIST configs (iterative 128b/32b + pipelined compact+zeroize)
tb_bist = lib.test_bench("tb_aes_gcm_hw_bist")
for name, generics in [
    (
        "iter128_le",
        {
            "G_PIPELINED": False,
            "G_AXIS_DATA_W": 128,
            "G_AXIS_BIG_ENDIAN": False,
            "G_GHASH_RADIX": 16,
            "G_COMPACT_SBOX": False,
            "G_ENABLE_ZEROIZE": False,
        },
    ),
    (
        "iter32_be",
        {
            "G_PIPELINED": False,
            "G_AXIS_DATA_W": 32,
            "G_AXIS_BIG_ENDIAN": True,
            "G_GHASH_RADIX": 16,
            "G_COMPACT_SBOX": False,
            "G_ENABLE_ZEROIZE": True,
        },
    ),
    (
        "pipe128_compact_zeroize",
        {
            "G_PIPELINED": True,
            "G_AXIS_DATA_W": 128,
            "G_AXIS_BIG_ENDIAN": False,
            "G_GHASH_RADIX": 128,
            "G_COMPACT_SBOX": True,
            "G_ENABLE_ZEROIZE": True,
        },
    ),
]:
    add_tb_config(tb_bist, name, generics)

# AXI4-Stream AAD byte-length tagger shim (for Xilinx AXI DMA integration)
tb_aad = lib.test_bench("tb_axis_aad_tagger")
for w in (32, 64, 128):
    add_tb_config(
        tb_aad,
        f"w{w}_stalls",
        {"G_AXIS_DATA_W": w, "MASTER_STALL_PCT": 20, "SLAVE_STALL_PCT": 25},
    )

# Assign per-test coverage DBs for testbenches without explicit add_config()
if args.coverage:
    configured_tbs = {
        "tb_axis_upsizer",
        "tb_axis_downsizer",
        "tb_axis_width_converter",
        "tb_gf128_mul",
        "tb_ghash",
        "tb_aes_cipher_block_pipelined",
        "tb_aes_gctr",
        "tb_aes_gcm",
        "tb_aes_gcm_hw_bist",
        "tb_axis_aad_tagger",
    }
    for tb in lib.get_test_benches():
        if tb.name not in configured_tbs:
            for test in tb.get_tests():
                ncdb = COV_RAW_DIR / f"{tb.name}__{test.name}.ncdb"
                test.set_sim_option(
                    "nvc.elab_flags",
                    [
                        "--cover=statement,branch,toggle,expression,fsm-state",
                        f"--cover-file={ncdb}",
                    ],
                )

# vu.set_sim_option("ghdl.viewer.gui", "surfer")

# Run vunit function
vu.main()
