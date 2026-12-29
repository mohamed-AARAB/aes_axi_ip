# ==============================================================================
# Generic AMD Vivado Non-Project Synthesis & Implementation Benchmark Script
#
# Targets any Xilinx 7-series / UltraScale part (default: Zynq-7010 xc7z010clg400-1)
# and benchmarks either `aes_gcm_hw_bist` (generic hardware BIST) or
# `aes_gcm_axi_top` (OOC IP core).
#
# Usage:
#   vivado -mode batch -nojournal -nolog -source scripts/vivado_hw_bench.tcl \
#     -tclargs PART=xc7z010clg400-1 TOP=aes_gcm_hw_bist CLK_MHZ=100 \
#              G_PIPELINED=false G_GHASH_RADIX=16 G_COMPACT_SBOX=false IMPL=1
# ==============================================================================

set script_dir [file dirname [file normalize [info script]]]
set ip_root    [file normalize [file join $script_dir ".."]]

# Defaults (override via KEY=VALUE -tclargs)
array set cfg {
    PART             xc7z010clg400-1
    TOP              aes_gcm_hw_bist
    CLK_MHZ          100.0
    G_ENABLE_AES192  true
    G_PIPELINED      false
    G_AXIS_DATA_W    128
    G_GHASH_RADIX    16
    G_COMPACT_SBOX   false
    G_ENABLE_ZEROIZE false
    IMPL             1
    OUT_DIR          ""
}

foreach arg $argv {
    if {[regexp {^([^=]+)=(.*)$} $arg _ k v]} {
        set cfg($k) $v
    }
}

set clk_period [expr {1000.0 / double($cfg(CLK_MHZ))}]
set tag "${cfg(PART)}_${cfg(TOP)}_pipe_${cfg(G_PIPELINED)}_r${cfg(G_GHASH_RADIX)}_csb_${cfg(G_COMPACT_SBOX)}"
if {$cfg(OUT_DIR) eq ""} {
    set out_dir [file join $ip_root "build" "vivado_bench" $tag]
} else {
    set out_dir $cfg(OUT_DIR)
}
file mkdir $out_dir

puts "=============================================================================="
puts " Vivado Hardware Benchmark"
puts "   Part       : $cfg(PART)"
puts "   Top        : $cfg(TOP)"
puts "   Target Clk : $cfg(CLK_MHZ) MHz ([format %.3f $clk_period] ns)"
puts "   Generics   : PIPELINED=$cfg(G_PIPELINED) DATA_W=$cfg(G_AXIS_DATA_W) GHASH_RADIX=$cfg(G_GHASH_RADIX) COMPACT_SBOX=$cfg(G_COMPACT_SBOX) ZEROIZE=$cfg(G_ENABLE_ZEROIZE)"
puts "   Impl Flow  : $cfg(IMPL)"
puts "   Out Dir    : $out_dir"
puts "=============================================================================="

set_part $cfg(PART)

# Read RgGen VHDL runtime + generated CSRs + AES-GCM RTL + generic BIST
set rggen_dir [file join $ip_root "rtl" "rggen-vhdl-rtl"]
set rtl_dir   [file join $ip_root "rtl" "src"]

set vhdl_files [list \
    [file join $rggen_dir "rggen_rtl.vhd"] \
    [file join $rggen_dir "rggen_or_reducer.vhd"] \
    [file join $rggen_dir "rggen_mux.vhd"] \
    [file join $rggen_dir "rggen_bit_field.vhd"] \
    [file join $rggen_dir "rggen_bit_field_w01trg.vhd"] \
    [file join $rggen_dir "rggen_address_decoder.vhd"] \
    [file join $rggen_dir "rggen_backdoor_dummy.vhd"] \
    [file join $rggen_dir "rggen_register_common.vhd"] \
    [file join $rggen_dir "rggen_default_register.vhd"] \
    [file join $rggen_dir "rggen_adapter_common.vhd"] \
    [file join $rggen_dir "rggen_native_adapter.vhd"] \
    [file join $ip_root   "rtl" "generated" "aes_axi.vhd"] \
    [file join $rtl_dir   "aes_pkg.vhd"] \
    [file join $rtl_dir   "aes_funcs.vhd"] \
    [file join $rtl_dir   "inc32.vhd"] \
    [file join $rtl_dir   "sync_fifo.vhd"] \
    [file join $rtl_dir   "stream_fork.vhd"] \
    [file join $rtl_dir   "stream_join.vhd"] \
    [file join $rtl_dir   "byte_enable_masker.vhd"] \
    [file join $rtl_dir   "axis_register.vhd"] \
    [file join $rtl_dir   "axis_upsizer.vhd"] \
    [file join $rtl_dir   "axis_downsizer.vhd"] \
    [file join $rtl_dir   "axis_width_converter.vhd"] \
    [file join $rtl_dir   "aes_key_expansion.vhd"] \
    [file join $rtl_dir   "aes_cipher_block.vhd"] \
    [file join $rtl_dir   "aes_cipher_block_pipelined.vhd"] \
    [file join $rtl_dir   "aes_ecb_cipher_block.vhd"] \
    [file join $rtl_dir   "aes_gctr.vhd"] \
    [file join $rtl_dir   "gf128_mul.vhd"] \
    [file join $rtl_dir   "ghash.vhd"] \
    [file join $rtl_dir   "aes_gcm.vhd"] \
    [file join $rtl_dir   "aes_gcm_csr_core.vhd"] \
    [file join $rtl_dir   "axil_to_csr.vhd"] \
    [file join $rtl_dir   "aes_gcm_axi_top.vhd"] \
]

if {$cfg(TOP) eq "aes_gcm_hw_bist"} {
    lappend vhdl_files [file join $ip_root "rtl" "bist" "aes_gcm_hw_bist.vhd"]
}

foreach f $vhdl_files {
    read_vhdl -vhdl2008 $f
}

# Build generic list for synth_design
set gen_args [list \
    -generic G_ENABLE_AES192=$cfg(G_ENABLE_AES192) \
    -generic G_PIPELINED=$cfg(G_PIPELINED) \
    -generic G_AXIS_DATA_W=$cfg(G_AXIS_DATA_W) \
    -generic G_GHASH_RADIX=$cfg(G_GHASH_RADIX) \
    -generic G_COMPACT_SBOX=$cfg(G_COMPACT_SBOX) \
    -generic G_ENABLE_ZEROIZE=$cfg(G_ENABLE_ZEROIZE) \
]

# Synthesize out-of-context so any bus width benchmarks cleanly without IOB limits
eval synth_design -top $cfg(TOP) -part $cfg(PART) -mode out_of_context $gen_args

# Apply clock constraint matching top-level port name
if {$cfg(TOP) eq "aes_gcm_hw_bist"} {
    create_clock -name sys_clk -period $clk_period [get_ports clk_i]
} else {
    create_clock -name aclk -period $clk_period [get_ports aclk]
}

if {$cfg(IMPL) eq "1"} {
    opt_design
    place_design
    route_design
}

# Generate full reports
set util_rpt   [file join $out_dir "utilization.rpt"]
set timing_rpt [file join $out_dir "timing_summary.rpt"]
set power_rpt  [file join $out_dir "power.rpt"]

report_utilization    -file $util_rpt
report_timing_summary -file $timing_rpt -delay_type max -max_paths 5
report_power          -file $power_rpt

# Extract concise metrics
set wns "N/A"
set fmax "N/A"
set paths [get_timing_paths -max_paths 1 -setup]
if {[llength $paths] > 0} {
    set slack [get_property SLACK [lindex $paths 0]]
    if {$slack ne ""} {
        set wns [format "%.3f" $slack]
        set eff_period [expr {$clk_period - double($slack)}]
        if {$eff_period > 0.0} {
            set fmax [format "%.2f" [expr {1000.0 / $eff_period}]]
        }
    }
}

set luts   "0"
set ffs    "0"
set bram36 "0"
set dsp    "0"
set fp [open $util_rpt r]
set util_txt [read $fp]
close $fp

regexp {\|\s*Slice LUTs\*?\s*\|\s*(\d+)\s*\|}     $util_txt _ luts
regexp {\|\s*Slice Registers\s*\|\s*(\d+)\s*\|}  $util_txt _ ffs
regexp {\|\s*Block RAM Tile\s*\|\s*([0-9.]+)\s*\|} $util_txt _ bram36
regexp {\|\s*DSPs\s*\|\s*(\d+)\s*\|}             $util_txt _ dsp

set pwr "N/A"
set fp [open $power_rpt r]
set pwr_txt [read $fp]
close $fp
regexp {\|\s*Total On-Chip Power \(W\)\s*\|\s*([0-9.]+)\s*\|} $pwr_txt _ pwr

puts "=============================================================================="
puts "VIVADO_BENCH_SUMMARY: part=$cfg(PART) top=$cfg(TOP) impl=$cfg(IMPL) clk_mhz=$cfg(CLK_MHZ) wns_ns=$wns fmax_mhz=$fmax luts=$luts ffs=$ffs bram36=$bram36 dsp=$dsp power_w=$pwr"
puts "=============================================================================="
exit 0
