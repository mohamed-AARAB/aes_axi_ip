# ==============================================================================
# Xilinx Vivado Design Constraints (XDC) Template for aes_gcm_axi_top
# Mode: Out-of-Context (OOC) Standalone Synthesis / Implementation
# ==============================================================================
# Adjust CLK_PERIOD_NS for target device:
#   - Artix-7 / Kintex-7 iterative : 6.667 ns (150 MHz) - 5.0 ns (200 MHz)
#   - Kintex-7 / UltraScale+ pipe  : 5.0 ns (200 MHz) - 3.333 ns (300 MHz)

set CLK_PERIOD_NS 5.0

# ------------------------------------------------------------------------------
# Primary Clock
# ------------------------------------------------------------------------------
create_clock -name aclk -period $CLK_PERIOD_NS [get_ports {aclk}]

# ------------------------------------------------------------------------------
# Standalone OOC I/O Budgets (remove or relax when integrated into a Block Design)
# ------------------------------------------------------------------------------
set io_in_max  [expr {$CLK_PERIOD_NS * 0.25}]
set io_out_max [expr {$CLK_PERIOD_NS * 0.25}]

set non_clk_inputs [remove_from_collection [all_inputs] [get_ports {aclk}]]
set_input_delay  -clock [get_clocks {aclk}] -max $io_in_max  $non_clk_inputs
set_input_delay  -clock [get_clocks {aclk}] -min 0.2         $non_clk_inputs
set_output_delay -clock [get_clocks {aclk}] -max $io_out_max [all_outputs]
set_output_delay -clock [get_clocks {aclk}] -min 0.0         [all_outputs]

# ------------------------------------------------------------------------------
# Reset Notes
# aresetn is driven synchronously inside u_aes_gcm and asynchronously inside
# u_csr (RgGen). When driven by Xilinx proc_sys_reset, it is synchronous to aclk
# and requires no false path. If driven from an asynchronous button/pin, uncomment:
# ------------------------------------------------------------------------------
# set_false_path -from [get_ports {aresetn}]

# ------------------------------------------------------------------------------
# Optional Synthesis Placement / Memory Hints (uncomment as needed)
# ------------------------------------------------------------------------------
# Force sync_fifo RAM into distributed LUTRAM (default for depth 4/32) or BRAM:
# set_property RAM_STYLE distributed [get_cells -hier -filter {NAME =~ *u_iv_fifo/ram_mem*}]
# set_property RAM_STYLE block       [get_cells -hier -filter {NAME =~ *u_exp_tag_fifo/ram_mem*}]
