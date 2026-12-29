# ==============================================================================
# Synopsys Design Constraints (SDC) Template for aes_gcm_axi_top
# Target: ASIC (OpenROAD / Design Compiler / Genus) & SDC-based FPGA flows
# ==============================================================================
# Adjust CLK_PERIOD_NS to match your target frequency:
#   - 100 MHz -> 10.0 ns (conservative FPGA / iterative)
#   - 200 MHz ->  5.0 ns (Mid-range FPGA / pipelined)
#   - 250 MHz ->  4.0 ns (UltraScale+ / ASIC)
#   - 500 MHz ->  2.0 ns (Modern ASIC stdcell node)

set CLK_PERIOD_NS 5.0
set CLK_UNCERTAINTY_NS [expr {$CLK_PERIOD_NS * 0.05}]
set IO_IN_DELAY_MAX_NS [expr {$CLK_PERIOD_NS * 0.30}]
set IO_IN_DELAY_MIN_NS 0.2
set IO_OUT_DELAY_MAX_NS [expr {$CLK_PERIOD_NS * 0.30}]
set IO_OUT_DELAY_MIN_NS 0.0

# ------------------------------------------------------------------------------
# Primary Clock (Shared AXI4-Lite & AXI4-Stream clock domain)
# ------------------------------------------------------------------------------
create_clock -name aclk -period $CLK_PERIOD_NS [get_ports {aclk}]
set_clock_uncertainty -setup $CLK_UNCERTAINTY_NS [get_clocks {aclk}]
set_clock_uncertainty -hold  0.05                [get_clocks {aclk}]

# ------------------------------------------------------------------------------
# Reset Path
# Note: aresetn is synchronous into u_aes_gcm and asynchronous active-low into
#       u_csr (RgGen). If driven by an external reset synchronizer synchronized
#       to aclk, keep recovery/removal checked; otherwise uncomment false_path:
# ------------------------------------------------------------------------------
# set_false_path -from [get_ports {aresetn}]

# ------------------------------------------------------------------------------
# Input / Output Timing Budgets (Out-of-Context Standalone Characterization)
# ------------------------------------------------------------------------------
set all_inputs_no_clk [remove_from_collection [all_inputs] [get_ports {aclk}]]
set_input_delay  -clock [get_clocks {aclk}] -max $IO_IN_DELAY_MAX_NS  $all_inputs_no_clk
set_input_delay  -clock [get_clocks {aclk}] -min $IO_IN_DELAY_MIN_NS  $all_inputs_no_clk

set_output_delay -clock [get_clocks {aclk}] -max $IO_OUT_DELAY_MAX_NS [all_outputs]
set_output_delay -clock [get_clocks {aclk}] -min $IO_OUT_DELAY_MIN_NS [all_outputs]

# ------------------------------------------------------------------------------
# Optional ASIC Driving Cell & Output Load Placeholders
# ------------------------------------------------------------------------------
# set_driving_cell -lib_cell BUF_X4 [all_inputs]
# set_load 0.05 [all_outputs]
