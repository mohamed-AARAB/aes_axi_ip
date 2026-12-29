# ==============================================================================
# AMD Vivado 2025.2 Zynq-7010 Block Design Builder for aes_gcm_axi_top + AXI DMA
# Usage:
#   vivado -mode batch -source scripts/build_zynq7010_bd.tcl \
#          -tclargs [part] [out_dir]
# Example:
#   vivado -mode batch -source scripts/build_zynq7010_bd.tcl \
#          -tclargs xc7z010clg400-1 build/zynq7010_bd
# ==============================================================================

set script_dir [file dirname [file normalize [info script]]]
set ip_root    [file normalize [file join $script_dir ..]]

set PART    [expr {$argc >= 1 ? [lindex $argv 0] : "xc7z010clg400-1"}]
set OUT_DIR [expr {$argc >= 2 ? [lindex $argv 1] : [file join $ip_root build zynq7010_bd]}]

set ip_repo_dir [file join $ip_root build vivado_ip]
if {![file exists [file join $ip_repo_dir component.xml]]} {
  puts "INFO: Packaged IP not found at $ip_repo_dir; running package_vivado_ip.tcl..."
  set saved_argc $argc
  set saved_argv $argv
  set argc 2
  set argv [list $ip_repo_dir $PART]
  source [file join $script_dir package_vivado_ip.tcl]
  set argc $saved_argc
  set argv $saved_argv
}

file mkdir $OUT_DIR
create_project -force zynq7010_aes_gcm $OUT_DIR -part $PART
set_property target_language VHDL [current_project]

# Register packaged aes_gcm_axi IP repository
set_property ip_repo_paths [list $ip_repo_dir] [current_project]
update_ip_catalog -rebuild

# Add axis_aad_tagger.vhd as an RTL module reference source
add_files -norecurse [file join $ip_root rtl src axis_aad_tagger.vhd]
set_property file_type {VHDL} [get_files *axis_aad_tagger.vhd]
update_compile_order -fileset sources_1

# Create Block Design
set bd_name "zynq_aes_gcm_bd"
create_bd_design $bd_name

# 1. Zynq-7010 Processing System (PS7)
set ps7 [create_bd_cell -type ip -vlnv xilinx.com:ip:processing_system7:5.5 processing_system7_0]
set_property -dict [list \
  CONFIG.PCW_FPGA0_PERIPHERAL_FREQMHZ {100} \
  CONFIG.PCW_USE_M_AXI_GP0 {1} \
  CONFIG.PCW_USE_S_AXI_HP0 {1} \
  CONFIG.PCW_USE_FABRIC_INTERRUPT {1} \
  CONFIG.PCW_IRQ_F2P_INTR {1} \
] $ps7

# Expose DDR and FIXED_IO external interfaces
apply_bd_automation -rule xilinx.com:bd_rule:processing_system7 \
  -config {make_external "FIXED_IO, DDR" Master "Disable" Slave "Disable"} $ps7

# 2. Synchronous Reset Generator
set rst_ps7 [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset:5.0 rst_ps7_100M]
connect_bd_net [get_bd_pins processing_system7_0/FCLK_CLK0] \
               [get_bd_pins rst_ps7_100M/slowest_sync_clk] \
               [get_bd_pins processing_system7_0/M_AXI_GP0_ACLK] \
               [get_bd_pins processing_system7_0/S_AXI_HP0_ACLK]
connect_bd_net [get_bd_pins processing_system7_0/FCLK_RESET0_N] \
               [get_bd_pins rst_ps7_100M/ext_reset_in]

# 3. AXI DMA (Simple Mode, 128-bit AXIS & Memory-Map; SmartConnect adapts to 64-bit HP0)
set axi_dma [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_dma:7.1 axi_dma_0]
set_property -dict [list \
  CONFIG.c_include_sg {0} \
  CONFIG.c_m_axi_mm2s_data_width {128} \
  CONFIG.c_m_axi_s2mm_data_width {128} \
  CONFIG.c_m_axis_mm2s_tdata_width {128} \
  CONFIG.c_s_axis_s2mm_tdata_width {128} \
  CONFIG.c_mm2s_burst_size {16} \
  CONFIG.c_s2mm_burst_size {16} \
] $axi_dma

# 4. AAD Tagger Shim (RTL Module Reference)
set aad_tagger [create_bd_cell -type module -reference axis_aad_tagger axis_aad_tagger_0]
set_property -dict [list \
  CONFIG.G_AXIS_DATA_W {128} \
  CONFIG.G_AXI_ADDR_W {4} \
] $aad_tagger

# 5. AES-GCM AXI IP Core
set aes_gcm [create_bd_cell -type ip -vlnv user.org:crypto:aes_gcm_axi:1.0 aes_gcm_axi_0]
set_property -dict [list \
  CONFIG.G_AXIS_DATA_W {128} \
  CONFIG.G_PIPELINED {false} \
  CONFIG.G_GHASH_RADIX {16} \
  CONFIG.G_VERIFY_TAG {true} \
  CONFIG.G_ENABLE_ZEROIZE {true} \
] $aes_gcm

# Connect clocks and active-low resets
connect_bd_net [get_bd_pins processing_system7_0/FCLK_CLK0] \
               [get_bd_pins axi_dma_0/s_axi_lite_aclk] \
               [get_bd_pins axi_dma_0/m_axi_mm2s_aclk] \
               [get_bd_pins axi_dma_0/m_axi_s2mm_aclk] \
               [get_bd_pins axis_aad_tagger_0/aclk] \
               [get_bd_pins aes_gcm_axi_0/aclk]

connect_bd_net [get_bd_pins rst_ps7_100M/peripheral_aresetn] \
               [get_bd_pins axi_dma_0/axi_resetn] \
               [get_bd_pins axis_aad_tagger_0/aresetn] \
               [get_bd_pins aes_gcm_axi_0/aresetn]

# 6. AXI4-Stream Datapath: DMA MM2S -> axis_aad_tagger -> aes_gcm_axi -> DMA S2MM
connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXIS_MM2S] [get_bd_intf_pins axis_aad_tagger_0/s_axis]
connect_bd_intf_net [get_bd_intf_pins axis_aad_tagger_0/m_axis] [get_bd_intf_pins aes_gcm_axi_0/s_axis]
connect_bd_intf_net [get_bd_intf_pins aes_gcm_axi_0/m_axis] [get_bd_intf_pins axi_dma_0/S_AXIS_S2MM]

# Tie off unused streaming IV / exp_tag / arb_iv / tag ports (CSR mode: IV_SRC=1, TAG_AUTO_ACCEPT=1)
set const_zero_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 const_zero_1]
set_property -dict [list CONFIG.CONST_WIDTH {1} CONFIG.CONST_VAL {0}] $const_zero_1

set const_one_1 [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 const_one_1]
set_property -dict [list CONFIG.CONST_WIDTH {1} CONFIG.CONST_VAL {1}] $const_one_1

set const_zero_16 [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 const_zero_16]
set_property -dict [list CONFIG.CONST_WIDTH {16} CONFIG.CONST_VAL {0}] $const_zero_16

set const_zero_96 [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 const_zero_96]
set_property -dict [list CONFIG.CONST_WIDTH {96} CONFIG.CONST_VAL {0}] $const_zero_96

set const_zero_128 [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconstant:1.1 const_zero_128]
set_property -dict [list CONFIG.CONST_WIDTH {128} CONFIG.CONST_VAL {0}] $const_zero_128

connect_bd_net [get_bd_pins const_zero_96/dout]  [get_bd_pins aes_gcm_axi_0/s_axis_iv_tdata]
connect_bd_net [get_bd_pins const_zero_1/dout]   [get_bd_pins aes_gcm_axi_0/s_axis_iv_tuser] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_iv_tvalid] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_arb_iv_tvalid] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_arb_iv_tlast] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_arb_iv_tuser] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_exp_tag_tvalid] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_tid] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_tdest]
connect_bd_net [get_bd_pins const_zero_16/dout]  [get_bd_pins aes_gcm_axi_0/s_axis_arb_iv_tkeep]
connect_bd_net [get_bd_pins const_zero_128/dout] [get_bd_pins aes_gcm_axi_0/s_axis_arb_iv_tdata] \
                                                 [get_bd_pins aes_gcm_axi_0/s_axis_exp_tag_tdata]
connect_bd_net [get_bd_pins const_one_1/dout]    [get_bd_pins aes_gcm_axi_0/m_axis_tag_tready]

# 7. SmartConnect for PS7 GP0 -> {axi_dma, aes_gcm_axi, axis_aad_tagger}
set smc_gp0 [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 axi_smc_gp0]
set_property -dict [list CONFIG.NUM_SI {1} CONFIG.NUM_MI {3}] $smc_gp0

connect_bd_net [get_bd_pins processing_system7_0/FCLK_CLK0] [get_bd_pins axi_smc_gp0/aclk]
connect_bd_net [get_bd_pins rst_ps7_100M/peripheral_aresetn] [get_bd_pins axi_smc_gp0/aresetn]

connect_bd_intf_net [get_bd_intf_pins processing_system7_0/M_AXI_GP0] [get_bd_intf_pins axi_smc_gp0/S00_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_smc_gp0/M00_AXI] [get_bd_intf_pins axi_dma_0/S_AXI_LITE]
connect_bd_intf_net [get_bd_intf_pins axi_smc_gp0/M01_AXI] [get_bd_intf_pins aes_gcm_axi_0/s_axi]
connect_bd_intf_net [get_bd_intf_pins axi_smc_gp0/M02_AXI] [get_bd_intf_pins axis_aad_tagger_0/s_axi]

# 8. SmartConnect for {axi_dma MM2S, S2MM} -> PS7 HP0
set smc_hp0 [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 axi_smc_hp0]
set_property -dict [list CONFIG.NUM_SI {2} CONFIG.NUM_MI {1}] $smc_hp0

connect_bd_net [get_bd_pins processing_system7_0/FCLK_CLK0] [get_bd_pins axi_smc_hp0/aclk]
connect_bd_net [get_bd_pins rst_ps7_100M/peripheral_aresetn] [get_bd_pins axi_smc_hp0/aresetn]

connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXI_MM2S] [get_bd_intf_pins axi_smc_hp0/S00_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXI_S2MM] [get_bd_intf_pins axi_smc_hp0/S01_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_smc_hp0/M00_AXI] [get_bd_intf_pins processing_system7_0/S_AXI_HP0]

# 9. Interrupt Concatenation -> PS7 IRQ_F2P
set irq_concat [create_bd_cell -type ip -vlnv xilinx.com:ip:xlconcat:2.1 xlconcat_0]
set_property -dict [list CONFIG.NUM_PORTS {3}] $irq_concat
connect_bd_net [get_bd_pins aes_gcm_axi_0/irq_o]         [get_bd_pins xlconcat_0/In0]
connect_bd_net [get_bd_pins axi_dma_0/mm2s_introut]      [get_bd_pins xlconcat_0/In1]
connect_bd_net [get_bd_pins axi_dma_0/s2mm_introut]      [get_bd_pins xlconcat_0/In2]
connect_bd_net [get_bd_pins xlconcat_0/dout]             [get_bd_pins processing_system7_0/IRQ_F2P]

# 10. Address Assignment, Validation, Save, and HDL Wrapper Generation
assign_bd_address
validate_bd_design
save_bd_design

set bd_file [get_files ${bd_name}.bd]
set wrapper_path [make_wrapper -files $bd_file -top]
add_files -norecurse $wrapper_path
set_property top ${bd_name}_wrapper [current_fileset]
update_compile_order -fileset sources_1

puts "ZYNQ_BD_VALIDATE_PASS"
close_project
