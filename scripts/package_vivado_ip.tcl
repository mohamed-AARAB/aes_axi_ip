# ==============================================================================
# Vivado IP Packager Script for aes_gcm_axi_top
# Usage:
#   vivado -mode batch -source scripts/package_vivado_ip.tcl \
#          -tclargs [output_ip_dir] [part]
# Example:
#   vivado -mode batch -source scripts/package_vivado_ip.tcl \
#          -tclargs build/vivado_ip xc7a100tcsg324-1
# ==============================================================================

set script_dir [file dirname [file normalize [info script]]]
set ip_root    [file normalize [file join $script_dir ..]]

set out_dir [expr {$argc >= 1 ? [lindex $argv 0] : [file join $ip_root build vivado_ip]}]
set part    [expr {$argc >= 2 ? [lindex $argv 1] : "xc7a100tcsg324-1"}]

set proj_dir [file join $out_dir _pkg_proj]
file mkdir $out_dir

create_project -force aes_gcm_axi_pkg $proj_dir -part $part
set_property target_language VHDL [current_project]

# Strict dependency-ordered VHDL-2008 source list
set rggen_dir [file join $ip_root rtl rggen-vhdl-rtl]
set rtl_dir   [file join $ip_root rtl src]

set vhdl_files [list \
  [file join $rggen_dir rggen_rtl.vhd] \
  [file join $rggen_dir rggen_or_reducer.vhd] \
  [file join $rggen_dir rggen_mux.vhd] \
  [file join $rggen_dir rggen_bit_field.vhd] \
  [file join $rggen_dir rggen_bit_field_w01trg.vhd] \
  [file join $rggen_dir rggen_address_decoder.vhd] \
  [file join $rggen_dir rggen_backdoor_dummy.vhd] \
  [file join $rggen_dir rggen_register_common.vhd] \
  [file join $rggen_dir rggen_default_register.vhd] \
  [file join $rggen_dir rggen_adapter_common.vhd] \
  [file join $rggen_dir rggen_native_adapter.vhd] \
  [file join $ip_root rtl generated aes_axi.vhd] \
  [file join $rtl_dir aes_pkg.vhd] \
  [file join $rtl_dir aes_funcs.vhd] \
  [file join $rtl_dir inc32.vhd] \
  [file join $rtl_dir sync_fifo.vhd] \
  [file join $rtl_dir stream_fork.vhd] \
  [file join $rtl_dir stream_join.vhd] \
  [file join $rtl_dir byte_enable_masker.vhd] \
  [file join $rtl_dir axis_register.vhd] \
  [file join $rtl_dir axis_upsizer.vhd] \
  [file join $rtl_dir axis_downsizer.vhd] \
  [file join $rtl_dir axis_width_converter.vhd] \
  [file join $rtl_dir aes_key_expansion.vhd] \
  [file join $rtl_dir aes_cipher_block.vhd] \
  [file join $rtl_dir aes_cipher_block_pipelined.vhd] \
  [file join $rtl_dir aes_ecb_cipher_block.vhd] \
  [file join $rtl_dir aes_gctr.vhd] \
  [file join $rtl_dir gf128_mul.vhd] \
  [file join $rtl_dir ghash.vhd] \
  [file join $rtl_dir aes_gcm.vhd] \
  [file join $rtl_dir aes_gcm_csr_core.vhd] \
  [file join $rtl_dir axil_to_csr.vhd] \
  [file join $rtl_dir aes_gcm_axi_top.vhd] \
]

add_files -norecurse $vhdl_files
set_property file_type {VHDL 2008} [get_files *.vhd]
# Mark top wrapper as standard VHDL (UG1118) so Vivado IP Packager emits 0 critical warnings
set_property file_type {VHDL} [get_files *aes_gcm_axi_top.vhd]
set_property top aes_gcm_axi_top [current_fileset]
update_compile_order -fileset sources_1

# Package into IP-XACT component.xml
ipx::package_project -root_dir $out_dir \
  -vendor user.org \
  -library crypto \
  -name aes_gcm_axi \
  -version 1.0 \
  -taxonomy {/Communication_&_Networking/Security} \
  -import_files \
  -set_current true

set core [ipx::current_core]
set_property display_name {AES-GCM AXI4-Stream / AXI4-Lite IP} $core
set_property description  {Configurable NIST SP 800-38D AES-GCM IP Core (Iterative or 1-Block/Cycle Pipelined, 8-256b AXIS, AXI4-Lite CSRs)} $core

# Associate all AXI4-Lite and AXI4-Stream interfaces with aclk
set clk_if [ipx::get_bus_interfaces aclk -of_objects $core]
if {$clk_if ne ""} {
  ipx::add_bus_parameter ASSOCIATED_BUSIF $clk_if
  set_property value {s_axi:s_axis:m_axis:s_axis_iv:s_axis_arb_iv:s_axis_exp_tag:m_axis_tag} \
    [ipx::get_bus_parameters ASSOCIATED_BUSIF -of_objects $clk_if]
  ipx::add_bus_parameter ASSOCIATED_RESET $clk_if
  set_property value {aresetn} \
    [ipx::get_bus_parameters ASSOCIATED_RESET -of_objects $clk_if]
}

# Infer interrupt interface for irq_o
ipx::infer_bus_interface irq_o xilinx.com:signal:interrupt_rtl:1.0 $core

ipx::create_xgui_files $core
ipx::update_checksums $core
ipx::check_integrity $core
ipx::save_core $core

close_project
puts "Vivado IP packaged successfully at: $out_dir"
