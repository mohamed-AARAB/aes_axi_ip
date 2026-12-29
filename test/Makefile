# System-level cocotb testbench Makefile for aes_gcm_axi_top
# Usage examples:
#   make
#   make SIM=ghdl G_PIPELINED=true G_GHASH_RADIX=128
#   make SIM=nvc G_AXIS_DATA_W=32

SIM ?= ghdl
TOPLEVEL_LANG ?= vhdl

# Configurable DUT generics (override from CLI)
G_ENABLE_AES192   ?= true
G_PIPELINED       ?= false
G_AXIS_DATA_W     ?= 128
G_AXIS_BIG_ENDIAN ?= false
G_GHASH_RADIX     ?= 16
G_VERIFY_TAG      ?= true
G_ID_EN           ?= false
G_ID_W            ?= 4
G_DEST_EN         ?= false
G_DEST_W          ?= 4
G_IV_FIFO_DEPTH   ?= 0
G_COMPACT_SBOX     ?= false
G_ENABLE_ZEROIZE   ?= false
G_ENABLE_TAG_TRUNC ?= false
G_ENABLE_ARB_IV    ?= false
export G_ID_EN G_DEST_EN G_IV_FIFO_DEPTH

RGGEN_RTL := ../rtl/rggen-vhdl-rtl
RTL_SRC   := ../rtl/src

# Strict dependency order for GHDL and NVC (VHDL-2008)
VHDL_SOURCES += $(RGGEN_RTL)/rggen_rtl.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_or_reducer.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_mux.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_bit_field.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_bit_field_w01trg.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_address_decoder.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_backdoor_dummy.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_register_common.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_default_register.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_adapter_common.vhd
VHDL_SOURCES += $(RGGEN_RTL)/rggen_native_adapter.vhd
VHDL_SOURCES += ../rtl/generated/aes_axi.vhd

VHDL_SOURCES += $(RTL_SRC)/aes_pkg.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_funcs.vhd
VHDL_SOURCES += $(RTL_SRC)/inc32.vhd
VHDL_SOURCES += $(RTL_SRC)/sync_fifo.vhd
VHDL_SOURCES += $(RTL_SRC)/stream_fork.vhd
VHDL_SOURCES += $(RTL_SRC)/stream_join.vhd
VHDL_SOURCES += $(RTL_SRC)/byte_enable_masker.vhd
VHDL_SOURCES += $(RTL_SRC)/axis_register.vhd
VHDL_SOURCES += $(RTL_SRC)/axis_upsizer.vhd
VHDL_SOURCES += $(RTL_SRC)/axis_downsizer.vhd
VHDL_SOURCES += $(RTL_SRC)/axis_width_converter.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_key_expansion.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_cipher_block.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_cipher_block_pipelined.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_ecb_cipher_block.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_gctr.vhd
VHDL_SOURCES += $(RTL_SRC)/gf128_mul.vhd
VHDL_SOURCES += $(RTL_SRC)/ghash.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_gcm.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_gcm_csr_core.vhd
VHDL_SOURCES += $(RTL_SRC)/axil_to_csr.vhd
VHDL_SOURCES += $(RTL_SRC)/aes_gcm_axi_top.vhd

TOPLEVEL := aes_gcm_axi_top
COCOTB_TEST_MODULES := test_aes_axi
MODULE := test_aes_axi

EXTRA_ARGS += --std=08
SIM_ARGS += -gG_ENABLE_AES192=$(G_ENABLE_AES192)
SIM_ARGS += -gG_PIPELINED=$(G_PIPELINED)
SIM_ARGS += -gG_AXIS_DATA_W=$(G_AXIS_DATA_W)
SIM_ARGS += -gG_AXIS_BIG_ENDIAN=$(G_AXIS_BIG_ENDIAN)
SIM_ARGS += -gG_GHASH_RADIX=$(G_GHASH_RADIX)
SIM_ARGS += -gG_VERIFY_TAG=$(G_VERIFY_TAG)
SIM_ARGS += -gG_ID_EN=$(G_ID_EN)
SIM_ARGS += -gG_ID_W=$(G_ID_W)
SIM_ARGS += -gG_DEST_EN=$(G_DEST_EN)
SIM_ARGS += -gG_DEST_W=$(G_DEST_W)
SIM_ARGS += -gG_IV_FIFO_DEPTH=$(G_IV_FIFO_DEPTH)
SIM_ARGS += -gG_COMPACT_SBOX=$(G_COMPACT_SBOX)
SIM_ARGS += -gG_ENABLE_ZEROIZE=$(G_ENABLE_ZEROIZE)
SIM_ARGS += -gG_ENABLE_TAG_TRUNC=$(G_ENABLE_TAG_TRUNC)
SIM_ARGS += -gG_ENABLE_ARB_IV=$(G_ENABLE_ARB_IV)

include $(shell cocotb-config --makefiles)/Makefile.sim
