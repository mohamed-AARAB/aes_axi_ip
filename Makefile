# Top-level Makefile for the AES-GCM AXI4-Stream IP
# Run `make` or `make help` to list available targets.

.DEFAULT_GOAL := help

# ==============================================================================
# Configuration (override on CLI, e.g. `make test SIM=ghdl TEST="*aes_gctr*"`)
# ==============================================================================
PYTHON      ?= python3
SIM         ?= nvc
JOBS        ?= $(shell nproc 2>/dev/null || echo 4)
TEST        ?=
VUNIT_FLAGS ?=
DOXYGEN     ?= doxygen
VSG         ?= vsg
VSG_FORMAT  ?= summary
RUFF        ?= ruff

RTL_DIR     := rtl/src
BIST_DIR    := rtl/bist
VUNIT_DIR   := test/vhdl
COCOTB_DIR  := test
RTL_FILES   := $(sort $(wildcard $(RTL_DIR)/*.vhd))
BIST_FILES  := $(sort $(wildcard $(BIST_DIR)/*.vhd))
TB_FILES    := $(sort $(wildcard $(VUNIT_DIR)/*.vhd))
VHDL_FILES  := $(RTL_FILES) $(BIST_FILES) $(TB_FILES)
PY_FILES    := $(sort $(wildcard scripts/*.py) $(wildcard $(COCOTB_DIR)/*.py) $(wildcard $(VUNIT_DIR)/*.py))
DOCS_DIR    := docs
DIAG_DIR    := $(DOCS_DIR)/diagrams
DIAG_DOTS   := $(sort $(wildcard $(DIAG_DIR)/*.dot))
DIAG_SVGS   := $(DIAG_DOTS:.dot=.svg)
DOXYFILE    := $(DOCS_DIR)/Doxyfile
DOCS_BUILD  := $(DOCS_DIR)/build
DOT         ?= dot
VSG_CONFIG  := vsg_config.yaml

.PHONY: help compile test test-list test-nvc test-ghdl test-cocotb \
        coverage regs core core-check sw-check diagrams docs lint format synth-check \
        vivado-bench check clean distclean

# ==============================================================================
# Help
# ==============================================================================
help: ## Show this help message
	@echo "AES-GCM AXI4-Stream IP - Build, Test & Documentation Targets"
	@echo ""
	@echo "Usage: make <target> [SIM=nvc|ghdl] [JOBS=N] [TEST=\"pattern\"] [VUNIT_FLAGS=\"...\"]"
	@echo ""
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

# ==============================================================================
# Compilation & Unit Testing (VUnit)
# ==============================================================================
compile: ## Compile all VHDL RTL and VUnit testbenches without simulating
	cd $(VUNIT_DIR) && VUNIT_SIMULATOR=$(SIM) $(PYTHON) run.py --compile $(VUNIT_FLAGS)

test: ## Run VUnit regression suite (supports SIM, JOBS, TEST, VUNIT_FLAGS)
	cd $(VUNIT_DIR) && VUNIT_SIMULATOR=$(SIM) $(PYTHON) run.py -p $(JOBS) $(VUNIT_FLAGS) $(if $(TEST),"$(TEST)")

test-list: ## List all VUnit test cases and configurations
	cd $(VUNIT_DIR) && VUNIT_SIMULATOR=$(SIM) $(PYTHON) run.py --list $(if $(TEST),"$(TEST)")

test-nvc: ## Run VUnit regression suite using NVC
	$(MAKE) test SIM=nvc

test-ghdl: ## Run VUnit regression suite using GHDL
	$(MAKE) test SIM=ghdl

test-cocotb: ## Run cocotb system-level testbench in test/
	$(MAKE) -C $(COCOTB_DIR) SIM=$(SIM)

coverage: ## Run NVC VUnit tests with --cover and generate HTML/Cobertura + RTL summary table
	cd $(VUNIT_DIR) && VUNIT_SIMULATOR=nvc $(PYTHON) run.py --coverage -p $(JOBS) $(VUNIT_FLAGS) $(if $(TEST),"$(TEST)")
	@$(PYTHON) scripts/coverage_report.py --cov-dir coverage

# ==============================================================================
# Register Generation (RgGen)
# ==============================================================================
regs: ## Generate CSR VHDL, SystemVerilog, C headers, and Markdown via RgGen
	bash scripts/build_regs.sh

core: ## Auto-generate FuseSoC aes_gcm_axi.core directly from VHDL entity generics
	@$(PYTHON) scripts/gen_fusesoc_core.py

core-check: ## Verify FuseSoC aes_gcm_axi.core is up to date with VHDL generics
	@$(PYTHON) scripts/gen_fusesoc_core.py --check

sw-check: ## Compile-check freestanding bare-metal C99 driver header
	gcc -std=c99 -Wall -Wextra -Werror -pedantic -fsyntax-only -x c sw/aes_gcm_driver.h

# ==============================================================================
# Documentation & Architecture Diagrams (Graphviz + Doxygen)
# ==============================================================================
$(DIAG_DIR)/%.svg: $(DIAG_DIR)/%.dot
	@command -v $(DOT) >/dev/null 2>&1 || { \
		echo "Error: '$(DOT)' (Graphviz) not found in PATH."; \
		exit 1; \
	}
	$(DOT) -Tsvg $< -o $@

diagrams: $(DIAG_SVGS) ## Render all Graphviz architecture diagrams into docs/diagrams/*.svg

docs: diagrams ## Generate HTML RTL documentation with Doxygen into docs/build/html
	@command -v $(DOXYGEN) >/dev/null 2>&1 || { \
		echo "Error: '$(DOXYGEN)' not found in PATH. Install doxygen (e.g. 'sudo pacman -S doxygen' or 'sudo apt install doxygen')."; \
		exit 1; \
	}
	@mkdir -p $(DOCS_BUILD)
	$(DOXYGEN) $(DOXYFILE)
	@echo "Documentation generated at $(DOCS_BUILD)/html/index.html"

# ==============================================================================
# Linting & Formatting (VSG for VHDL RTL + TBs, Ruff for Python)
# ==============================================================================
lint: ## Check all VHDL (VSG summary) and Python (Ruff) style & formatting
	@command -v $(VSG) >/dev/null 2>&1 || { \
		echo "Error: '$(VSG)' not found in PATH."; \
		exit 1; \
	}
	@command -v $(RUFF) >/dev/null 2>&1 || { \
		echo "Error: '$(RUFF)' not found in PATH. Install with 'pip install ruff' or 'sudo pacman -S ruff'."; \
		exit 1; \
	}
	@echo "=== VHDL Lint ($(words $(VHDL_FILES)) files: $(words $(RTL_FILES)) RTL + $(words $(TB_FILES)) TB) ==="
	@bash -o pipefail -c '$(VSG) -c $(VSG_CONFIG) -p $(JOBS) -of $(VSG_FORMAT) -f $(VHDL_FILES) | \
		awk '\''{ print; for (i=1; i<=NF; i++) { if ($$i == "[Error:") { files++; err += int($$(i+1)); } else if ($$i == "[Warning:") { warn += int($$(i+1)); } } } \
		     END { if (files > 0) printf "VHDL Summary: %d files checked, %d errors, %d warnings\n", files, err, warn; }'\'''
	@echo "=== Python Lint & Format Check (PEP 8 / Ruff, $(words $(PY_FILES)) files) ==="
	@$(RUFF) check $(PY_FILES)
	@$(RUFF) format --check $(PY_FILES)

format: ## Format all VHDL (VSG) and Python (Ruff) files in-place
	@command -v $(VSG) >/dev/null 2>&1 || { \
		echo "Error: '$(VSG)' not found in PATH."; \
		exit 1; \
	}
	@command -v $(RUFF) >/dev/null 2>&1 || { \
		echo "Error: '$(RUFF)' not found in PATH. Install with 'pip install ruff' or 'sudo pacman -S ruff'."; \
		exit 1; \
	}
	@echo "=== Formatting VHDL ($(words $(VHDL_FILES)) files: $(words $(RTL_FILES)) RTL + $(words $(TB_FILES)) TB) ==="
	@bash -o pipefail -c '$(VSG) -c $(VSG_CONFIG) --fix -p $(JOBS) -of $(VSG_FORMAT) -f $(VHDL_FILES) | \
		awk '\''{ print; for (i=1; i<=NF; i++) { if ($$i == "[Error:") { files++; err += int($$(i+1)); } else if ($$i == "[Warning:") { warn += int($$(i+1)); } } } \
		     END { if (files > 0) printf "VHDL Summary: %d files checked, %d errors, %d warnings\n", files, err, warn; }'\'''
	@echo "=== Formatting Python (PEP 8 / Ruff, $(words $(PY_FILES)) files) ==="
	@$(RUFF) check --fix $(PY_FILES)
	@$(RUFF) format $(PY_FILES)

# ==============================================================================
# Synthesis Readiness Check (GHDL --synth + Yosys latch/loop/structural checks)
# ==============================================================================
SYNTH_WORK    := /tmp/aes_gcm_synth_check
SYNTH_TOP     ?= aes_gcm_axi_top
SYNTH_TECH    ?= rtl
SYNTH_CONFIGS ?=
RGGEN_DIR   := rtl/rggen-vhdl-rtl
RGGEN_SRCS  := $(RGGEN_DIR)/rggen_rtl.vhd $(RGGEN_DIR)/rggen_or_reducer.vhd \
               $(RGGEN_DIR)/rggen_mux.vhd $(RGGEN_DIR)/rggen_bit_field.vhd \
               $(RGGEN_DIR)/rggen_bit_field_w01trg.vhd $(RGGEN_DIR)/rggen_address_decoder.vhd \
               $(RGGEN_DIR)/rggen_backdoor_dummy.vhd \
               $(RGGEN_DIR)/rggen_register_common.vhd $(RGGEN_DIR)/rggen_default_register.vhd \
               $(RGGEN_DIR)/rggen_adapter_common.vhd $(RGGEN_DIR)/rggen_native_adapter.vhd \
               rtl/generated/aes_axi.vhd
SYNTH_SRCS  := $(RGGEN_SRCS) \
               $(RTL_DIR)/aes_pkg.vhd $(RTL_DIR)/aes_funcs.vhd $(RTL_DIR)/inc32.vhd \
               $(RTL_DIR)/sync_fifo.vhd $(RTL_DIR)/stream_fork.vhd $(RTL_DIR)/stream_join.vhd \
               $(RTL_DIR)/byte_enable_masker.vhd $(RTL_DIR)/axis_register.vhd \
               $(RTL_DIR)/axis_upsizer.vhd $(RTL_DIR)/axis_downsizer.vhd \
               $(RTL_DIR)/axis_width_converter.vhd $(RTL_DIR)/aes_key_expansion.vhd \
               $(RTL_DIR)/aes_cipher_block.vhd $(RTL_DIR)/aes_cipher_block_pipelined.vhd \
               $(RTL_DIR)/aes_ecb_cipher_block.vhd $(RTL_DIR)/aes_gctr.vhd \
               $(RTL_DIR)/gf128_mul.vhd $(RTL_DIR)/ghash.vhd $(RTL_DIR)/aes_gcm.vhd \
               $(RTL_DIR)/aes_gcm_csr_core.vhd $(RTL_DIR)/axil_to_csr.vhd \
               $(RTL_DIR)/aes_gcm_axi_top.vhd

synth-check: ## Synthesize configs (SYNTH_TECH=rtl|xilinx|ecp5|ice40, SYNTH_TOP=..., SYNTH_CONFIGS=...)
	@$(PYTHON) scripts/synth_check.py --top $(SYNTH_TOP) --tech $(SYNTH_TECH) --configs "$(SYNTH_CONFIGS)" --workdir $(SYNTH_WORK) $(SYNTH_SRCS)

VIVADO       ?= vivado
VIVADO_PART  ?= xc7z010clg400-1
VIVADO_TOP   ?= aes_gcm_hw_bist
VIVADO_CLK   ?= 100.0
VIVADO_IMPL  ?= 1
VIVADO_ARGS  ?=

vivado-bench: ## Run Vivado synth/impl benchmark (VIVADO_PART=xc7z010clg400-1, VIVADO_TOP=aes_gcm_hw_bist)
	@command -v $(VIVADO) >/dev/null 2>&1 || { \
		echo "Error: '$(VIVADO)' not found in PATH (override with VIVADO=/path/to/vivado)."; \
		exit 1; \
	}
	$(VIVADO) -mode batch -nojournal -nolog -source scripts/vivado_hw_bench.tcl \
		-tclargs PART=$(VIVADO_PART) TOP=$(VIVADO_TOP) CLK_MHZ=$(VIVADO_CLK) IMPL=$(VIVADO_IMPL) $(VIVADO_ARGS)

# ==============================================================================
# Combined CI Check
# ==============================================================================
check: lint core-check sw-check synth-check test test-cocotb ## Run lint, core/SW checks, synth-check, VUnit, and cocotb (+ C driver co-sim)

# ==============================================================================
# Cleanup
# ==============================================================================
clean: ## Remove simulation and documentation build artifacts
	rm -rf $(VUNIT_DIR)/vunit_out $(DOCS_BUILD) $(COCOTB_DIR)/sim_build $(COCOTB_DIR)/results.xml $(SYNTH_WORK) coverage

distclean: clean ## Remove all build artifacts and RgGen generated files
	rm -rf rtl/generated/* sw/generated/*
