--! @file aes_gcm_wb_top.vhd
--! @brief Top-level Wishbone B4 + AXI4-Stream AES-GCM IP wrapper.
--! @details Wraps `aes_gcm_axi_top` with `wb_to_axil_bridge` to expose a
--!          native 32-bit Wishbone B4 control plane while keeping a single
--!          active-low `aresetn` boundary and preserving 100% register-map,
--!          C99 driver, and AXI4-Stream data-plane compatibility.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Full SoC-ready Wishbone B4 + AXI4-Stream AES-GCM IP top level.
entity aes_gcm_wb_top is
  generic (
    G_ENABLE_AES192    : boolean  := true;  --!< Enable AES-192 key expansion hardware.
    G_PIPELINED        : boolean  := false; --!< False=iterative AES; true=15-stage 1-block/cycle pipelined AES.
    G_AXIS_DATA_W      : positive := 128;   --!< External AXI4-Stream data width (8, 16, 32, 64, 128, or 256 bits).
    G_AXIS_BIG_ENDIAN  : boolean  := false; --!< False=standard AXI4-Stream little-endian; true=NIST big-endian.
    G_GHASH_RADIX      : positive := 16;    --!< GF(2^128) bits/cycle (divides 128; 128 for 1-block/cycle).
    G_VERIFY_TAG       : boolean  := true;  --!< Enable constant-time decrypt tag verification.
    G_ID_EN            : boolean  := false; --!< Propagate AXI4-Stream TID across data and tag streams.
    G_ID_W             : positive := 1;     --!< TID width in bits.
    G_DEST_EN          : boolean  := false; --!< Propagate AXI4-Stream TDEST across data and tag streams.
    G_DEST_W           : positive := 1;     --!< TDEST width in bits.
    G_IN_REG_TYPE      : natural  := 2;     --!< Input gearbox axis_register mode (0=bypass, 1=simple, >=2=skid).
    G_OUT_REG_TYPE     : natural  := 2;     --!< Output gearbox axis_register mode (0=bypass, 1=simple, >=2=skid).
    G_IV_FIFO_DEPTH    : natural  := 0;     --!< Optional IV/exp-tag prefetch FIFO depth (0=bypass, >=2 power-of-2).
    G_COMPACT_SBOX     : boolean  := false; --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
    G_ENABLE_ZEROIZE   : boolean  := false; --!< Enable 1-cycle synchronous wipe of keys/IV/tags via CMD.ZEROIZE.
    G_ENABLE_TAG_TRUNC : boolean  := false; --!< Enable NIST SP 800-38D truncated tag lengths (CTRL.TAG_LEN).
    G_ENABLE_ARB_IV    : boolean  := false; --!< Enable arbitrary-length IV stream (s_axis_arb_iv_*) via GHASH.
    G_WB_ADDR_W        : positive := 8      --!< Wishbone B4 slave byte address width in bits (>= 8).
  );
  port (
    aclk    : in    std_logic; --!< Shared Wishbone B4 and AXI4-Stream clock.
    aresetn : in    std_logic; --!< Active-low reset (top-level IP boundary).
    irq_o   : out   std_logic; --!< Active-high level interrupt output (masked IRQ_STATUS).

    --! @name Wishbone B4 Control & Status Register Slave Interface
    --! @{
    wb_cyc_i   : in    std_logic;                                  --!< Wishbone bus cycle active.
    wb_stb_i   : in    std_logic;                                  --!< Wishbone transfer strobe.
    wb_we_i    : in    std_logic;                                  --!< Wishbone write ('1') or read ('0').
    wb_adr_i   : in    std_logic_vector(G_WB_ADDR_W - 1 downto 0); --!< Wishbone byte address.
    wb_dat_i   : in    std_logic_vector(31 downto 0);              --!< Wishbone write data.
    wb_sel_i   : in    std_logic_vector(3 downto 0);               --!< Wishbone byte lane selects.
    wb_stall_o : out   std_logic;                                  --!< Wishbone pipelined stall indicator.
    wb_ack_o   : out   std_logic;                                  --!< Wishbone normal completion acknowledge.
    wb_err_o   : out   std_logic;                                  --!< Wishbone error completion response.
    wb_dat_o   : out   std_logic_vector(31 downto 0);              --!< Wishbone read data.
    --! @}

    --! @name Per-Packet 96-Bit IV & Mode AXI4-Stream Sink (Active When CTRL.IV_SRC = 0)
    --! @{
    s_axis_iv_tdata  : in    std_logic_vector(95 downto 0); --!< 96-bit big-endian IV (J0=IV||1, ICB=IV||2).
    s_axis_iv_tuser  : in    std_logic_vector(0 downto 0);  --!< Operation mode: "0"=Encrypt, "1"=Decrypt.
    s_axis_iv_tvalid : in    std_logic;                     --!< IV stream valid handshake.
    s_axis_iv_tready : out   std_logic;                     --!< IV stream ready handshake.
    --! @}

    --! @name Optional Arbitrary-Length IV AXI4-Stream Sink (Active When G_ENABLE_ARB_IV = true)
    --! @{
    s_axis_arb_iv_tdata  : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian IV beat (byte 0 MSB).
    s_axis_arb_iv_tkeep  : in    std_logic_vector(15 downto 0);  --!< Byte enables (bit 15 = byte 0).
    s_axis_arb_iv_tvalid : in    std_logic;                      --!< Arbitrary IV valid handshake.
    s_axis_arb_iv_tready : out   std_logic;                      --!< Arbitrary IV ready handshake.
    s_axis_arb_iv_tlast  : in    std_logic;                      --!< End-of-IV marker.
    s_axis_arb_iv_tuser  : in    std_logic_vector(0 downto 0);   --!< Mode: "0"=Encrypt, "1"=Decrypt.
    --! @}

    --! @name Per-Decrypt-Packet Expected Tag AXI4-Stream Sink (Active When CTRL.IV_SRC = 0)
    --! @{
    s_axis_exp_tag_tdata  : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian expected tag.
    s_axis_exp_tag_tvalid : in    std_logic;                      --!< Expected tag valid handshake.
    s_axis_exp_tag_tready : out   std_logic;                      --!< Expected tag ready handshake.
    --! @}

    --! @name Plaintext/Ciphertext & AAD AXI4-Stream Sink
    --! @{
    s_axis_tdata  : in    std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Input payload or AAD data.
    s_axis_tkeep  : in    std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Input byte qualifiers.
    s_axis_tvalid : in    std_logic;                                        --!< Input stream valid handshake.
    s_axis_tready : out   std_logic;                                        --!< Input stream ready handshake.
    s_axis_tlast  : in    std_logic;                                        --!< End-of-packet marker.
    s_axis_tid    : in    std_logic_vector(G_ID_W - 1 downto 0);            --!< Input stream ID.
    s_axis_tdest  : in    std_logic_vector(G_DEST_W - 1 downto 0);          --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(0 downto 0);                     --!< Beat type: "1"=AAD, "0"=Payload.
    --! @}

    --! @name Ciphertext/Plaintext & AAD AXI4-Stream Source
    --! @{
    m_axis_tdata  : out   std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Output payload or AAD data.
    m_axis_tkeep  : out   std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Output byte qualifiers.
    m_axis_tvalid : out   std_logic;                                        --!< Output stream valid handshake.
    m_axis_tready : in    std_logic;                                        --!< Output stream ready handshake.
    m_axis_tlast  : out   std_logic;                                        --!< End-of-packet marker.
    m_axis_tid    : out   std_logic_vector(G_ID_W - 1 downto 0);            --!< Propagated stream ID.
    m_axis_tdest  : out   std_logic_vector(G_DEST_W - 1 downto 0);          --!< Propagated routing destination.
    m_axis_tuser  : out   std_logic_vector(0 downto 0);                     --!< Beat type: "1"=AAD, "0"=Payload.
    --! @}

    --! @name Authentication Tag AXI4-Stream Source (1 Beat Per Packet)
    --! @{
    m_axis_tag_tdata  : out   std_logic_vector(127 downto 0);          --!< 128-bit big-endian authentication tag.
    m_axis_tag_tvalid : out   std_logic;                               --!< Tag stream valid handshake.
    m_axis_tag_tready : in    std_logic;                               --!< Tag stream ready handshake.
    m_axis_tag_tlast  : out   std_logic;                               --!< Always '1' (1 beat per packet).
    m_axis_tag_tid    : out   std_logic_vector(G_ID_W - 1 downto 0);   --!< Packet stream ID for tag.
    m_axis_tag_tdest  : out   std_logic_vector(G_DEST_W - 1 downto 0); --!< Packet routing destination for tag.
    m_axis_tag_tuser  : out   std_logic_vector(0 downto 0)             --!< Tag match: "1"=ok, "0"=mismatch/enc.
  --! @}
  );
end entity aes_gcm_wb_top;

architecture rtl of aes_gcm_wb_top is

  signal w_wb_rst      : std_logic;
  signal w_axi_awaddr  : std_logic_vector(G_WB_ADDR_W - 1 downto 0);
  signal w_axi_awprot  : std_logic_vector(2 downto 0);
  signal w_axi_awvalid : std_logic;
  signal w_axi_awready : std_logic;
  signal w_axi_wdata   : std_logic_vector(31 downto 0);
  signal w_axi_wstrb   : std_logic_vector(3 downto 0);
  signal w_axi_wvalid  : std_logic;
  signal w_axi_wready  : std_logic;
  signal w_axi_bresp   : std_logic_vector(1 downto 0);
  signal w_axi_bvalid  : std_logic;
  signal w_axi_bready  : std_logic;
  signal w_axi_araddr  : std_logic_vector(G_WB_ADDR_W - 1 downto 0);
  signal w_axi_arprot  : std_logic_vector(2 downto 0);
  signal w_axi_arvalid : std_logic;
  signal w_axi_arready : std_logic;
  signal w_axi_rdata   : std_logic_vector(31 downto 0);
  signal w_axi_rresp   : std_logic_vector(1 downto 0);
  signal w_axi_rvalid  : std_logic;
  signal w_axi_rready  : std_logic;

begin

  w_wb_rst <= not aresetn;

  --! Wishbone B4 slave to AXI4-Lite master control bridge.
  u_wb_bridge : entity work.wb_to_axil_bridge(rtl)
    generic map (
      G_ADDR_W => G_WB_ADDR_W
    )
    port map (
      wb_clk_i      => aclk,
      wb_rst_i      => w_wb_rst,
      wb_cyc_i      => wb_cyc_i,
      wb_stb_i      => wb_stb_i,
      wb_we_i       => wb_we_i,
      wb_adr_i      => wb_adr_i,
      wb_dat_i      => wb_dat_i,
      wb_sel_i      => wb_sel_i,
      wb_stall_o    => wb_stall_o,
      wb_ack_o      => wb_ack_o,
      wb_err_o      => wb_err_o,
      wb_dat_o      => wb_dat_o,
      m_axi_awaddr  => w_axi_awaddr,
      m_axi_awprot  => w_axi_awprot,
      m_axi_awvalid => w_axi_awvalid,
      m_axi_awready => w_axi_awready,
      m_axi_wdata   => w_axi_wdata,
      m_axi_wstrb   => w_axi_wstrb,
      m_axi_wvalid  => w_axi_wvalid,
      m_axi_wready  => w_axi_wready,
      m_axi_bresp   => w_axi_bresp,
      m_axi_bvalid  => w_axi_bvalid,
      m_axi_bready  => w_axi_bready,
      m_axi_araddr  => w_axi_araddr,
      m_axi_arprot  => w_axi_arprot,
      m_axi_arvalid => w_axi_arvalid,
      m_axi_arready => w_axi_arready,
      m_axi_rdata   => w_axi_rdata,
      m_axi_rresp   => w_axi_rresp,
      m_axi_rvalid  => w_axi_rvalid,
      m_axi_rready  => w_axi_rready
    );

  --! Core AXI4-Lite + AXI4-Stream AES-GCM IP instance.
  u_aes_gcm_axi : entity work.aes_gcm_axi_top(rtl)
    generic map (
      G_ENABLE_AES192    => G_ENABLE_AES192,
      G_PIPELINED        => G_PIPELINED,
      G_AXIS_DATA_W      => G_AXIS_DATA_W,
      G_AXIS_BIG_ENDIAN  => G_AXIS_BIG_ENDIAN,
      G_GHASH_RADIX      => G_GHASH_RADIX,
      G_VERIFY_TAG       => G_VERIFY_TAG,
      G_ID_EN            => G_ID_EN,
      G_ID_W             => G_ID_W,
      G_DEST_EN          => G_DEST_EN,
      G_DEST_W           => G_DEST_W,
      G_IN_REG_TYPE      => G_IN_REG_TYPE,
      G_OUT_REG_TYPE     => G_OUT_REG_TYPE,
      G_IV_FIFO_DEPTH    => G_IV_FIFO_DEPTH,
      G_COMPACT_SBOX     => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE   => G_ENABLE_ZEROIZE,
      G_ENABLE_TAG_TRUNC => G_ENABLE_TAG_TRUNC,
      G_ENABLE_ARB_IV    => G_ENABLE_ARB_IV,
      G_AXI_ADDR_W       => G_WB_ADDR_W
    )
    port map (
      aclk                  => aclk,
      aresetn               => aresetn,
      irq_o                 => irq_o,
      s_axi_awaddr          => w_axi_awaddr,
      s_axi_awprot          => w_axi_awprot,
      s_axi_awvalid         => w_axi_awvalid,
      s_axi_awready         => w_axi_awready,
      s_axi_wdata           => w_axi_wdata,
      s_axi_wstrb           => w_axi_wstrb,
      s_axi_wvalid          => w_axi_wvalid,
      s_axi_wready          => w_axi_wready,
      s_axi_bresp           => w_axi_bresp,
      s_axi_bvalid          => w_axi_bvalid,
      s_axi_bready          => w_axi_bready,
      s_axi_araddr          => w_axi_araddr,
      s_axi_arprot          => w_axi_arprot,
      s_axi_arvalid         => w_axi_arvalid,
      s_axi_arready         => w_axi_arready,
      s_axi_rdata           => w_axi_rdata,
      s_axi_rresp           => w_axi_rresp,
      s_axi_rvalid          => w_axi_rvalid,
      s_axi_rready          => w_axi_rready,
      s_axis_iv_tdata       => s_axis_iv_tdata,
      s_axis_iv_tuser       => s_axis_iv_tuser,
      s_axis_iv_tvalid      => s_axis_iv_tvalid,
      s_axis_iv_tready      => s_axis_iv_tready,
      s_axis_arb_iv_tdata   => s_axis_arb_iv_tdata,
      s_axis_arb_iv_tkeep   => s_axis_arb_iv_tkeep,
      s_axis_arb_iv_tvalid  => s_axis_arb_iv_tvalid,
      s_axis_arb_iv_tready  => s_axis_arb_iv_tready,
      s_axis_arb_iv_tlast   => s_axis_arb_iv_tlast,
      s_axis_arb_iv_tuser   => s_axis_arb_iv_tuser,
      s_axis_exp_tag_tdata  => s_axis_exp_tag_tdata,
      s_axis_exp_tag_tvalid => s_axis_exp_tag_tvalid,
      s_axis_exp_tag_tready => s_axis_exp_tag_tready,
      s_axis_tdata          => s_axis_tdata,
      s_axis_tkeep          => s_axis_tkeep,
      s_axis_tvalid         => s_axis_tvalid,
      s_axis_tready         => s_axis_tready,
      s_axis_tlast          => s_axis_tlast,
      s_axis_tid            => s_axis_tid,
      s_axis_tdest          => s_axis_tdest,
      s_axis_tuser          => s_axis_tuser,
      m_axis_tdata          => m_axis_tdata,
      m_axis_tkeep          => m_axis_tkeep,
      m_axis_tvalid         => m_axis_tvalid,
      m_axis_tready         => m_axis_tready,
      m_axis_tlast          => m_axis_tlast,
      m_axis_tid            => m_axis_tid,
      m_axis_tdest          => m_axis_tdest,
      m_axis_tuser          => m_axis_tuser,
      m_axis_tag_tdata      => m_axis_tag_tdata,
      m_axis_tag_tvalid     => m_axis_tag_tvalid,
      m_axis_tag_tready     => m_axis_tag_tready,
      m_axis_tag_tlast      => m_axis_tag_tlast,
      m_axis_tag_tid        => m_axis_tag_tid,
      m_axis_tag_tdest      => m_axis_tag_tdest,
      m_axis_tag_tuser      => m_axis_tag_tuser
    );

end architecture rtl;
