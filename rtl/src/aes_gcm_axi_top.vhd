--! @file aes_gcm_axi_top.vhd
--! @brief Top-level AXI4-Lite + AXI4-Stream AES-GCM IP wrapper.
--! @details Thin 1-hop shell pairing `axil_to_csr` with the shared bus-agnostic
--!          `aes_gcm_csr_core`. Preserves full AXI4-Lite control-plane and
--!          AXI4-Stream data-plane compatibility with zero redundant bridge
--!          stages.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Full SoC-ready AXI4-Lite + AXI4-Stream AES-GCM IP top level.
entity aes_gcm_axi_top is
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
    G_AXI_ADDR_W       : positive := 8      --!< AXI4-Lite slave address width in bits (>= 8).
  );
  port (
    aclk    : in    std_logic; --!< Shared AXI4-Lite and AXI4-Stream clock.
    aresetn : in    std_logic; --!< Active-low reset (top-level IP boundary).
    irq_o   : out   std_logic; --!< Active-high level interrupt output (masked IRQ_STATUS).

    --! @name AXI4-Lite Control & Status Register Slave Interface
    --! @{
    s_axi_awaddr  : in    std_logic_vector(G_AXI_ADDR_W - 1 downto 0); --!< AXI4-Lite write address.
    s_axi_awprot  : in    std_logic_vector(2 downto 0);                --!< AXI4-Lite write protection.
    s_axi_awvalid : in    std_logic;                                   --!< AXI4-Lite write address valid.
    s_axi_awready : out   std_logic;                                   --!< AXI4-Lite write address ready.
    s_axi_wdata   : in    std_logic_vector(31 downto 0);               --!< AXI4-Lite write data.
    s_axi_wstrb   : in    std_logic_vector(3 downto 0);                --!< AXI4-Lite write byte strobes.
    s_axi_wvalid  : in    std_logic;                                   --!< AXI4-Lite write data valid.
    s_axi_wready  : out   std_logic;                                   --!< AXI4-Lite write data ready.
    s_axi_bresp   : out   std_logic_vector(1 downto 0);                --!< AXI4-Lite write response.
    s_axi_bvalid  : out   std_logic;                                   --!< AXI4-Lite write response valid.
    s_axi_bready  : in    std_logic;                                   --!< AXI4-Lite write response ready.
    s_axi_araddr  : in    std_logic_vector(G_AXI_ADDR_W - 1 downto 0); --!< AXI4-Lite read address.
    s_axi_arprot  : in    std_logic_vector(2 downto 0);                --!< AXI4-Lite read protection.
    s_axi_arvalid : in    std_logic;                                   --!< AXI4-Lite read address valid.
    s_axi_arready : out   std_logic;                                   --!< AXI4-Lite read address ready.
    s_axi_rdata   : out   std_logic_vector(31 downto 0);               --!< AXI4-Lite read data.
    s_axi_rresp   : out   std_logic_vector(1 downto 0);                --!< AXI4-Lite read response.
    s_axi_rvalid  : out   std_logic;                                   --!< AXI4-Lite read data valid.
    s_axi_rready  : in    std_logic;                                   --!< AXI4-Lite read data ready.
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
end entity aes_gcm_axi_top;

architecture rtl of aes_gcm_axi_top is

  signal w_csr_valid  : std_logic;
  signal w_csr_access : std_logic_vector(1 downto 0);
  signal w_csr_addr   : std_logic_vector(G_AXI_ADDR_W - 1 downto 0);
  signal w_csr_wdata  : std_logic_vector(31 downto 0);
  signal w_csr_wstrb  : std_logic_vector(3 downto 0);
  signal w_csr_ready  : std_logic;
  signal w_csr_status : std_logic_vector(1 downto 0);
  signal w_csr_rdata  : std_logic_vector(31 downto 0);

begin

  u_axil_adapter : entity work.axil_to_csr(rtl)
    generic map (
      G_ADDR_W => G_AXI_ADDR_W
    )
    port map (
      aclk          => aclk,
      aresetn       => aresetn,
      s_axi_awaddr  => s_axi_awaddr,
      s_axi_awprot  => s_axi_awprot,
      s_axi_awvalid => s_axi_awvalid,
      s_axi_awready => s_axi_awready,
      s_axi_wdata   => s_axi_wdata,
      s_axi_wstrb   => s_axi_wstrb,
      s_axi_wvalid  => s_axi_wvalid,
      s_axi_wready  => s_axi_wready,
      s_axi_bresp   => s_axi_bresp,
      s_axi_bvalid  => s_axi_bvalid,
      s_axi_bready  => s_axi_bready,
      s_axi_araddr  => s_axi_araddr,
      s_axi_arprot  => s_axi_arprot,
      s_axi_arvalid => s_axi_arvalid,
      s_axi_arready => s_axi_arready,
      s_axi_rdata   => s_axi_rdata,
      s_axi_rresp   => s_axi_rresp,
      s_axi_rvalid  => s_axi_rvalid,
      s_axi_rready  => s_axi_rready,
      csr_valid_o   => w_csr_valid,
      csr_access_o  => w_csr_access,
      csr_addr_o    => w_csr_addr,
      csr_wdata_o   => w_csr_wdata,
      csr_wstrb_o   => w_csr_wstrb,
      csr_ready_i   => w_csr_ready,
      csr_status_i  => w_csr_status,
      csr_rdata_i   => w_csr_rdata
    );

  u_core : entity work.aes_gcm_csr_core(rtl)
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
      G_CSR_ADDR_W       => G_AXI_ADDR_W
    )
    port map (
      aclk                  => aclk,
      aresetn               => aresetn,
      irq_o                 => irq_o,
      csr_valid_i           => w_csr_valid,
      csr_access_i          => w_csr_access,
      csr_addr_i            => w_csr_addr,
      csr_wdata_i           => w_csr_wdata,
      csr_wstrb_i           => w_csr_wstrb,
      csr_ready_o           => w_csr_ready,
      csr_status_o          => w_csr_status,
      csr_rdata_o           => w_csr_rdata,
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
