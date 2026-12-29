--! @file aes_gcm_axi_top.vhd
--! @brief Top-level AXI4-Lite + AXI4-Stream AES-GCM IP wrapper.
--! @details Integrates the configurable streaming AES-GCM core (`aes_gcm`) with
--!          the RgGen-generated AXI4-Lite Control & Status Register block
--!          (`aes_axi`). Supports both zero-overhead streaming DMA operation
--!          (per-packet IV on `s_axis_iv_*`, expected tag on `s_axis_exp_tag_*`,
--!          computed tag on `m_axis_tag_*`) and CSR-driven packet execution
--!          (`CTRL.IV_SRC = 1`, `CTRL.TAG_AUTO_ACCEPT = 1`) for CPU-managed jobs,
--!          plus hardware capability discovery, write-only secret key storage,
--!          packet counting, soft reset, and maskable sticky interrupts (`irq_o`).
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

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

  function bool_to_sl (
    val : boolean
  ) return std_logic is
  begin
    if (val) then
      return '1';
    else
      return '0';
    end if;
  end function bool_to_sl;

  constant C_CAP_PIPELINED     : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_PIPELINED));
  constant C_CAP_AES192_EN     : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_ENABLE_AES192));
  constant C_CAP_VERIFY_TAG_EN : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_VERIFY_TAG));
  constant C_CAP_BIG_ENDIAN    : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_AXIS_BIG_ENDIAN));
  constant C_CAP_ZEROIZE_EN    : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_ENABLE_ZEROIZE));
  constant C_CAP_TAG_TRUNC_EN  : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_ENABLE_TAG_TRUNC));
  constant C_CAP_ARB_IV_EN     : std_logic_vector(0 downto 0) := (0 => bool_to_sl(G_ENABLE_ARB_IV));
  constant C_CAP_DATA_W_BYTES  : std_logic_vector(7 downto 0) := std_logic_vector(to_unsigned(G_AXIS_DATA_W / 8, 8));
  constant C_CAP_GHASH_RADIX   : std_logic_vector(7 downto 0) := std_logic_vector(to_unsigned(G_GHASH_RADIX, 8));
  constant C_DEC_Q_DEPTH       : positive                     := G_IV_FIFO_DEPTH + 2;

  -- CSR block interface wires
  signal w_ctrl_key_size        : std_logic_vector(1 downto 0);
  signal w_ctrl_iv_src          : std_logic_vector(0 downto 0);
  signal w_ctrl_decrypt         : std_logic_vector(0 downto 0);
  signal w_ctrl_tag_auto_accept : std_logic_vector(0 downto 0);
  signal w_ctrl_tag_len         : std_logic_vector(2 downto 0);

  signal w_cmd_load_key  : std_logic_vector(0 downto 0);
  signal w_cmd_start_pkt : std_logic_vector(0 downto 0);
  signal w_cmd_soft_rst  : std_logic_vector(0 downto 0);
  signal w_cmd_zeroize   : std_logic_vector(0 downto 0);
  signal w_zeroize_pulse : std_logic;

  signal w_irq_status_key_done     : std_logic_vector(0 downto 0);
  signal w_irq_status_key_err      : std_logic_vector(0 downto 0);
  signal w_irq_status_pkt_done     : std_logic_vector(0 downto 0);
  signal w_irq_status_tag_mismatch : std_logic_vector(0 downto 0);

  signal w_irq_enable_key_done     : std_logic_vector(0 downto 0);
  signal w_irq_enable_key_err      : std_logic_vector(0 downto 0);
  signal w_irq_enable_pkt_done     : std_logic_vector(0 downto 0);
  signal w_irq_enable_tag_mismatch : std_logic_vector(0 downto 0);

  signal w_irq_set_key_done     : std_logic;
  signal w_irq_set_key_err      : std_logic;
  signal w_irq_set_pkt_done     : std_logic;
  signal w_irq_set_tag_mismatch : std_logic;

  signal w_reg_key_value     : std_logic_vector(255 downto 0);
  signal w_reg_iv_value      : std_logic_vector(95 downto 0);
  signal w_reg_exp_tag_value : std_logic_vector(127 downto 0);
  signal w_reg_tag_value     : std_logic_vector(127 downto 0);

  -- Big-endian word-ordered CSR vectors (word 0 = MSB)
  signal w_csr_key     : std_logic_vector(255 downto 0);
  signal w_csr_iv      : std_logic_vector(95 downto 0);
  signal w_csr_exp_tag : std_logic_vector(127 downto 0);

  -- Core reset and status/control wires
  signal w_core_aresetn      : std_logic;
  signal w_core_key_ready    : std_logic;
  signal w_core_key_expanded : std_logic;
  signal w_core_key_error    : std_logic;

  signal w_core_iv_data  : std_logic_vector(95 downto 0);
  signal w_core_iv_user  : std_logic_vector(0 downto 0);
  signal w_core_iv_valid : std_logic;
  signal w_core_iv_ready : std_logic;

  signal w_core_exp_tag_data  : std_logic_vector(127 downto 0);
  signal w_core_exp_tag_valid : std_logic;
  signal w_core_exp_tag_ready : std_logic;

  signal w_core_tag_data  : std_logic_vector(127 downto 0);
  signal w_core_tag_valid : std_logic;
  signal w_core_tag_ready : std_logic;
  signal w_core_tag_last  : std_logic;
  signal w_core_tag_tid   : std_logic_vector(G_ID_W - 1 downto 0);
  signal w_core_tag_tdest : std_logic_vector(G_DEST_W - 1 downto 0);
  signal w_core_tag_user  : std_logic_vector(0 downto 0);

  signal w_iv_fire       : std_logic;
  signal w_arb_iv_ready  : std_logic;
  signal w_arb_iv_fire   : std_logic;
  signal w_tag_fire      : std_logic;
  signal w_status_key_rd : std_logic;

  -- Registered wrapper handshake/capture state
  signal r_key_load_pending    : std_logic;
  signal r_key_in_flight       : std_logic;
  signal r_key_latched         : std_logic_vector(255 downto 0);
  signal r_key_size_latched    : std_logic_vector(1 downto 0);
  signal r_csr_iv_pending      : std_logic;
  signal r_csr_iv_data         : std_logic_vector(95 downto 0);
  signal r_csr_decrypt         : std_logic;
  signal r_csr_exp_tag_pending : std_logic;
  signal r_csr_exp_tag_data    : std_logic_vector(127 downto 0);
  signal r_dec_q               : std_logic_vector(0 to C_DEC_Q_DEPTH - 1);
  signal r_dec_wr_ptr          : natural range 0 to C_DEC_Q_DEPTH - 1;
  signal r_dec_rd_ptr          : natural range 0 to C_DEC_Q_DEPTH - 1;
  signal r_tag_cap             : std_logic_vector(127 downto 0);
  signal r_tag_captured        : std_logic;
  signal r_tag_match_cap       : std_logic;
  signal r_pkt_count           : unsigned(31 downto 0);

begin

  -- Map RgGen array slices (index 0 at LSB) to big-endian word order (word 0 = MSB)
  gen_key_be : for i in 0 to 7 generate
    w_csr_key(255 - 32 * i downto 224 - 32 * i) <= w_reg_key_value(32 * i + 31 downto 32 * i);
  end generate gen_key_be;

  gen_iv_be : for i in 0 to 2 generate
    w_csr_iv(95 - 32 * i downto 64 - 32 * i) <= w_reg_iv_value(32 * i + 31 downto 32 * i);
  end generate gen_iv_be;

  gen_tag_be : for i in 0 to 3 generate
    w_csr_exp_tag(127 - 32 * i downto 96 - 32 * i) <= w_reg_exp_tag_value(32 * i + 31 downto 32 * i);
    w_reg_tag_value(32 * i + 31 downto 32 * i)     <= r_tag_cap(127 - 32 * i downto 96 - 32 * i);
  end generate gen_tag_be;

  -- Glitch-free synchronous soft-reset & optional zeroize gating for core datapath
  w_zeroize_pulse <= w_cmd_zeroize(0) when G_ENABLE_ZEROIZE else
                     '0';
  w_core_aresetn  <= aresetn and (not w_cmd_soft_rst(0)) and (not w_zeroize_pulse);
  w_status_key_rd <= w_core_key_ready and (not r_key_load_pending);

  -- IV and expected-tag source muxing (0 = AXI4-Stream, 1 = CSR)
  w_core_iv_data   <= r_csr_iv_data when (w_ctrl_iv_src(0) = '1') else
                      s_axis_iv_tdata;
  w_core_iv_user   <= (0 => r_csr_decrypt) when (w_ctrl_iv_src(0) = '1') else
                      s_axis_iv_tuser;
  w_core_iv_valid  <= r_csr_iv_pending when (w_ctrl_iv_src(0) = '1') else
                      s_axis_iv_tvalid;
  s_axis_iv_tready <= '0' when (w_ctrl_iv_src(0) = '1') else
                      w_core_iv_ready;

  w_core_exp_tag_data   <= r_csr_exp_tag_data when (w_ctrl_iv_src(0) = '1') else
                           s_axis_exp_tag_tdata;
  w_core_exp_tag_valid  <= r_csr_exp_tag_pending when (w_ctrl_iv_src(0) = '1') else
                           s_axis_exp_tag_tvalid;
  s_axis_exp_tag_tready <= '0' when (w_ctrl_iv_src(0) = '1') else
                           w_core_exp_tag_ready;

  -- Tag output routing (external AXI4-Stream or internal auto-accept into TAG_0..3)
  m_axis_tag_tdata  <= w_core_tag_data;
  m_axis_tag_tlast  <= w_core_tag_last;
  m_axis_tag_tid    <= w_core_tag_tid;
  m_axis_tag_tdest  <= w_core_tag_tdest;
  m_axis_tag_tuser  <= w_core_tag_user;
  m_axis_tag_tvalid <= '0' when (w_ctrl_tag_auto_accept(0) = '1') else
                       w_core_tag_valid;
  w_core_tag_ready  <= '1' when (w_ctrl_tag_auto_accept(0) = '1') else
                       m_axis_tag_tready;

  w_iv_fire            <= w_core_iv_valid and w_core_iv_ready;
  w_arb_iv_fire        <= (s_axis_arb_iv_tvalid and w_arb_iv_ready and s_axis_arb_iv_tlast) when G_ENABLE_ARB_IV else
                          '0';
  s_axis_arb_iv_tready <= w_arb_iv_ready;
  w_tag_fire           <= w_core_tag_valid and w_core_tag_ready;

  -- Single-cycle interrupt set pulses into RgGen W1C IRQ_STATUS fields
  w_irq_set_key_done <= '1' when ((r_key_in_flight = '1') and (w_core_key_ready = '1') and
                                   (w_core_key_error = '0') and (w_core_key_expanded = '1')) else
                        '0';
  w_irq_set_key_err  <= '1' when ((r_key_in_flight = '1') and (w_core_key_ready = '1') and
                                   (w_core_key_error = '1')) else
                        '0';
  w_irq_set_pkt_done <= w_tag_fire;

  w_irq_set_tag_mismatch <= '1' when (G_VERIFY_TAG and (w_tag_fire = '1') and
                                       (r_dec_q(r_dec_rd_ptr) = '1') and (w_core_tag_user(0) = '0')) else
                            '0';

  -- Level-high masked interrupt output
  irq_o <= (w_irq_status_key_done(0) and w_irq_enable_key_done(0)) or
           (w_irq_status_key_err(0) and w_irq_enable_key_err(0)) or
           (w_irq_status_pkt_done(0) and w_irq_enable_pkt_done(0)) or
           (w_irq_status_tag_mismatch(0) and w_irq_enable_tag_mismatch(0));

  p_wrapper_ctrl : process (aclk) is
  begin
    if (rising_edge(aclk)) then
      if (w_core_aresetn = '0') then
        r_key_load_pending    <= '0';
        r_key_in_flight       <= '0';
        r_key_latched         <= (others => '0');
        r_key_size_latched    <= (others => '0');
        r_csr_iv_pending      <= '0';
        r_csr_iv_data         <= (others => '0');
        r_csr_decrypt         <= '0';
        r_csr_exp_tag_pending <= '0';
        r_csr_exp_tag_data    <= (others => '0');
        r_dec_q               <= (others => '0');
        r_dec_wr_ptr          <= 0;
        r_dec_rd_ptr          <= 0;
        r_tag_cap             <= (others => '0');
        r_tag_captured        <= '0';
        r_tag_match_cap       <= '0';
        r_pkt_count           <= (others => '0');
      else
        -- Key load handshake tracking
        if ((r_key_load_pending = '1') and (w_core_key_ready = '1')) then
          r_key_load_pending <= '0';
          r_key_in_flight    <= '1';
        elsif ((r_key_in_flight = '1') and (w_core_key_ready = '1')) then
          r_key_in_flight <= '0';
        end if;

        if (w_cmd_load_key(0) = '1') then
          r_key_load_pending <= '1';
          r_key_latched      <= w_csr_key;
          r_key_size_latched <= w_ctrl_key_size;
        end if;

        -- CSR-queued IV & expected-tag handshake tracking
        if ((r_csr_iv_pending = '1') and (w_ctrl_iv_src(0) = '1') and (w_core_iv_ready = '1')) then
          r_csr_iv_pending <= '0';
        end if;

        if ((r_csr_exp_tag_pending = '1') and (w_ctrl_iv_src(0) = '1') and (w_core_exp_tag_ready = '1')) then
          r_csr_exp_tag_pending <= '0';
        end if;

        if ((w_cmd_start_pkt(0) = '1') and (w_ctrl_iv_src(0) = '1')) then
          r_csr_iv_pending <= '1';
          r_csr_iv_data    <= w_csr_iv;
          r_csr_decrypt    <= w_ctrl_decrypt(0);
          if (G_VERIFY_TAG and (w_ctrl_decrypt(0) = '1')) then
            r_csr_exp_tag_pending <= '1';
            r_csr_exp_tag_data    <= w_csr_exp_tag;
          else
            r_csr_exp_tag_pending <= '0';
          end if;
        end if;

        -- Queue per-packet direction (supports 96b IV prefetch and arbitrary-length IVs)
        if ((w_iv_fire = '1') or (w_arb_iv_fire = '1')) then
          if (w_iv_fire = '1') then
            r_dec_q(r_dec_wr_ptr) <= w_core_iv_user(0);
          else
            r_dec_q(r_dec_wr_ptr) <= s_axis_arb_iv_tuser(0);
          end if;
          if (r_dec_wr_ptr = C_DEC_Q_DEPTH - 1) then
            r_dec_wr_ptr <= 0;
          else
            r_dec_wr_ptr <= r_dec_wr_ptr + 1;
          end if;
        end if;

        -- Snoop every completed tag beat into CSR readback registers and packet counter
        if (w_tag_fire = '1') then
          r_tag_cap       <= w_core_tag_data;
          r_tag_captured  <= '1';
          r_tag_match_cap <= w_core_tag_user(0);
          r_pkt_count     <= r_pkt_count + 1;
          if (r_dec_rd_ptr = C_DEC_Q_DEPTH - 1) then
            r_dec_rd_ptr <= 0;
          else
            r_dec_rd_ptr <= r_dec_rd_ptr + 1;
          end if;
        end if;
      end if;
    end if;
  end process p_wrapper_ctrl;

  --! RgGen-generated AXI4-Lite Control & Status Register block.
  u_csr : entity work.aes_axi(rtl)
    generic map (
      ADDRESS_WIDTH => G_AXI_ADDR_W,
      PRE_DECODE    => false,
      BASE_ADDRESS  => x"0",
      ERROR_STATUS  => false,
      INSERT_SLICER => false,
      ID_WIDTH      => 0,
      WRITE_FIRST   => true
    )
    port map (
      i_clk                         => aclk,
      i_rst_n                       => aresetn,
      i_awvalid                     => s_axi_awvalid,
      o_awready                     => s_axi_awready,
      i_awid                        => (others => '0'),
      i_awaddr                      => s_axi_awaddr,
      i_awprot                      => s_axi_awprot,
      i_wvalid                      => s_axi_wvalid,
      o_wready                      => s_axi_wready,
      i_wdata                       => s_axi_wdata,
      i_wstrb                       => s_axi_wstrb,
      o_bvalid                      => s_axi_bvalid,
      i_bready                      => s_axi_bready,
      o_bid                         => open,
      o_bresp                       => s_axi_bresp,
      i_arvalid                     => s_axi_arvalid,
      o_arready                     => s_axi_arready,
      i_arid                        => (others => '0'),
      i_araddr                      => s_axi_araddr,
      i_arprot                      => s_axi_arprot,
      o_rvalid                      => s_axi_rvalid,
      i_rready                      => s_axi_rready,
      o_rid                         => open,
      o_rdata                       => s_axi_rdata,
      o_rresp                       => s_axi_rresp,
      i_caps_pipelined              => C_CAP_PIPELINED,
      i_caps_aes192_en              => C_CAP_AES192_EN,
      i_caps_verify_tag_en          => C_CAP_VERIFY_TAG_EN,
      i_caps_big_endian             => C_CAP_BIG_ENDIAN,
      i_caps_zeroize_en             => C_CAP_ZEROIZE_EN,
      i_caps_tag_trunc_en           => C_CAP_TAG_TRUNC_EN,
      i_caps_arb_iv_en              => C_CAP_ARB_IV_EN,
      i_caps_data_width_bytes       => C_CAP_DATA_W_BYTES,
      i_caps_ghash_radix            => C_CAP_GHASH_RADIX,
      o_ctrl_key_size               => w_ctrl_key_size,
      o_ctrl_iv_src                 => w_ctrl_iv_src,
      o_ctrl_decrypt                => w_ctrl_decrypt,
      o_ctrl_tag_auto_accept        => w_ctrl_tag_auto_accept,
      o_ctrl_tag_len                => w_ctrl_tag_len,
      o_cmd_load_key_trigger        => w_cmd_load_key,
      o_cmd_start_pkt_trigger       => w_cmd_start_pkt,
      o_cmd_soft_rst_trigger        => w_cmd_soft_rst,
      o_cmd_zeroize_trigger         => w_cmd_zeroize,
      i_status_key_ready            => (0 => w_status_key_rd),
      i_status_key_expanded         => (0 => w_core_key_expanded),
      i_status_key_error            => (0 => w_core_key_error),
      i_status_iv_pending           => (0 => r_csr_iv_pending),
      i_status_exp_tag_pending      => (0 => r_csr_exp_tag_pending),
      i_status_tag_captured         => (0 => r_tag_captured),
      i_status_last_tag_match       => (0 => r_tag_match_cap),
      i_irq_status_key_done_set     => (0 => w_irq_set_key_done),
      o_irq_status_key_done         => w_irq_status_key_done,
      i_irq_status_key_err_set      => (0 => w_irq_set_key_err),
      o_irq_status_key_err          => w_irq_status_key_err,
      i_irq_status_pkt_done_set     => (0 => w_irq_set_pkt_done),
      o_irq_status_pkt_done         => w_irq_status_pkt_done,
      i_irq_status_tag_mismatch_set => (0 => w_irq_set_tag_mismatch),
      o_irq_status_tag_mismatch     => w_irq_status_tag_mismatch,
      o_irq_enable_key_done         => w_irq_enable_key_done,
      o_irq_enable_key_err          => w_irq_enable_key_err,
      o_irq_enable_pkt_done         => w_irq_enable_pkt_done,
      o_irq_enable_tag_mismatch     => w_irq_enable_tag_mismatch,
      i_pkt_count_value             => std_logic_vector(r_pkt_count),
      o_key_value                   => w_reg_key_value,
      i_key_value_hw_clear          => (others => w_zeroize_pulse),
      o_iv_value                    => w_reg_iv_value,
      i_iv_value_hw_clear           => (others => w_zeroize_pulse),
      o_exp_tag_value               => w_reg_exp_tag_value,
      i_exp_tag_value_hw_clear      => (others => w_zeroize_pulse),
      i_tag_value                   => w_reg_tag_value
    );

  --! Streaming AES-GCM core instance.
  u_aes_gcm : entity work.aes_gcm(rtl)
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
      G_ENABLE_ARB_IV    => G_ENABLE_ARB_IV
    )
    port map (
      aclk                  => aclk,
      aresetn               => w_core_aresetn,
      zeroize_i             => w_zeroize_pulse,
      tag_len_i             => w_ctrl_tag_len,
      key_i                 => r_key_latched,
      key_size_i            => r_key_size_latched,
      key_valid_i           => r_key_load_pending,
      key_ready_o           => w_core_key_ready,
      key_expanded_o        => w_core_key_expanded,
      key_error_o           => w_core_key_error,
      s_axis_iv_tdata       => w_core_iv_data,
      s_axis_iv_tuser       => w_core_iv_user,
      s_axis_iv_tvalid      => w_core_iv_valid,
      s_axis_iv_tready      => w_core_iv_ready,
      s_axis_arb_iv_tdata   => s_axis_arb_iv_tdata,
      s_axis_arb_iv_tkeep   => s_axis_arb_iv_tkeep,
      s_axis_arb_iv_tvalid  => s_axis_arb_iv_tvalid,
      s_axis_arb_iv_tready  => w_arb_iv_ready,
      s_axis_arb_iv_tlast   => s_axis_arb_iv_tlast,
      s_axis_arb_iv_tuser   => s_axis_arb_iv_tuser,
      s_axis_exp_tag_tdata  => w_core_exp_tag_data,
      s_axis_exp_tag_tvalid => w_core_exp_tag_valid,
      s_axis_exp_tag_tready => w_core_exp_tag_ready,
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
      m_axis_tag_tdata      => w_core_tag_data,
      m_axis_tag_tvalid     => w_core_tag_valid,
      m_axis_tag_tready     => w_core_tag_ready,
      m_axis_tag_tlast      => w_core_tag_last,
      m_axis_tag_tid        => w_core_tag_tid,
      m_axis_tag_tdest      => w_core_tag_tdest,
      m_axis_tag_tuser      => w_core_tag_user
    );

end architecture rtl;
