--! @file aes_gcm_hw_bist.vhd
--! @brief Generic, vendor-independent synthesizable hardware BIST for `aes_gcm_axi_top`.
--! @details Instantiates `aes_gcm_axi_top` and drives it over real AXI4-Lite and
--!          AXI4-Stream interfaces using built-in NIST SP 800-38D test vectors:
--!          1. Read `VERSION` (`0xAE560100`).
--!          2. AES-128 (NIST TC4): load key, encrypt 20B AAD + 60B PT, verify CT & TAG.
--!          3. AES-128 (NIST TC4): decrypt with valid expected tag, verify PT, TAG & match='1'.
--!          4. AES-128 (NIST TC4): decrypt with tampered tag, verify match='0' (when `G_VERIFY_TAG=true`).
--!          5. AES-256 (NIST TC16): load key, encrypt 20B AAD + 60B PT, verify CT & TAG.
--!          6. Optional `CMD.ZEROIZE`: verify `STATUS.KEY_EXPANDED` clears to '0' (when `G_ENABLE_ZEROIZE=true`).
--!
--!          Contains zero FPGA-vendor primitives so it synthesizes on any target
--!          (e.g., AMD Xilinx 7-series / Zynq-7010, UltraScale, ECP5) and simulates
--!          in NVC/GHDL. Supports single-shot or continuous soak-test mode with a
--!          hardware cycle counter (`cycles_o`) for on-silicon throughput benchmarking.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Generic synthesizable hardware Built-In Self-Test wrapper for `aes_gcm_axi_top`.
entity aes_gcm_hw_bist is
  generic (
    G_ENABLE_AES192    : boolean  := true;  --!< Forwarded to `aes_gcm_axi_top`.
    G_PIPELINED        : boolean  := false; --!< False=iterative AES; true=15-stage pipelined AES.
    G_AXIS_DATA_W      : positive := 128;   --!< External AXI4-Stream width (8, 16, 32, 64, or 128 bits).
    G_AXIS_BIG_ENDIAN  : boolean  := false; --!< False=little-endian AXI4-Stream; true=big-endian.
    G_GHASH_RADIX      : positive := 16;    --!< GF(2^128) multiplier radix (divides 128).
    G_VERIFY_TAG       : boolean  := true;  --!< Enable hardware decrypt tag verification.
    G_IV_FIFO_DEPTH    : natural  := 0;     --!< Optional IV/exp-tag prefetch FIFO depth.
    G_COMPACT_SBOX     : boolean  := false; --!< Use Canright composite-field S-box.
    G_ENABLE_ZEROIZE   : boolean  := false; --!< Enable 1-cycle zeroization check.
    G_ENABLE_TAG_TRUNC : boolean  := false  --!< Forwarded to `aes_gcm_axi_top`.
  );
  port (
    clk_i        : in    std_logic;                     --!< System clock.
    rst_n_i      : in    std_logic;                     --!< Active-low reset.
    start_i      : in    std_logic;                     --!< Start BIST sequence (level or pulse).
    continuous_i : in    std_logic;                     --!< '1' = continuously repeat BIST for soak testing.
    busy_o       : out   std_logic;                     --!< High while BIST is running.
    done_o       : out   std_logic;                     --!< High after at least one full BIST pass completes.
    pass_o       : out   std_logic;                     --!< High when completed with zero mismatches.
    fail_o       : out   std_logic;                     --!< Sticky high if any check fails.
    err_code_o   : out   std_logic_vector(7 downto 0);  --!< First failing step code (0x00 = no error).
    cycles_o     : out   std_logic_vector(31 downto 0); --!< Elapsed clock cycles of the most recent BIST pass.
    pass_count_o : out   std_logic_vector(31 downto 0)  --!< Number of completed passing BIST iterations.
  );
end entity aes_gcm_hw_bist;

architecture rtl of aes_gcm_hw_bist is

  constant C_DATA_BYTES : positive := G_AXIS_DATA_W / 8;
  constant C_SUB_BEATS  : positive := 128 / G_AXIS_DATA_W;

  -- AXI4-Lite CSR offsets (matching registers/aes_axi.yml)
  constant C_REG_VERSION    : std_logic_vector(7 downto 0) := x"00";
  constant C_REG_CTRL       : std_logic_vector(7 downto 0) := x"08";
  constant C_REG_CMD        : std_logic_vector(7 downto 0) := x"0c";
  constant C_REG_STATUS     : std_logic_vector(7 downto 0) := x"10";
  constant C_REG_IRQ_STATUS : std_logic_vector(7 downto 0) := x"14";
  constant C_REG_KEY_0      : std_logic_vector(7 downto 0) := x"20";
  constant C_REG_KEY_1      : std_logic_vector(7 downto 0) := x"24";
  constant C_REG_KEY_2      : std_logic_vector(7 downto 0) := x"28";
  constant C_REG_KEY_3      : std_logic_vector(7 downto 0) := x"2c";
  constant C_REG_KEY_4      : std_logic_vector(7 downto 0) := x"30";
  constant C_REG_KEY_5      : std_logic_vector(7 downto 0) := x"34";
  constant C_REG_KEY_6      : std_logic_vector(7 downto 0) := x"38";
  constant C_REG_KEY_7      : std_logic_vector(7 downto 0) := x"3c";

  constant C_EXPECTED_VER : std_logic_vector(31 downto 0) := x"ae560100";

  -- NIST SP 800-38D TC4 (AES-128) & TC16 (AES-256) vectors
  constant C_IV_96     : std_logic_vector(95 downto 0)  := x"cafebabefacedbaddecaf888";
  constant C_KEY_WORD0 : std_logic_vector(31 downto 0)  := x"feffe992";
  constant C_KEY_WORD1 : std_logic_vector(31 downto 0)  := x"8665731c";
  constant C_KEY_WORD2 : std_logic_vector(31 downto 0)  := x"6d6a8f94";
  constant C_KEY_WORD3 : std_logic_vector(31 downto 0)  := x"67308308";
  constant C_TAG_128   : std_logic_vector(127 downto 0) := x"5bc94fbc3221a5db94fae95ae7121a47";
  constant C_TAG_BAD   : std_logic_vector(127 downto 0) := x"dbc94fbc3221a5db94fae95ae7121a47";
  constant C_TAG_256   : std_logic_vector(127 downto 0) := x"76fc6ece0f4e1768cddf8853bb2d551b";

  type t_blk_array is array(0 to 5) of std_logic_vector(127 downto 0);
  type t_keep_array is array(0 to 5) of std_logic_vector(15 downto 0);

  -- 2 AAD beats (16B + 4B) + 4 Payload beats (16B + 16B + 16B + 12B)
  constant C_BEAT_KEEP : t_keep_array :=
  (
    0 => x"ffff",
    1 => x"f000",
    2 => x"ffff",
    3 => x"ffff",
    4 => x"ffff",
    5 => x"fff0"
  );

  constant C_BEAT_IS_AAD : std_logic_vector(0 to 5) := "110000";

  constant C_PT_BLKS : t_blk_array :=
  (
    0 => x"feedfacedeadbeeffeedfacedeadbeef",
    1 => x"abaddad2000000000000000000000000",
    2 => x"d9313225f88406e5a55909c5aff5269a",
    3 => x"86a7a9531534f7da2e4c303d8a318a72",
    4 => x"1c3c0c95956809532fcf0e2449a6b525",
    5 => x"b16aedf5aa0de657ba637b3900000000"
  );

  constant C_CT128_BLKS : t_blk_array :=
  (
    0 => x"feedfacedeadbeeffeedfacedeadbeef",
    1 => x"abaddad2000000000000000000000000",
    2 => x"42831ec2217774244b7221b784d0d49c",
    3 => x"e3aa212f2c02a4e035c17e2329aca12e",
    4 => x"21d514b25466931c7d8f6a5aac84aa05",
    5 => x"1ba30b396a0aac973d58e09100000000"
  );

  constant C_CT256_BLKS : t_blk_array :=
  (
    0 => x"feedfacedeadbeeffeedfacedeadbeef",
    1 => x"abaddad2000000000000000000000000",
    2 => x"522dc1f099567d07f47f37a32a84427d",
    3 => x"643a8cdcbfe5c0c97598a2bd2555d1aa",
    4 => x"8cb08e48590dbb3da7b08b1056828838",
    5 => x"c5f61e6393ba7a0abcc9f66200000000"
  );

  --! @brief Extract sub-beat `sub_idx` (0..C_SUB_BEATS-1) from a 128-bit big-endian block.
  function slice_data (
    blk128 : std_logic_vector(127 downto 0);
    sub    : natural
  ) return std_logic_vector is
    variable v_be  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    variable v_out : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    variable v_hi  : integer;
    variable v_lo  : integer;
  begin
    v_hi := 127 - (sub * G_AXIS_DATA_W);
    v_lo := v_hi - G_AXIS_DATA_W + 1;
    v_be := blk128(v_hi downto v_lo);
    if (G_AXIS_BIG_ENDIAN) then
      v_out := v_be;
    else
      for i in 0 to C_DATA_BYTES - 1 loop
        v_out(8 * i + 7 downto 8 * i) := v_be(G_AXIS_DATA_W - 1 - 8 * i downto G_AXIS_DATA_W - 8 - 8 * i);
      end loop;
    end if;
    return v_out;
  end function slice_data;

  --! @brief Extract sub-beat `sub_idx` keep bits from a 16-bit big-endian keep mask.
  function slice_keep (
    keep16 : std_logic_vector(15 downto 0);
    sub    : natural
  ) return std_logic_vector is
    variable v_be  : std_logic_vector(C_DATA_BYTES - 1 downto 0);
    variable v_out : std_logic_vector(C_DATA_BYTES - 1 downto 0);
    variable v_hi  : integer;
    variable v_lo  : integer;
  begin
    v_hi := 15 - (sub * C_DATA_BYTES);
    v_lo := v_hi - C_DATA_BYTES + 1;
    v_be := keep16(v_hi downto v_lo);
    if (G_AXIS_BIG_ENDIAN) then
      v_out := v_be;
    else
      for i in 0 to C_DATA_BYTES - 1 loop
        v_out(i) := v_be(C_DATA_BYTES - 1 - i);
      end loop;
    end if;
    return v_out;
  end function slice_keep;

  --! @brief Mask `data` so bytes with keep='0' are forced to 0x00 for clean comparison.
  function mask_by_keep (
    data : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    keep : std_logic_vector(C_DATA_BYTES - 1 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  begin
    for i in 0 to C_DATA_BYTES - 1 loop
      if (keep(i) = '1') then
        v_res(8 * i + 7 downto 8 * i) := data(8 * i + 7 downto 8 * i);
      else
        v_res(8 * i + 7 downto 8 * i) := (others => '0');
      end if;
    end loop;
    return v_res;
  end function mask_by_keep;

  --! @brief Return the last active sub-beat index (0..C_SUB_BEATS-1) within a 128-bit block.
  function last_sub_idx (
    keep16 : std_logic_vector(15 downto 0)
  ) return natural is
    variable v_last : natural := 0;
  begin
    for s in 0 to C_SUB_BEATS - 1 loop
      if (unsigned(slice_keep(keep16, s)) /= 0) then
        v_last := s;
      end if;
    end loop;
    return v_last;
  end function last_sub_idx;

  type t_state is (
    ST_IDLE,
    ST_AXI_WR,
    ST_AXI_RD,
    ST_CHECK_VER,
    ST_LOAD_KEY128,
    ST_WAIT_KEY128,
    ST_RUN_PKT,
    ST_LOAD_KEY256,
    ST_WAIT_KEY256,
    ST_ZEROIZE_CMD,
    ST_ZEROIZE_CHK,
    ST_PASS_DONE,
    ST_FAIL
  );

  signal r_state     : t_state;
  signal r_ret_state : t_state;
  signal r_step_idx  : natural range 0 to 15;
  signal r_pkt_case  : natural range 0 to 3; -- 0=ENC128, 1=DEC128_OK, 2=DEC128_BAD, 3=ENC256
  signal r_busy      : std_logic;
  signal r_done      : std_logic;
  signal r_pass      : std_logic;
  signal r_fail      : std_logic;
  signal r_err_code  : std_logic_vector(7 downto 0);
  signal r_cycles    : unsigned(31 downto 0);
  signal r_last_cyc  : unsigned(31 downto 0);
  signal r_pass_cnt  : unsigned(31 downto 0);
  signal r_poll_cnt  : unsigned(9 downto 0);

  -- AXI4-Lite master signals
  signal r_axi_addr  : std_logic_vector(7 downto 0);
  signal r_axi_wdata : std_logic_vector(31 downto 0);
  signal r_axi_rdata : std_logic_vector(31 downto 0);
  signal r_awvalid   : std_logic;
  signal r_wvalid    : std_logic;
  signal r_bready    : std_logic;
  signal r_arvalid   : std_logic;
  signal r_rready    : std_logic;
  signal w_awready   : std_logic;
  signal w_wready    : std_logic;
  signal w_bvalid    : std_logic;
  signal w_arready   : std_logic;
  signal w_rdata     : std_logic_vector(31 downto 0);
  signal w_rvalid    : std_logic;

  -- AXI4-Stream packet runner signals
  signal r_iv_sent  : std_logic;
  signal r_exp_sent : std_logic;
  signal r_tx_done  : std_logic;
  signal r_rx_done  : std_logic;
  signal r_tag_done : std_logic;
  signal r_tx_blk   : natural range 0 to 5;
  signal r_tx_sub   : natural range 0 to C_SUB_BEATS - 1;
  signal r_rx_blk   : natural range 0 to 5;
  signal r_rx_sub   : natural range 0 to C_SUB_BEATS - 1;
  signal r_data_err : std_logic;
  signal r_tag_err  : std_logic;

  signal w_iv_tvalid  : std_logic;
  signal w_iv_tready  : std_logic;
  signal w_iv_tuser   : std_logic_vector(0 downto 0);
  signal w_exp_tdata  : std_logic_vector(127 downto 0);
  signal w_exp_tvalid : std_logic;
  signal w_exp_tready : std_logic;
  signal w_tx_tdata   : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_tx_tkeep   : std_logic_vector(C_DATA_BYTES - 1 downto 0);
  signal w_tx_tvalid  : std_logic;
  signal w_tx_tready  : std_logic;
  signal w_tx_tlast   : std_logic;
  signal w_tx_tuser   : std_logic_vector(0 downto 0);
  signal w_rx_tdata   : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_rx_tkeep   : std_logic_vector(C_DATA_BYTES - 1 downto 0);
  signal w_rx_tvalid  : std_logic;
  signal w_rx_tready  : std_logic;
  signal w_rx_tlast   : std_logic;
  signal w_rx_tuser   : std_logic_vector(0 downto 0);
  signal w_tag_tdata  : std_logic_vector(127 downto 0);
  signal w_tag_tvalid : std_logic;
  signal w_tag_tready : std_logic;
  signal w_tag_tuser  : std_logic_vector(0 downto 0);

  signal w_tx_src_blk : std_logic_vector(127 downto 0);
  signal w_rx_exp_blk : std_logic_vector(127 downto 0);
  signal w_exp_tag    : std_logic_vector(127 downto 0);
  signal w_is_decrypt : std_logic;

begin

  -- synthesis translate_off
  assert (G_AXIS_DATA_W <= 128) and (128 mod G_AXIS_DATA_W = 0)
    report "aes_gcm_hw_bist: G_AXIS_DATA_W must divide 128 (8, 16, 32, 64, or 128)"
    severity failure;
  -- synthesis translate_on

  busy_o       <= r_busy;
  done_o       <= r_done;
  pass_o       <= r_pass;
  fail_o       <= r_fail;
  err_code_o   <= r_err_code;
  cycles_o     <= std_logic_vector(r_last_cyc);
  pass_count_o <= std_logic_vector(r_pass_cnt);

  ------------------------------------------------------------------------------
  -- DUT Instance: aes_gcm_axi_top
  ------------------------------------------------------------------------------
  u_dut : entity work.aes_gcm_axi_top(rtl)
    generic map (
      G_ENABLE_AES192    => G_ENABLE_AES192,
      G_PIPELINED        => G_PIPELINED,
      G_AXIS_DATA_W      => G_AXIS_DATA_W,
      G_AXIS_BIG_ENDIAN  => G_AXIS_BIG_ENDIAN,
      G_GHASH_RADIX      => G_GHASH_RADIX,
      G_VERIFY_TAG       => G_VERIFY_TAG,
      G_ID_EN            => false,
      G_ID_W             => 1,
      G_DEST_EN          => false,
      G_DEST_W           => 1,
      G_IN_REG_TYPE      => 2,
      G_OUT_REG_TYPE     => 2,
      G_IV_FIFO_DEPTH    => G_IV_FIFO_DEPTH,
      G_COMPACT_SBOX     => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE   => G_ENABLE_ZEROIZE,
      G_ENABLE_TAG_TRUNC => G_ENABLE_TAG_TRUNC,
      G_ENABLE_ARB_IV    => false,
      G_AXI_ADDR_W       => 8
    )
    port map (
      aclk                  => clk_i,
      aresetn               => rst_n_i,
      irq_o                 => open,
      s_axi_awaddr          => r_axi_addr,
      s_axi_awprot          => (others => '0'),
      s_axi_awvalid         => r_awvalid,
      s_axi_awready         => w_awready,
      s_axi_wdata           => r_axi_wdata,
      s_axi_wstrb           => x"F",
      s_axi_wvalid          => r_wvalid,
      s_axi_wready          => w_wready,
      s_axi_bresp           => open,
      s_axi_bvalid          => w_bvalid,
      s_axi_bready          => r_bready,
      s_axi_araddr          => r_axi_addr,
      s_axi_arprot          => (others => '0'),
      s_axi_arvalid         => r_arvalid,
      s_axi_arready         => w_arready,
      s_axi_rdata           => w_rdata,
      s_axi_rresp           => open,
      s_axi_rvalid          => w_rvalid,
      s_axi_rready          => r_rready,
      s_axis_iv_tdata       => C_IV_96,
      s_axis_iv_tuser       => w_iv_tuser,
      s_axis_iv_tvalid      => w_iv_tvalid,
      s_axis_iv_tready      => w_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => (others => '0'),
      s_axis_exp_tag_tdata  => w_exp_tdata,
      s_axis_exp_tag_tvalid => w_exp_tvalid,
      s_axis_exp_tag_tready => w_exp_tready,
      s_axis_tdata          => w_tx_tdata,
      s_axis_tkeep          => w_tx_tkeep,
      s_axis_tvalid         => w_tx_tvalid,
      s_axis_tready         => w_tx_tready,
      s_axis_tlast          => w_tx_tlast,
      s_axis_tid            => (others => '0'),
      s_axis_tdest          => (others => '0'),
      s_axis_tuser          => w_tx_tuser,
      m_axis_tdata          => w_rx_tdata,
      m_axis_tkeep          => w_rx_tkeep,
      m_axis_tvalid         => w_rx_tvalid,
      m_axis_tready         => w_rx_tready,
      m_axis_tlast          => w_rx_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tuser          => w_rx_tuser,
      m_axis_tag_tdata      => w_tag_tdata,
      m_axis_tag_tvalid     => w_tag_tvalid,
      m_axis_tag_tready     => w_tag_tready,
      m_axis_tag_tlast      => open,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open,
      m_axis_tag_tuser      => w_tag_tuser
    );

  ------------------------------------------------------------------------------
  -- Combinational Vector Selection for Active Packet Case
  ------------------------------------------------------------------------------
  w_is_decrypt <= '1' when (r_pkt_case = 1 or r_pkt_case = 2) else
                  '0';

  w_tx_src_blk <= C_CT128_BLKS(r_tx_blk) when (w_is_decrypt = '1') else
                  C_PT_BLKS(r_tx_blk);

  w_rx_exp_blk <= C_PT_BLKS(r_rx_blk) when (w_is_decrypt = '1') else
                  C_CT256_BLKS(r_rx_blk) when (r_pkt_case = 3) else
                  C_CT128_BLKS(r_rx_blk);

  w_exp_tag <= C_TAG_256 when (r_pkt_case = 3) else
               C_TAG_128;

  w_exp_tdata <= C_TAG_BAD when (r_pkt_case = 2) else
                 C_TAG_128;

  w_iv_tuser   <= (0 => w_is_decrypt);
  w_iv_tvalid  <= '1' when (r_state = ST_RUN_PKT and r_iv_sent = '0') else
                  '0';
  w_exp_tvalid <= '1' when (r_state = ST_RUN_PKT and w_is_decrypt = '1' and G_VERIFY_TAG and r_exp_sent = '0') else
                  '0';

  w_tx_tdata  <= slice_data(w_tx_src_blk, r_tx_sub);
  w_tx_tkeep  <= slice_keep(C_BEAT_KEEP(r_tx_blk), r_tx_sub);
  w_tx_tuser  <= (0 => C_BEAT_IS_AAD(r_tx_blk));
  w_tx_tlast  <= '1' when (r_tx_blk = 5 and r_tx_sub = last_sub_idx(C_BEAT_KEEP(5))) else
                 '0';
  w_tx_tvalid <= '1' when (r_state = ST_RUN_PKT and r_tx_done = '0') else
                 '0';

  w_rx_tready  <= '1' when (r_state = ST_RUN_PKT and r_rx_done = '0') else
                  '0';
  w_tag_tready <= '1' when (r_state = ST_RUN_PKT and r_tag_done = '0') else
                  '0';

  ------------------------------------------------------------------------------
  -- Main BIST Sequencer FSM
  ------------------------------------------------------------------------------
  p_bist_fsm : process (clk_i) is
    variable v_exp_data : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    variable v_exp_keep : std_logic_vector(C_DATA_BYTES - 1 downto 0);
    variable v_exp_last : std_logic;
    variable v_exp_user : std_logic;
  begin
    if rising_edge(clk_i) then
      if (rst_n_i = '0') then
        r_state     <= ST_IDLE;
        r_ret_state <= ST_IDLE;
        r_step_idx  <= 0;
        r_pkt_case  <= 0;
        r_busy      <= '0';
        r_done      <= '0';
        r_pass      <= '0';
        r_fail      <= '0';
        r_err_code  <= (others => '0');
        r_cycles    <= (others => '0');
        r_last_cyc  <= (others => '0');
        r_pass_cnt  <= (others => '0');
        r_poll_cnt  <= (others => '0');
        r_axi_addr  <= (others => '0');
        r_axi_wdata <= (others => '0');
        r_axi_rdata <= (others => '0');
        r_awvalid   <= '0';
        r_wvalid    <= '0';
        r_bready    <= '0';
        r_arvalid   <= '0';
        r_rready    <= '0';
        r_iv_sent   <= '0';
        r_exp_sent  <= '0';
        r_tx_done   <= '0';
        r_rx_done   <= '0';
        r_tag_done  <= '0';
        r_tx_blk    <= 0;
        r_tx_sub    <= 0;
        r_rx_blk    <= 0;
        r_rx_sub    <= 0;
        r_data_err  <= '0';
        r_tag_err   <= '0';
      else
        if (r_busy = '1') then
          r_cycles <= r_cycles + 1;
        end if;

        case r_state is
          when ST_IDLE =>
            if (start_i = '1' or continuous_i = '1') then
              r_busy     <= '1';
              r_fail     <= '0';
              r_err_code <= (others => '0');
              r_cycles   <= (others => '0');
              r_step_idx <= 0;
              r_pkt_case <= 0;
              -- Step 1: Read VERSION register
              r_axi_addr  <= C_REG_VERSION;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_ret_state <= ST_CHECK_VER;
              r_state     <= ST_AXI_RD;
            end if;

          when ST_AXI_WR =>
            if (r_awvalid = '1' and w_awready = '1') then
              r_awvalid <= '0';
            end if;
            if (r_wvalid = '1' and w_wready = '1') then
              r_wvalid <= '0';
            end if;
            if (w_bvalid = '1' and r_bready = '1') then
              r_bready <= '0';
              r_state  <= r_ret_state;
            end if;

          when ST_AXI_RD =>
            if (r_arvalid = '1' and w_arready = '1') then
              r_arvalid <= '0';
            end if;
            if (w_rvalid = '1' and r_rready = '1') then
              r_rready    <= '0';
              r_axi_rdata <= w_rdata;
              r_state     <= r_ret_state;
            end if;

          when ST_CHECK_VER =>
            if (r_axi_rdata /= C_EXPECTED_VER) then
              r_err_code <= x"01";
              r_state    <= ST_FAIL;
            else
              r_step_idx <= 0;
              r_state    <= ST_LOAD_KEY128;
            end if;

          when ST_LOAD_KEY128 =>
            r_awvalid   <= '1';
            r_wvalid    <= '1';
            r_bready    <= '1';
            r_ret_state <= ST_LOAD_KEY128;
            r_state     <= ST_AXI_WR;
            case r_step_idx is
              when 0 =>
                r_axi_addr  <= C_REG_KEY_0;
                r_axi_wdata <= C_KEY_WORD0;
                r_step_idx  <= 1;
              when 1 =>
                r_axi_addr  <= C_REG_KEY_1;
                r_axi_wdata <= C_KEY_WORD1;
                r_step_idx  <= 2;
              when 2 =>
                r_axi_addr  <= C_REG_KEY_2;
                r_axi_wdata <= C_KEY_WORD2;
                r_step_idx  <= 3;
              when 3 =>
                r_axi_addr  <= C_REG_KEY_3;
                r_axi_wdata <= C_KEY_WORD3;
                r_step_idx  <= 4;
              when 4 =>
                r_axi_addr  <= C_REG_CTRL;
                r_axi_wdata <= x"00000000";                                                       -- AES-128, streaming IV, enc, no auto-accept
                r_step_idx  <= 5;
              when 5 =>
                r_axi_addr  <= C_REG_IRQ_STATUS;
                r_axi_wdata <= x"0000000f";                                                       -- Clear all sticky IRQs
                r_step_idx  <= 6;
              when others =>
                r_axi_addr  <= C_REG_CMD;
                r_axi_wdata <= x"00000001";                                                       -- CMD.LOAD_KEY
                r_poll_cnt  <= (others => '0');
                r_ret_state <= ST_WAIT_KEY128;
            end case;

          when ST_WAIT_KEY128 =>
            if (r_poll_cnt = 0) then
              r_axi_addr  <= C_REG_IRQ_STATUS;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_poll_cnt  <= r_poll_cnt + 1;
              r_ret_state <= ST_WAIT_KEY128;
              r_state     <= ST_AXI_RD;
            elsif (r_axi_rdata(1) = '1') then
              r_err_code <= x"02";
              r_state    <= ST_FAIL;
            elsif (r_axi_rdata(0) = '1') then
              -- Start AES-128 Encrypt packet (case 0)
              r_pkt_case <= 0;
              r_iv_sent  <= '0';
              r_exp_sent <= '0';
              r_tx_done  <= '0';
              r_rx_done  <= '0';
              r_tag_done <= '0';
              r_tx_blk   <= 0;
              r_tx_sub   <= 0;
              r_rx_blk   <= 0;
              r_rx_sub   <= 0;
              r_data_err <= '0';
              r_tag_err  <= '0';
              r_state    <= ST_RUN_PKT;
            elsif (r_poll_cnt = 1023) then
              r_err_code <= x"03";
              r_state    <= ST_FAIL;
            else
              r_axi_addr  <= C_REG_IRQ_STATUS;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_poll_cnt  <= r_poll_cnt + 1;
              r_ret_state <= ST_WAIT_KEY128;
              r_state     <= ST_AXI_RD;
            end if;

          when ST_RUN_PKT =>
            if (w_iv_tvalid = '1' and w_iv_tready = '1') then
              r_iv_sent <= '1';
            end if;
            if (w_exp_tvalid = '1' and w_exp_tready = '1') then
              r_exp_sent <= '1';
            end if;

            -- TX beat advance
            if (w_tx_tvalid = '1' and w_tx_tready = '1') then
              if (r_tx_sub = last_sub_idx(C_BEAT_KEEP(r_tx_blk))) then
                if (r_tx_blk = 5) then
                  r_tx_done <= '1';
                else
                  r_tx_blk <= r_tx_blk + 1;
                  r_tx_sub <= 0;
                end if;
              else
                r_tx_sub <= r_tx_sub + 1;
              end if;
            end if;

            -- RX beat verify
            if (w_rx_tvalid = '1' and w_rx_tready = '1') then
              v_exp_data := slice_data(w_rx_exp_blk, r_rx_sub);
              v_exp_keep := slice_keep(C_BEAT_KEEP(r_rx_blk), r_rx_sub);
              v_exp_user := C_BEAT_IS_AAD(r_rx_blk);
              if (r_rx_blk = 5 and r_rx_sub = last_sub_idx(C_BEAT_KEEP(5))) then
                v_exp_last := '1';
              else
                v_exp_last := '0';
              end if;

              if (mask_by_keep(w_rx_tdata, v_exp_keep) /= mask_by_keep(v_exp_data, v_exp_keep) or
                  w_rx_tkeep /= v_exp_keep or
                  w_rx_tlast /= v_exp_last or
                  w_rx_tuser(0) /= v_exp_user) then
                r_data_err <= '1';
              end if;

              if (r_rx_sub = last_sub_idx(C_BEAT_KEEP(r_rx_blk))) then
                if (r_rx_blk = 5) then
                  r_rx_done <= '1';
                else
                  r_rx_blk <= r_rx_blk + 1;
                  r_rx_sub <= 0;
                end if;
              else
                r_rx_sub <= r_rx_sub + 1;
              end if;
            end if;

            -- Tag beat verify
            if (w_tag_tvalid = '1' and w_tag_tready = '1') then
              r_tag_done <= '1';
              if (w_tag_tdata /= w_exp_tag) then
                r_tag_err <= '1';
              end if;
              if (r_pkt_case = 1 and G_VERIFY_TAG and w_tag_tuser(0) /= '1') then
                r_tag_err <= '1';
              end if;
              if (r_pkt_case = 2 and G_VERIFY_TAG and w_tag_tuser(0) /= '0') then
                r_tag_err <= '1';
              end if;
            end if;

            -- Packet complete check
            if (r_tx_done = '1' and r_rx_done = '1' and r_tag_done = '1') then
              if (r_data_err = '1' or r_tag_err = '1') then
                if (r_pkt_case = 0) then
                  r_err_code <= x"04";
                elsif (r_pkt_case = 1) then
                  r_err_code <= x"05";
                elsif (r_pkt_case = 2) then
                  r_err_code <= x"06";
                else
                  r_err_code <= x"0a";
                end if;
                r_state <= ST_FAIL;
              elsif (r_pkt_case = 0) then
                -- Next: AES-128 Decrypt (valid tag)
                r_pkt_case <= 1;
                r_iv_sent  <= '0';
                r_exp_sent <= '0';
                r_tx_done  <= '0';
                r_rx_done  <= '0';
                r_tag_done <= '0';
                r_tx_blk   <= 0;
                r_tx_sub   <= 0;
                r_rx_blk   <= 0;
                r_rx_sub   <= 0;
                r_data_err <= '0';
                r_tag_err  <= '0';
              elsif (r_pkt_case = 1 and G_VERIFY_TAG) then
                -- Next: AES-128 Decrypt (tampered tag rejection)
                r_pkt_case <= 2;
                r_iv_sent  <= '0';
                r_exp_sent <= '0';
                r_tx_done  <= '0';
                r_rx_done  <= '0';
                r_tag_done <= '0';
                r_tx_blk   <= 0;
                r_tx_sub   <= 0;
                r_rx_blk   <= 0;
                r_rx_sub   <= 0;
                r_data_err <= '0';
                r_tag_err  <= '0';
              elsif (r_pkt_case = 1 or r_pkt_case = 2) then
                -- Next: Load AES-256 key
                r_step_idx <= 0;
                r_state    <= ST_LOAD_KEY256;
              else
                -- AES-256 packet passed; run optional zeroize check or finish
                if (G_ENABLE_ZEROIZE) then
                  r_state <= ST_ZEROIZE_CMD;
                else
                  r_state <= ST_PASS_DONE;
                end if;
              end if;
            end if;

          when ST_LOAD_KEY256 =>
            r_awvalid   <= '1';
            r_wvalid    <= '1';
            r_bready    <= '1';
            r_ret_state <= ST_LOAD_KEY256;
            r_state     <= ST_AXI_WR;
            case r_step_idx is
              when 0 =>
                r_axi_addr  <= C_REG_KEY_0;
                r_axi_wdata <= C_KEY_WORD0;
                r_step_idx  <= 1;
              when 1 =>
                r_axi_addr  <= C_REG_KEY_1;
                r_axi_wdata <= C_KEY_WORD1;
                r_step_idx  <= 2;
              when 2 =>
                r_axi_addr  <= C_REG_KEY_2;
                r_axi_wdata <= C_KEY_WORD2;
                r_step_idx  <= 3;
              when 3 =>
                r_axi_addr  <= C_REG_KEY_3;
                r_axi_wdata <= C_KEY_WORD3;
                r_step_idx  <= 4;
              when 4 =>
                r_axi_addr  <= C_REG_KEY_4;
                r_axi_wdata <= C_KEY_WORD0;
                r_step_idx  <= 5;
              when 5 =>
                r_axi_addr  <= C_REG_KEY_5;
                r_axi_wdata <= C_KEY_WORD1;
                r_step_idx  <= 6;
              when 6 =>
                r_axi_addr  <= C_REG_KEY_6;
                r_axi_wdata <= C_KEY_WORD2;
                r_step_idx  <= 7;
              when 7 =>
                r_axi_addr  <= C_REG_KEY_7;
                r_axi_wdata <= C_KEY_WORD3;
                r_step_idx  <= 8;
              when 8 =>
                r_axi_addr  <= C_REG_CTRL;
                r_axi_wdata <= x"00000002";                                                       -- AES-256
                r_step_idx  <= 9;
              when 9 =>
                r_axi_addr  <= C_REG_IRQ_STATUS;
                r_axi_wdata <= x"0000000f";
                r_step_idx  <= 10;
              when others =>
                r_axi_addr  <= C_REG_CMD;
                r_axi_wdata <= x"00000001";                                                       -- CMD.LOAD_KEY
                r_poll_cnt  <= (others => '0');
                r_ret_state <= ST_WAIT_KEY256;
            end case;

          when ST_WAIT_KEY256 =>
            if (r_poll_cnt = 0) then
              r_axi_addr  <= C_REG_IRQ_STATUS;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_poll_cnt  <= r_poll_cnt + 1;
              r_ret_state <= ST_WAIT_KEY256;
              r_state     <= ST_AXI_RD;
            elsif (r_axi_rdata(1) = '1') then
              r_err_code <= x"08";
              r_state    <= ST_FAIL;
            elsif (r_axi_rdata(0) = '1') then
              r_pkt_case <= 3;
              r_iv_sent  <= '0';
              r_exp_sent <= '0';
              r_tx_done  <= '0';
              r_rx_done  <= '0';
              r_tag_done <= '0';
              r_tx_blk   <= 0;
              r_tx_sub   <= 0;
              r_rx_blk   <= 0;
              r_rx_sub   <= 0;
              r_data_err <= '0';
              r_tag_err  <= '0';
              r_state    <= ST_RUN_PKT;
            elsif (r_poll_cnt = 1023) then
              r_err_code <= x"09";
              r_state    <= ST_FAIL;
            else
              r_axi_addr  <= C_REG_IRQ_STATUS;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_poll_cnt  <= r_poll_cnt + 1;
              r_ret_state <= ST_WAIT_KEY256;
              r_state     <= ST_AXI_RD;
            end if;

          when ST_ZEROIZE_CMD =>
            r_axi_addr  <= C_REG_CMD;
            r_axi_wdata <= x"00000008";                                                           -- CMD.ZEROIZE
            r_awvalid   <= '1';
            r_wvalid    <= '1';
            r_bready    <= '1';
            r_step_idx  <= 0;
            r_ret_state <= ST_ZEROIZE_CHK;
            r_state     <= ST_AXI_WR;

          when ST_ZEROIZE_CHK =>
            if (r_step_idx = 0) then
              r_axi_addr  <= C_REG_STATUS;
              r_arvalid   <= '1';
              r_rready    <= '1';
              r_step_idx  <= 1;
              r_ret_state <= ST_ZEROIZE_CHK;
              r_state     <= ST_AXI_RD;
            elsif (r_axi_rdata(1) /= '0') then                                                    -- STATUS.KEY_EXPANDED must be '0'
              r_err_code <= x"0b";
              r_state    <= ST_FAIL;
            else
              r_state <= ST_PASS_DONE;
            end if;

          when ST_PASS_DONE =>
            r_busy     <= '0';
            r_done     <= '1';
            r_pass     <= '1';
            r_last_cyc <= r_cycles;
            r_pass_cnt <= r_pass_cnt + 1;
            r_state    <= ST_IDLE;

          when ST_FAIL =>
            r_busy     <= '0';
            r_done     <= '1';
            r_pass     <= '0';
            r_fail     <= '1';
            r_last_cyc <= r_cycles;
            r_state    <= ST_FAIL;
        end case;
      end if;
    end if;
  end process p_bist_fsm;

end architecture rtl;
