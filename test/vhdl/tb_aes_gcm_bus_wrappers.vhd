--! @file tb_aes_gcm_bus_wrappers.vhd
--! @brief VUnit simulation testbench for `aes_gcm_apb_top` and `aes_gcm_wb_top`.
--! @details Verifies AMBA APB4 and Wishbone B4 control-plane wrappers against
--!          VERSION/CAPS readback, byte-enable masking (PSTRB / wb_sel_i),
--!          NIST SP 800-38D AES-128 Test Case 4 encryption and decryption,
--!          and tag-mismatch interrupt reporting.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

--! @brief Side-by-side VUnit testbench for APB4 and Wishbone B4 AES-GCM wrappers.
entity tb_aes_gcm_bus_wrappers is
  generic (
    RUNNER_CFG : string --!< VUnit test runner configuration string.
  );
end entity tb_aes_gcm_bus_wrappers;

architecture tb of tb_aes_gcm_bus_wrappers is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_ADDR_W     : positive := 8;

  -- Register map byte offsets
  constant C_REG_VERSION    : std_logic_vector(C_ADDR_W - 1 downto 0) := x"00";
  constant C_REG_CAPS       : std_logic_vector(C_ADDR_W - 1 downto 0) := x"04";
  constant C_REG_CTRL       : std_logic_vector(C_ADDR_W - 1 downto 0) := x"08";
  constant C_REG_CMD        : std_logic_vector(C_ADDR_W - 1 downto 0) := x"0c";
  constant C_REG_STATUS     : std_logic_vector(C_ADDR_W - 1 downto 0) := x"10";
  constant C_REG_IRQ_STATUS : std_logic_vector(C_ADDR_W - 1 downto 0) := x"14";
  constant C_REG_IRQ_ENABLE : std_logic_vector(C_ADDR_W - 1 downto 0) := x"18";
  constant C_REG_PKT_COUNT  : std_logic_vector(C_ADDR_W - 1 downto 0) := x"1c";
  constant C_REG_KEY_0      : std_logic_vector(C_ADDR_W - 1 downto 0) := x"20";
  constant C_REG_KEY_1      : std_logic_vector(C_ADDR_W - 1 downto 0) := x"24";
  constant C_REG_KEY_2      : std_logic_vector(C_ADDR_W - 1 downto 0) := x"28";
  constant C_REG_KEY_3      : std_logic_vector(C_ADDR_W - 1 downto 0) := x"2c";
  constant C_REG_IV_0       : std_logic_vector(C_ADDR_W - 1 downto 0) := x"40";

  -- Expected version ID
  constant C_EXPECTED_VERSION : std_logic_vector(31 downto 0) := x"ae560100";

  -- NIST SP 800-38D Test Case 4 (AES-128, 96-bit IV, 20B AAD, 60B PT)
  constant C_TC4_KEY_0   : std_logic_vector(31 downto 0)  := x"feffe992";
  constant C_TC4_KEY_1   : std_logic_vector(31 downto 0)  := x"8665731c";
  constant C_TC4_KEY_2   : std_logic_vector(31 downto 0)  := x"6d6a8f94";
  constant C_TC4_KEY_3   : std_logic_vector(31 downto 0)  := x"67308308";
  constant C_TC4_IV      : std_logic_vector(95 downto 0)  := x"cafebabefacedbaddecaf888";
  constant C_TC4_AAD_0   : std_logic_vector(127 downto 0) := x"feedfacedeadbeeffeedfacedeadbeef";
  constant C_TC4_AAD_1   : std_logic_vector(127 downto 0) := x"abaddad2000000000000000000000000";
  constant C_TC4_PT_0    : std_logic_vector(127 downto 0) := x"d9313225f88406e5a55909c5aff5269a";
  constant C_TC4_PT_1    : std_logic_vector(127 downto 0) := x"86a7a9531534f7da2e4c303d8a318a72";
  constant C_TC4_PT_2    : std_logic_vector(127 downto 0) := x"1c3c0c95956809532fcf0e2449a6b525";
  constant C_TC4_PT_3    : std_logic_vector(127 downto 0) := x"b16aedf5aa0de657ba637b3900000000";
  constant C_TC4_CT_0    : std_logic_vector(127 downto 0) := x"42831ec2217774244b7221b784d0d49c";
  constant C_TC4_CT_1    : std_logic_vector(127 downto 0) := x"e3aa212f2c02a4e035c17e2329aca12e";
  constant C_TC4_CT_2    : std_logic_vector(127 downto 0) := x"21d514b25466931c7d8f6a5aac84aa05";
  constant C_TC4_CT_3    : std_logic_vector(127 downto 0) := x"1ba30b396a0aac973d58e09100000000";
  constant C_TC4_TAG     : std_logic_vector(127 downto 0) := x"5bc94fbc3221a5db94fae95ae7121a47";
  constant C_TC4_BAD_TAG : std_logic_vector(127 downto 0) := x"5bc94fbc3221a5db94fae95ae7121a46";

  constant C_NUM_AAD_BEATS : positive := 2;
  constant C_NUM_PAY_BEATS : positive := 4;
  constant C_NUM_TX_BEATS  : positive := C_NUM_AAD_BEATS + C_NUM_PAY_BEATS;

  type t_axis_beat is record
    data   : std_logic_vector(127 downto 0);
    keep   : std_logic_vector(15 downto 0);
    is_aad : std_logic;
    last   : std_logic;
  end record t_axis_beat;

  type t_axis_beat_arr is array(natural range <>) of t_axis_beat;

  function be_to_le_128 (
    data_be : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(127 downto 0);
  begin
    for i in 0 to 15 loop
      v_res(8 * i + 7 downto 8 * i) := data_be(127 - 8 * i downto 120 - 8 * i);
    end loop;
    return v_res;
  end function be_to_le_128;

  signal clk     : std_logic := '0';
  signal aresetn : std_logic := '0';

  -- APB4 DUT signals
  signal apb_irq_o            : std_logic;
  signal apb_psel             : std_logic                               := '0';
  signal apb_penable          : std_logic                               := '0';
  signal apb_pwrite           : std_logic                               := '0';
  signal apb_paddr            : std_logic_vector(C_ADDR_W - 1 downto 0) := (others => '0');
  signal apb_pwdata           : std_logic_vector(31 downto 0)           := (others => '0');
  signal apb_pstrb            : std_logic_vector(3 downto 0)            := (others => '0');
  signal apb_pprot            : std_logic_vector(2 downto 0)            := (others => '0');
  signal apb_pready           : std_logic;
  signal apb_prdata           : std_logic_vector(31 downto 0);
  signal apb_pslverr          : std_logic;
  signal apb_s_iv_tdata       : std_logic_vector(95 downto 0)           := (others => '0');
  signal apb_s_iv_tuser       : std_logic_vector(0 downto 0)            := "0";
  signal apb_s_iv_tvalid      : std_logic                               := '0';
  signal apb_s_iv_tready      : std_logic;
  signal apb_s_exp_tag_tdata  : std_logic_vector(127 downto 0)          := (others => '0');
  signal apb_s_exp_tag_tvalid : std_logic                               := '0';
  signal apb_s_exp_tag_tready : std_logic;
  signal apb_s_tdata          : std_logic_vector(127 downto 0)          := (others => '0');
  signal apb_s_tkeep          : std_logic_vector(15 downto 0)           := (others => '0');
  signal apb_s_tvalid         : std_logic                               := '0';
  signal apb_s_tready         : std_logic;
  signal apb_s_tlast          : std_logic                               := '0';
  signal apb_s_tuser          : std_logic_vector(0 downto 0)            := "0";
  signal apb_m_tdata          : std_logic_vector(127 downto 0);
  signal apb_m_tkeep          : std_logic_vector(15 downto 0);
  signal apb_m_tvalid         : std_logic;
  signal apb_m_tready         : std_logic                               := '0';
  signal apb_m_tlast          : std_logic;
  signal apb_m_tuser          : std_logic_vector(0 downto 0);
  signal apb_m_tag_tdata      : std_logic_vector(127 downto 0);
  signal apb_m_tag_tvalid     : std_logic;
  signal apb_m_tag_tready     : std_logic                               := '0';
  signal apb_m_tag_tlast      : std_logic;
  signal apb_m_tag_tuser      : std_logic_vector(0 downto 0);

  -- Wishbone B4 DUT signals
  signal wb_irq_o            : std_logic;
  signal wb_cyc_i            : std_logic                               := '0';
  signal wb_stb_i            : std_logic                               := '0';
  signal wb_we_i             : std_logic                               := '0';
  signal wb_adr_i            : std_logic_vector(C_ADDR_W - 1 downto 0) := (others => '0');
  signal wb_dat_i            : std_logic_vector(31 downto 0)           := (others => '0');
  signal wb_sel_i            : std_logic_vector(3 downto 0)            := (others => '0');
  signal wb_stall_o          : std_logic;
  signal wb_ack_o            : std_logic;
  signal wb_err_o            : std_logic;
  signal wb_dat_o            : std_logic_vector(31 downto 0);
  signal wb_s_iv_tdata       : std_logic_vector(95 downto 0)           := (others => '0');
  signal wb_s_iv_tuser       : std_logic_vector(0 downto 0)            := "0";
  signal wb_s_iv_tvalid      : std_logic                               := '0';
  signal wb_s_iv_tready      : std_logic;
  signal wb_s_exp_tag_tdata  : std_logic_vector(127 downto 0)          := (others => '0');
  signal wb_s_exp_tag_tvalid : std_logic                               := '0';
  signal wb_s_exp_tag_tready : std_logic;
  signal wb_s_tdata          : std_logic_vector(127 downto 0)          := (others => '0');
  signal wb_s_tkeep          : std_logic_vector(15 downto 0)           := (others => '0');
  signal wb_s_tvalid         : std_logic                               := '0';
  signal wb_s_tready         : std_logic;
  signal wb_s_tlast          : std_logic                               := '0';
  signal wb_s_tuser          : std_logic_vector(0 downto 0)            := "0";
  signal wb_m_tdata          : std_logic_vector(127 downto 0);
  signal wb_m_tkeep          : std_logic_vector(15 downto 0);
  signal wb_m_tvalid         : std_logic;
  signal wb_m_tready         : std_logic                               := '0';
  signal wb_m_tlast          : std_logic;
  signal wb_m_tuser          : std_logic_vector(0 downto 0);
  signal wb_m_tag_tdata      : std_logic_vector(127 downto 0);
  signal wb_m_tag_tvalid     : std_logic;
  signal wb_m_tag_tready     : std_logic                               := '0';
  signal wb_m_tag_tlast      : std_logic;
  signal wb_m_tag_tuser      : std_logic_vector(0 downto 0);

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  --! DUT 1: AMBA APB4 + AXI4-Stream AES-GCM top-level wrapper.
  u_dut_apb : entity work.aes_gcm_apb_top(rtl)
    generic map (
      G_ENABLE_AES192    => true,
      G_PIPELINED        => false,
      G_AXIS_DATA_W      => 128,
      G_AXIS_BIG_ENDIAN  => false,
      G_GHASH_RADIX      => 16,
      G_VERIFY_TAG       => true,
      G_ID_EN            => false,
      G_ID_W             => 1,
      G_DEST_EN          => false,
      G_DEST_W           => 1,
      G_IN_REG_TYPE      => 2,
      G_OUT_REG_TYPE     => 2,
      G_IV_FIFO_DEPTH    => 0,
      G_COMPACT_SBOX     => false,
      G_ENABLE_ZEROIZE   => false,
      G_ENABLE_TAG_TRUNC => false,
      G_ENABLE_ARB_IV    => false,
      G_APB_ADDR_W       => C_ADDR_W
    )
    port map (
      aclk                  => clk,
      aresetn               => aresetn,
      irq_o                 => apb_irq_o,
      psel                  => apb_psel,
      penable               => apb_penable,
      pwrite                => apb_pwrite,
      paddr                 => apb_paddr,
      pwdata                => apb_pwdata,
      pstrb                 => apb_pstrb,
      pprot                 => apb_pprot,
      pready                => apb_pready,
      prdata                => apb_prdata,
      pslverr               => apb_pslverr,
      s_axis_iv_tdata       => apb_s_iv_tdata,
      s_axis_iv_tuser       => apb_s_iv_tuser,
      s_axis_iv_tvalid      => apb_s_iv_tvalid,
      s_axis_iv_tready      => apb_s_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => "0",
      s_axis_exp_tag_tdata  => apb_s_exp_tag_tdata,
      s_axis_exp_tag_tvalid => apb_s_exp_tag_tvalid,
      s_axis_exp_tag_tready => apb_s_exp_tag_tready,
      s_axis_tdata          => apb_s_tdata,
      s_axis_tkeep          => apb_s_tkeep,
      s_axis_tvalid         => apb_s_tvalid,
      s_axis_tready         => apb_s_tready,
      s_axis_tlast          => apb_s_tlast,
      s_axis_tid            => "0",
      s_axis_tdest          => "0",
      s_axis_tuser          => apb_s_tuser,
      m_axis_tdata          => apb_m_tdata,
      m_axis_tkeep          => apb_m_tkeep,
      m_axis_tvalid         => apb_m_tvalid,
      m_axis_tready         => apb_m_tready,
      m_axis_tlast          => apb_m_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tuser          => apb_m_tuser,
      m_axis_tag_tdata      => apb_m_tag_tdata,
      m_axis_tag_tvalid     => apb_m_tag_tvalid,
      m_axis_tag_tready     => apb_m_tag_tready,
      m_axis_tag_tlast      => apb_m_tag_tlast,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open,
      m_axis_tag_tuser      => apb_m_tag_tuser
    );

  --! DUT 2: Wishbone B4 + AXI4-Stream AES-GCM top-level wrapper.
  u_dut_wb : entity work.aes_gcm_wb_top(rtl)
    generic map (
      G_ENABLE_AES192    => true,
      G_PIPELINED        => false,
      G_AXIS_DATA_W      => 128,
      G_AXIS_BIG_ENDIAN  => false,
      G_GHASH_RADIX      => 16,
      G_VERIFY_TAG       => true,
      G_ID_EN            => false,
      G_ID_W             => 1,
      G_DEST_EN          => false,
      G_DEST_W           => 1,
      G_IN_REG_TYPE      => 2,
      G_OUT_REG_TYPE     => 2,
      G_IV_FIFO_DEPTH    => 0,
      G_COMPACT_SBOX     => false,
      G_ENABLE_ZEROIZE   => false,
      G_ENABLE_TAG_TRUNC => false,
      G_ENABLE_ARB_IV    => false,
      G_WB_ADDR_W        => C_ADDR_W
    )
    port map (
      aclk                  => clk,
      aresetn               => aresetn,
      irq_o                 => wb_irq_o,
      wb_cyc_i              => wb_cyc_i,
      wb_stb_i              => wb_stb_i,
      wb_we_i               => wb_we_i,
      wb_adr_i              => wb_adr_i,
      wb_dat_i              => wb_dat_i,
      wb_sel_i              => wb_sel_i,
      wb_stall_o            => wb_stall_o,
      wb_ack_o              => wb_ack_o,
      wb_err_o              => wb_err_o,
      wb_dat_o              => wb_dat_o,
      s_axis_iv_tdata       => wb_s_iv_tdata,
      s_axis_iv_tuser       => wb_s_iv_tuser,
      s_axis_iv_tvalid      => wb_s_iv_tvalid,
      s_axis_iv_tready      => wb_s_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => "0",
      s_axis_exp_tag_tdata  => wb_s_exp_tag_tdata,
      s_axis_exp_tag_tvalid => wb_s_exp_tag_tvalid,
      s_axis_exp_tag_tready => wb_s_exp_tag_tready,
      s_axis_tdata          => wb_s_tdata,
      s_axis_tkeep          => wb_s_tkeep,
      s_axis_tvalid         => wb_s_tvalid,
      s_axis_tready         => wb_s_tready,
      s_axis_tlast          => wb_s_tlast,
      s_axis_tid            => "0",
      s_axis_tdest          => "0",
      s_axis_tuser          => wb_s_tuser,
      m_axis_tdata          => wb_m_tdata,
      m_axis_tkeep          => wb_m_tkeep,
      m_axis_tvalid         => wb_m_tvalid,
      m_axis_tready         => wb_m_tready,
      m_axis_tlast          => wb_m_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tuser          => wb_m_tuser,
      m_axis_tag_tdata      => wb_m_tag_tdata,
      m_axis_tag_tvalid     => wb_m_tag_tvalid,
      m_axis_tag_tready     => wb_m_tag_tready,
      m_axis_tag_tlast      => wb_m_tag_tlast,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open,
      m_axis_tag_tuser      => wb_m_tag_tuser
    );

  --! Main VUnit test runner process.
  p_main : process is
    procedure check_masked_beat (
      constant got_data : in    std_logic_vector(127 downto 0);
      constant got_keep : in    std_logic_vector(15 downto 0);
      constant exp_data : in    std_logic_vector(127 downto 0);
      constant exp_keep : in    std_logic_vector(15 downto 0);
      constant label_s  : in    string
    ) is
    begin
      check_equal(got_keep, exp_keep, label_s & " TKEEP mismatch");
      for i in 0 to 15 loop
        if (exp_keep(i) = '1') then
          check_equal(
                      got_data(8 * i + 7 downto 8 * i),
                      exp_data(8 * i + 7 downto 8 * i),
                      label_s & " byte " & integer'image(i) & " mismatch"
                    );
        end if;
      end loop;
    end procedure check_masked_beat;

    procedure apb_write (
      constant addr : in    std_logic_vector(C_ADDR_W - 1 downto 0);
      constant data : in    std_logic_vector(31 downto 0);
      constant strb : in    std_logic_vector(3 downto 0) := "1111"
    ) is
      variable v_timeout : natural := 0;
    begin
      wait until rising_edge(clk);
      apb_psel    <= '1';
      apb_penable <= '0';
      apb_pwrite  <= '1';
      apb_paddr   <= addr;
      apb_pwdata  <= data;
      apb_pstrb   <= strb;
      apb_pprot   <= "000";

      wait until rising_edge(clk);
      apb_penable <= '1';

      loop
        wait until rising_edge(clk);
        exit when (apb_pready = '1') or (v_timeout >= 100);
        v_timeout := v_timeout + 1;
      end loop;

      check_equal(apb_pready, '1', "APB4 write timed out waiting for pready");
      check_equal(apb_pslverr, '0', "APB4 write returned unexpected pslverr");
      apb_psel    <= '0';
      apb_penable <= '0';
      apb_pwrite  <= '0';
    end procedure apb_write;

    procedure apb_read (
      constant addr : in    std_logic_vector(C_ADDR_W - 1 downto 0);
      variable data : out   std_logic_vector(31 downto 0)
    ) is
      variable v_timeout : natural := 0;
    begin
      wait until rising_edge(clk);
      apb_psel    <= '1';
      apb_penable <= '0';
      apb_pwrite  <= '0';
      apb_paddr   <= addr;
      apb_pwdata  <= (others => '0');
      apb_pstrb   <= "0000";
      apb_pprot   <= "000";

      wait until rising_edge(clk);
      apb_penable <= '1';

      loop
        wait until rising_edge(clk);
        exit when (apb_pready = '1') or (v_timeout >= 100);
        v_timeout := v_timeout + 1;
      end loop;

      check_equal(apb_pready, '1', "APB4 read timed out waiting for pready");
      check_equal(apb_pslverr, '0', "APB4 read returned unexpected pslverr");
      data        := apb_prdata;
      apb_psel    <= '0';
      apb_penable <= '0';
    end procedure apb_read;

    procedure wb_write (
      constant addr : in    std_logic_vector(C_ADDR_W - 1 downto 0);
      constant data : in    std_logic_vector(31 downto 0);
      constant sel  : in    std_logic_vector(3 downto 0) := "1111"
    ) is
      variable v_timeout : natural := 0;
    begin
      wait until rising_edge(clk);
      wb_cyc_i <= '1';
      wb_stb_i <= '1';
      wb_we_i  <= '1';
      wb_adr_i <= addr;
      wb_dat_i <= data;
      wb_sel_i <= sel;

      loop
        wait until rising_edge(clk);
        exit when (wb_ack_o = '1') or (wb_err_o = '1') or (v_timeout >= 100);
        v_timeout := v_timeout + 1;
      end loop;

      check_equal(wb_ack_o, '1', "Wishbone B4 write timed out waiting for wb_ack_o");
      check_equal(wb_err_o, '0', "Wishbone B4 write returned unexpected wb_err_o");
      wb_cyc_i <= '0';
      wb_stb_i <= '0';
      wb_we_i  <= '0';
    end procedure wb_write;

    procedure wb_read (
      constant addr : in    std_logic_vector(C_ADDR_W - 1 downto 0);
      variable data : out   std_logic_vector(31 downto 0)
    ) is
      variable v_timeout : natural := 0;
    begin
      wait until rising_edge(clk);
      wb_cyc_i <= '1';
      wb_stb_i <= '1';
      wb_we_i  <= '0';
      wb_adr_i <= addr;
      wb_dat_i <= (others => '0');
      wb_sel_i <= "1111";

      loop
        wait until rising_edge(clk);
        exit when (wb_ack_o = '1') or (wb_err_o = '1') or (v_timeout >= 100);
        v_timeout := v_timeout + 1;
      end loop;

      check_equal(wb_ack_o, '1', "Wishbone B4 read timed out waiting for wb_ack_o");
      check_equal(wb_err_o, '0', "Wishbone B4 read returned unexpected wb_err_o");
      data     := wb_dat_o;
      wb_cyc_i <= '0';
      wb_stb_i <= '0';
    end procedure wb_read;

    procedure run_tc4_stream (
      constant is_decrypt : in    std_logic;
      constant exp_tag    : in    std_logic_vector(127 downto 0);
      signal s_iv_data    : out   std_logic_vector(95 downto 0);
      signal s_iv_user    : out   std_logic_vector(0 downto 0);
      signal s_iv_valid   : out   std_logic;
      signal s_iv_ready   : in    std_logic;
      signal s_exp_data   : out   std_logic_vector(127 downto 0);
      signal s_exp_valid  : out   std_logic;
      signal s_exp_ready  : in    std_logic;
      signal s_data       : out   std_logic_vector(127 downto 0);
      signal s_keep       : out   std_logic_vector(15 downto 0);
      signal s_valid      : out   std_logic;
      signal s_ready      : in    std_logic;
      signal s_last       : out   std_logic;
      signal s_user       : out   std_logic_vector(0 downto 0);
      signal m_data       : in    std_logic_vector(127 downto 0);
      signal m_keep       : in    std_logic_vector(15 downto 0);
      signal m_valid      : in    std_logic;
      signal m_ready      : out   std_logic;
      signal m_last       : in    std_logic;
      signal m_user       : in    std_logic_vector(0 downto 0);
      signal m_tag_data   : in    std_logic_vector(127 downto 0);
      signal m_tag_valid  : in    std_logic;
      signal m_tag_ready  : out   std_logic;
      signal m_tag_last   : in    std_logic;
      signal m_tag_user   : in    std_logic_vector(0 downto 0);
      variable tag_out    : out   std_logic_vector(127 downto 0);
      variable tag_match  : out   std_logic
    ) is
      variable v_aad_beats    : t_axis_beat_arr(0 to C_NUM_AAD_BEATS - 1);
      variable v_tx_beats     : t_axis_beat_arr(0 to C_NUM_TX_BEATS - 1);
      variable v_exp_pay      : t_axis_beat_arr(0 to C_NUM_PAY_BEATS - 1);
      variable v_iv_sent      : boolean := false;
      variable v_exp_sent     : boolean := false;
      variable v_tx_done      : boolean := false;
      variable v_rx_last_seen : boolean := false;
      variable v_tag_seen     : boolean := false;
      variable v_tx_idx       : natural := 0;
      variable v_rx_aad_idx   : natural := 0;
      variable v_rx_pay_idx   : natural := 0;
      variable v_timeout      : natural := 0;
    begin
      -- Build 20-byte AAD beats (little-endian AXI4-Stream byte lanes)
      v_aad_beats(0) := (data => be_to_le_128(C_TC4_AAD_0), keep => x"ffff", is_aad => '1', last => '0');
      v_aad_beats(1) := (data => be_to_le_128(C_TC4_AAD_1), keep => x"000f", is_aad => '1', last => '0');

      v_tx_beats(0) := v_aad_beats(0);
      v_tx_beats(1) := v_aad_beats(1);

      if (is_decrypt = '0') then
        v_tx_beats(2) := (data => be_to_le_128(C_TC4_PT_0), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(3) := (data => be_to_le_128(C_TC4_PT_1), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(4) := (data => be_to_le_128(C_TC4_PT_2), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(5) := (data => be_to_le_128(C_TC4_PT_3), keep => x"0fff", is_aad => '0', last => '1');
        v_exp_pay(0)  := (data => be_to_le_128(C_TC4_CT_0), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(1)  := (data => be_to_le_128(C_TC4_CT_1), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(2)  := (data => be_to_le_128(C_TC4_CT_2), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(3)  := (data => be_to_le_128(C_TC4_CT_3), keep => x"0fff", is_aad => '0', last => '1');
      else
        v_tx_beats(2) := (data => be_to_le_128(C_TC4_CT_0), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(3) := (data => be_to_le_128(C_TC4_CT_1), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(4) := (data => be_to_le_128(C_TC4_CT_2), keep => x"ffff", is_aad => '0', last => '0');
        v_tx_beats(5) := (data => be_to_le_128(C_TC4_CT_3), keep => x"0fff", is_aad => '0', last => '1');
        v_exp_pay(0)  := (data => be_to_le_128(C_TC4_PT_0), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(1)  := (data => be_to_le_128(C_TC4_PT_1), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(2)  := (data => be_to_le_128(C_TC4_PT_2), keep => x"ffff", is_aad => '0', last => '0');
        v_exp_pay(3)  := (data => be_to_le_128(C_TC4_PT_3), keep => x"0fff", is_aad => '0', last => '1');
      end if;

      v_exp_sent := (is_decrypt = '0');

      wait until rising_edge(clk);
      s_iv_data  <= C_TC4_IV;
      s_iv_user  <= (0 => is_decrypt);
      s_iv_valid <= '1';

      if (is_decrypt = '1') then
        s_exp_data  <= exp_tag;
        s_exp_valid <= '1';
      else
        s_exp_data  <= (others => '0');
        s_exp_valid <= '0';
      end if;

      s_data      <= v_tx_beats(0).data;
      s_keep      <= v_tx_beats(0).keep;
      s_user      <= (0 => v_tx_beats(0).is_aad);
      s_last      <= v_tx_beats(0).last;
      s_valid     <= '1';
      m_ready     <= '1';
      m_tag_ready <= '1';

      while (not (v_iv_sent and v_exp_sent and v_tx_done and v_rx_last_seen and v_tag_seen)) and
            (v_timeout < 5000) loop
        wait until rising_edge(clk);
        v_timeout := v_timeout + 1;

        if ((not v_iv_sent) and (s_iv_ready = '1')) then
          v_iv_sent  := true;
          s_iv_valid <= '0';
        end if;

        if ((not v_exp_sent) and (s_exp_ready = '1')) then
          v_exp_sent  := true;
          s_exp_valid <= '0';
        end if;

        if ((not v_tx_done) and (s_ready = '1')) then
          if (v_tx_idx = C_NUM_TX_BEATS - 1) then
            v_tx_done := true;
            s_valid   <= '0';
            s_last    <= '0';
          else
            v_tx_idx := v_tx_idx + 1;
            s_data   <= v_tx_beats(v_tx_idx).data;
            s_keep   <= v_tx_beats(v_tx_idx).keep;
            s_user   <= (0 => v_tx_beats(v_tx_idx).is_aad);
            s_last   <= v_tx_beats(v_tx_idx).last;
          end if;
        end if;

        if (m_valid = '1') then
          if (m_user(0) = '1') then
            check(v_rx_aad_idx < C_NUM_AAD_BEATS, "Unexpected extra AAD beat on m_axis");
            check_masked_beat(
                              m_data, m_keep, v_aad_beats(v_rx_aad_idx).data, v_aad_beats(v_rx_aad_idx).keep, "AAD"
                            );
            v_rx_aad_idx := v_rx_aad_idx + 1;
          else
            check(v_rx_pay_idx < C_NUM_PAY_BEATS, "Unexpected extra payload beat on m_axis");
            check_masked_beat(
                              m_data, m_keep, v_exp_pay(v_rx_pay_idx).data, v_exp_pay(v_rx_pay_idx).keep, "Payload"
                            );
            v_rx_pay_idx := v_rx_pay_idx + 1;
          end if;
          if (m_last = '1') then
            v_rx_last_seen := true;
          end if;
        end if;

        if (m_tag_valid = '1') then
          check_equal(m_tag_last, '1', "m_axis_tag_tlast must be high");
          tag_out    := m_tag_data;
          tag_match  := m_tag_user(0);
          v_tag_seen := true;
        end if;
      end loop;

      s_iv_valid  <= '0';
      s_exp_valid <= '0';
      s_valid     <= '0';
      s_last      <= '0';
      m_ready     <= '0';
      m_tag_ready <= '0';

      check(v_iv_sent, "IV handshake timed out");
      check(v_exp_sent, "Expected tag handshake timed out");
      check(v_tx_done, "Data TX timed out");
      check(v_rx_last_seen, "Data RX TLAST timed out");
      check_equal(v_rx_pay_idx, C_NUM_PAY_BEATS, "Payload beat count mismatch");
      check(v_tag_seen, "Tag RX timed out");
    end procedure run_tc4_stream;

    variable v_rdata     : std_logic_vector(31 downto 0);
    variable v_tag       : std_logic_vector(127 downto 0);
    variable v_tag_match : std_logic;
    variable v_poll      : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      -- Reset both DUTs cleanly before every test case
      aresetn              <= '0';
      apb_psel             <= '0';
      apb_penable          <= '0';
      apb_pwrite           <= '0';
      apb_s_iv_tvalid      <= '0';
      apb_s_exp_tag_tvalid <= '0';
      apb_s_tvalid         <= '0';
      apb_m_tready         <= '0';
      apb_m_tag_tready     <= '0';
      wb_cyc_i             <= '0';
      wb_stb_i             <= '0';
      wb_we_i              <= '0';
      wb_s_iv_tvalid       <= '0';
      wb_s_exp_tag_tvalid  <= '0';
      wb_s_tvalid          <= '0';
      wb_m_tready          <= '0';
      wb_m_tag_tready      <= '0';
      wait for 5 * C_CLK_PERIOD;
      wait until rising_edge(clk);
      aresetn              <= '1';
      wait until rising_edge(clk);
      wait until rising_edge(clk);

      if (run("test_apb4_version_caps_wstrb_and_nist_tc4")) then
        -- 1. Verify VERSION and CAPS over APB4
        apb_read(C_REG_VERSION, v_rdata);
        check_equal(v_rdata, C_EXPECTED_VERSION, "APB4 VERSION register mismatch");

        apb_read(C_REG_CAPS, v_rdata);
        check(v_rdata /= x"00000000", "APB4 CAPS register must be non-zero");
        check_equal(v_rdata(0), '0', "APB4 CAPS.PIPELINED expected 0");
        check_equal(v_rdata(1), '1', "APB4 CAPS.AES192_EN expected 1");
        check_equal(v_rdata(2), '1', "APB4 CAPS.VERIFY_TAG_EN expected 1");

        -- 2. Verify PSTRB byte-masking on IV[0] (0x40)
        apb_write(C_REG_IV_0, x"11223344", "1111");
        apb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"11223344"), "APB4 full write to IV[0] failed");

        apb_write(C_REG_IV_0, x"aabbccdd", "0101");
        apb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"11bb33dd"), "APB4 PSTRB=0101 mask on IV[0] failed");

        apb_write(C_REG_IV_0, x"55667788", "1010");
        apb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"55bb77dd"), "APB4 PSTRB=1010 mask on IV[0] failed");

        apb_write(C_REG_IV_0, x"00000000", "1111");

        -- 3. Load NIST TC4 AES-128 key via APB4
        apb_write(C_REG_CTRL, x"00000000", "1111");
        apb_write(C_REG_KEY_0, C_TC4_KEY_0, "1111");
        apb_write(C_REG_KEY_1, C_TC4_KEY_1, "1111");
        apb_write(C_REG_KEY_2, C_TC4_KEY_2, "1111");
        apb_write(C_REG_KEY_3, C_TC4_KEY_3, "1111");
        apb_write(C_REG_CMD, x"00000001", "1111");

        v_poll := 0;
        loop
          apb_read(C_REG_STATUS, v_rdata);
          exit when ((v_rdata(0) = '1') and (v_rdata(1) = '1')) or (v_poll >= 100);
          v_poll := v_poll + 1;
        end loop;
        check_equal(v_rdata(0), '1', "APB4 STATUS.KEY_READY timed out");
        check_equal(v_rdata(1), '1', "APB4 STATUS.KEY_EXPANDED timed out");
        check_equal(v_rdata(2), '0', "APB4 STATUS.KEY_ERROR must be 0");

        -- 4. Run NIST TC4 encrypt (20B AAD + 60B PT) and verify CT + TAG
        run_tc4_stream(
          is_decrypt  => '0',
          exp_tag     => (others => '0'),
          s_iv_data   => apb_s_iv_tdata,
          s_iv_user   => apb_s_iv_tuser,
          s_iv_valid  => apb_s_iv_tvalid,
          s_iv_ready  => apb_s_iv_tready,
          s_exp_data  => apb_s_exp_tag_tdata,
          s_exp_valid => apb_s_exp_tag_tvalid,
          s_exp_ready => apb_s_exp_tag_tready,
          s_data      => apb_s_tdata,
          s_keep      => apb_s_tkeep,
          s_valid     => apb_s_tvalid,
          s_ready     => apb_s_tready,
          s_last      => apb_s_tlast,
          s_user      => apb_s_tuser,
          m_data      => apb_m_tdata,
          m_keep      => apb_m_tkeep,
          m_valid     => apb_m_tvalid,
          m_ready     => apb_m_tready,
          m_last      => apb_m_tlast,
          m_user      => apb_m_tuser,
          m_tag_data  => apb_m_tag_tdata,
          m_tag_valid => apb_m_tag_tvalid,
          m_tag_ready => apb_m_tag_tready,
          m_tag_last  => apb_m_tag_tlast,
          m_tag_user  => apb_m_tag_tuser,
          tag_out     => v_tag,
          tag_match   => v_tag_match
        );
        check_equal(v_tag, C_TC4_TAG, "APB4 NIST TC4 encrypt tag mismatch");

        -- 5. Run NIST TC4 decrypt with valid expected tag and verify PT + tag match
        run_tc4_stream(
                       is_decrypt  => '1',
                       exp_tag     => C_TC4_TAG,
                       s_iv_data   => apb_s_iv_tdata,
                       s_iv_user   => apb_s_iv_tuser,
                       s_iv_valid  => apb_s_iv_tvalid,
                       s_iv_ready  => apb_s_iv_tready,
                       s_exp_data  => apb_s_exp_tag_tdata,
                       s_exp_valid => apb_s_exp_tag_tvalid,
                       s_exp_ready => apb_s_exp_tag_tready,
                       s_data      => apb_s_tdata,
                       s_keep      => apb_s_tkeep,
                       s_valid     => apb_s_tvalid,
                       s_ready     => apb_s_tready,
                       s_last      => apb_s_tlast,
                       s_user      => apb_s_tuser,
                       m_data      => apb_m_tdata,
                       m_keep      => apb_m_tkeep,
                       m_valid     => apb_m_tvalid,
                       m_ready     => apb_m_tready,
                       m_last      => apb_m_tlast,
                       m_user      => apb_m_tuser,
                       m_tag_data  => apb_m_tag_tdata,
                       m_tag_valid => apb_m_tag_tvalid,
                       m_tag_ready => apb_m_tag_tready,
                       m_tag_last  => apb_m_tag_tlast,
                       m_tag_user  => apb_m_tag_tuser,
                       tag_out     => v_tag,
                       tag_match   => v_tag_match
                     );
        check_equal(v_tag, C_TC4_TAG, "APB4 NIST TC4 decrypt tag mismatch");
        check_equal(v_tag_match, '1', "APB4 decrypt valid tag must set m_axis_tag_tuser(0) = '1'");

        apb_read(C_REG_PKT_COUNT, v_rdata);
        check_equal(to_integer(unsigned(v_rdata)), 2, "APB4 PKT_COUNT expected 2");

      elsif (run("test_wb_version_caps_sel_and_nist_tc4")) then
        -- 1. Verify VERSION and CAPS over Wishbone B4
        wb_read(C_REG_VERSION, v_rdata);
        check_equal(v_rdata, C_EXPECTED_VERSION, "Wishbone VERSION register mismatch");

        wb_read(C_REG_CAPS, v_rdata);
        check(v_rdata /= x"00000000", "Wishbone CAPS register must be non-zero");
        check_equal(v_rdata(0), '0', "Wishbone CAPS.PIPELINED expected 0");
        check_equal(v_rdata(1), '1', "Wishbone CAPS.AES192_EN expected 1");
        check_equal(v_rdata(2), '1', "Wishbone CAPS.VERIFY_TAG_EN expected 1");

        -- 2. Verify wb_sel_i byte-masking on IV[0] (0x40)
        wb_write(C_REG_IV_0, x"12345678", "1111");
        wb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"12345678"), "Wishbone full write to IV[0] failed");

        wb_write(C_REG_IV_0, x"deadbeef", "1001");
        wb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"de3456ef"), "Wishbone wb_sel_i=1001 mask on IV[0] failed");

        wb_write(C_REG_IV_0, x"cafebabe", "0110");
        wb_read(C_REG_IV_0, v_rdata);
        check_equal(v_rdata, std_logic_vector'(x"defebaef"), "Wishbone wb_sel_i=0110 mask on IV[0] failed");

        wb_write(C_REG_IV_0, x"00000000", "1111");

        -- 3. Load NIST TC4 AES-128 key via Wishbone B4
        wb_write(C_REG_CTRL, x"00000000", "1111");
        wb_write(C_REG_KEY_0, C_TC4_KEY_0, "1111");
        wb_write(C_REG_KEY_1, C_TC4_KEY_1, "1111");
        wb_write(C_REG_KEY_2, C_TC4_KEY_2, "1111");
        wb_write(C_REG_KEY_3, C_TC4_KEY_3, "1111");
        wb_write(C_REG_CMD, x"00000001", "1111");

        v_poll := 0;
        loop
          wb_read(C_REG_STATUS, v_rdata);
          exit when ((v_rdata(0) = '1') and (v_rdata(1) = '1')) or (v_poll >= 100);
          v_poll := v_poll + 1;
        end loop;
        check_equal(v_rdata(0), '1', "Wishbone STATUS.KEY_READY timed out");
        check_equal(v_rdata(1), '1', "Wishbone STATUS.KEY_EXPANDED timed out");
        check_equal(v_rdata(2), '0', "Wishbone STATUS.KEY_ERROR must be 0");

        -- Clear sticky IRQ flags and enable TAG_MISMATCH interrupt (bit 3)
        wb_write(C_REG_IRQ_STATUS, x"0000000f", "1111");
        wb_write(C_REG_IRQ_ENABLE, x"00000008", "1111");
        check_equal(wb_irq_o, '0', "Wishbone irq_o must be low before tag mismatch");

        -- 4. Run NIST TC4 encrypt (20B AAD + 60B PT) and verify CT + TAG
        run_tc4_stream(
          is_decrypt  => '0',
          exp_tag     => (others => '0'),
          s_iv_data   => wb_s_iv_tdata,
          s_iv_user   => wb_s_iv_tuser,
          s_iv_valid  => wb_s_iv_tvalid,
          s_iv_ready  => wb_s_iv_tready,
          s_exp_data  => wb_s_exp_tag_tdata,
          s_exp_valid => wb_s_exp_tag_tvalid,
          s_exp_ready => wb_s_exp_tag_tready,
          s_data      => wb_s_tdata,
          s_keep      => wb_s_tkeep,
          s_valid     => wb_s_tvalid,
          s_ready     => wb_s_tready,
          s_last      => wb_s_tlast,
          s_user      => wb_s_tuser,
          m_data      => wb_m_tdata,
          m_keep      => wb_m_tkeep,
          m_valid     => wb_m_tvalid,
          m_ready     => wb_m_tready,
          m_last      => wb_m_tlast,
          m_user      => wb_m_tuser,
          m_tag_data  => wb_m_tag_tdata,
          m_tag_valid => wb_m_tag_tvalid,
          m_tag_ready => wb_m_tag_tready,
          m_tag_last  => wb_m_tag_tlast,
          m_tag_user  => wb_m_tag_tuser,
          tag_out     => v_tag,
          tag_match   => v_tag_match
        );
        check_equal(v_tag, C_TC4_TAG, "Wishbone NIST TC4 encrypt tag mismatch");

        -- 5. Run NIST TC4 decrypt with tampered expected tag and verify mismatch + IRQ
        run_tc4_stream(
                       is_decrypt  => '1',
                       exp_tag     => C_TC4_BAD_TAG,
                       s_iv_data   => wb_s_iv_tdata,
                       s_iv_user   => wb_s_iv_tuser,
                       s_iv_valid  => wb_s_iv_tvalid,
                       s_iv_ready  => wb_s_iv_tready,
                       s_exp_data  => wb_s_exp_tag_tdata,
                       s_exp_valid => wb_s_exp_tag_tvalid,
                       s_exp_ready => wb_s_exp_tag_tready,
                       s_data      => wb_s_tdata,
                       s_keep      => wb_s_tkeep,
                       s_valid     => wb_s_tvalid,
                       s_ready     => wb_s_tready,
                       s_last      => wb_s_tlast,
                       s_user      => wb_s_tuser,
                       m_data      => wb_m_tdata,
                       m_keep      => wb_m_tkeep,
                       m_valid     => wb_m_tvalid,
                       m_ready     => wb_m_tready,
                       m_last      => wb_m_tlast,
                       m_user      => wb_m_tuser,
                       m_tag_data  => wb_m_tag_tdata,
                       m_tag_valid => wb_m_tag_tvalid,
                       m_tag_ready => wb_m_tag_tready,
                       m_tag_last  => wb_m_tag_tlast,
                       m_tag_user  => wb_m_tag_tuser,
                       tag_out     => v_tag,
                       tag_match   => v_tag_match
                     );
        check_equal(v_tag, C_TC4_TAG, "Wishbone NIST TC4 decrypt computed tag mismatch");
        check_equal(v_tag_match, '0', "Wishbone tampered tag must set m_axis_tag_tuser(0) = '0'");

        wb_read(C_REG_IRQ_STATUS, v_rdata);
        check_equal(v_rdata(3), '1', "Wishbone IRQ_STATUS.TAG_MISMATCH must be '1'");
        check_equal(wb_irq_o, '1', "Wishbone irq_o must assert on enabled TAG_MISMATCH");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

end architecture tb;
