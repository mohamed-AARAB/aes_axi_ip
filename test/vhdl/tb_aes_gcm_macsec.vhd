--! @file tb_aes_gcm_macsec.vhd
--! @brief VUnit verification testbench for IEEE 802.1AE MACsec 10GbE framer.
--! @details Verifies aes_gcm_macsec_tx, aes_gcm_macsec_rx, and full-duplex
--!          aes_gcm_macsec_top against independently computed IEEE 802.1AE
--!          Annex C.2.1 GCM-AES-128 vectors, integrity-only GMAC mode, 8-byte
--!          implicit-SCI SecTAG, AES-256 unaligned frame lengths with AXI4-Stream
--!          backpressure, EAPOL/unprotected bypass and drop, tamper detection
--!          without replay window advancement, sliding anti-replay window, and
--!          simultaneous full-duplex TX/RX operation.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

--! @brief VUnit testbench for full-duplex IEEE 802.1AE MACsec top wrapper.
entity tb_aes_gcm_macsec is
  generic (
    RUNNER_CFG : string
  );
end entity tb_aes_gcm_macsec;

architecture tb of tb_aes_gcm_macsec is

  constant C_CLK_PERIOD : time    := 6.4 ns; -- 156.25 MHz (10GbE XGMII)
  constant C_MAX_FRAME  : natural := 256;

  type t_byte_arr is array(natural range <>) of std_logic_vector(7 downto 0);

  --! Convert a single hexadecimal character to a 4-bit nibble.
  function hex_char_to_nibble (
    c : character
  ) return std_logic_vector is
  begin
    case c is
      when '0' =>
        return "0000";
      when '1' =>
        return "0001";
      when '2' =>
        return "0010";
      when '3' =>
        return "0011";
      when '4' =>
        return "0100";
      when '5' =>
        return "0101";
      when '6' =>
        return "0110";
      when '7' =>
        return "0111";
      when '8' =>
        return "1000";
      when '9' =>
        return "1001";
      when 'a' | 'A' =>
        return "1010";
      when 'b' | 'B' =>
        return "1011";
      when 'c' | 'C' =>
        return "1100";
      when 'd' | 'D' =>
        return "1101";
      when 'e' | 'E' =>
        return "1110";
      when 'f' | 'F' =>
        return "1111";
      when others =>
        report "Invalid hex character"
          severity failure;
        return "0000";
    end case;
  end function hex_char_to_nibble;

  --! Convert an even-length hexadecimal string into a 0-indexed byte array.
  function hex_to_bytes (
    s : string
  ) return t_byte_arr is
    constant C_LEN : natural := s'length / 2;
    variable v_res : t_byte_arr(0 to C_LEN - 1);
  begin
    for i in 0 to C_LEN - 1 loop
      v_res(i) := hex_char_to_nibble(s(s'left + 2 * i)) &
                  hex_char_to_nibble(s(s'left + 2 * i + 1));
    end loop;
    return v_res;
  end function hex_to_bytes;

  --! Build an Ethernet frame of arbitrary length >= 14 bytes with deterministic payload.
  function make_eth_frame (
    total_len : natural;
    ethertype : std_logic_vector(15 downto 0);
    seed      : natural
  ) return t_byte_arr is
    variable v_res : t_byte_arr(0 to total_len - 1);
  begin
    -- DA = d6:09:b1:f0:56:63, SA = 7a:0d:46:df:99:8d
    v_res(0)  := x"d6";
    v_res(1)  := x"09";
    v_res(2)  := x"b1";
    v_res(3)  := x"f0";
    v_res(4)  := x"56";
    v_res(5)  := x"63";
    v_res(6)  := x"7a";
    v_res(7)  := x"0d";
    v_res(8)  := x"46";
    v_res(9)  := x"df";
    v_res(10) := x"99";
    v_res(11) := x"8d";
    v_res(12) := ethertype(15 downto 8);
    v_res(13) := ethertype(7 downto 0);
    for i in 14 to total_len - 1 loop
      v_res(i) := std_logic_vector(to_unsigned((i + seed * 17) mod 256, 8));
    end loop;
    return v_res;
  end function make_eth_frame;

  --! Count asserted bits in an 8-bit TKEEP vector.
  function popcount8 (
    keep : std_logic_vector(7 downto 0)
  ) return natural is
    variable v_cnt : natural := 0;
  begin
    for i in 0 to 7 loop
      if (keep(i) = '1') then
        v_cnt := v_cnt + 1;
      end if;
    end loop;
    return v_cnt;
  end function popcount8;

  -- Clock & Reset
  signal aclk      : std_logic := '0';
  signal aresetn   : std_logic := '0';
  signal zeroize_i : std_logic := '0';

  -- TX Key & SA
  signal tx_key_i          : std_logic_vector(255 downto 0) := (others => '0');
  signal tx_key_size_i     : std_logic_vector(1 downto 0)   := "00";
  signal tx_key_valid_i    : std_logic                      := '0';
  signal tx_key_ready_o    : std_logic;
  signal tx_key_expanded_o : std_logic;
  signal tx_key_error_o    : std_logic;
  signal tx_sci_i          : std_logic_vector(63 downto 0)  := (others => '0');
  signal tx_pn_init_i      : std_logic_vector(31 downto 0)  := x"00000001";
  signal tx_pn_load_i      : std_logic                      := '0';
  signal tx_pn_curr_o      : std_logic_vector(31 downto 0);
  signal tx_pn_exhausted_o : std_logic;
  signal tx_an_i           : std_logic_vector(1 downto 0)   := "00";
  signal tx_tci_sc_i       : std_logic                      := '1';
  signal tx_tci_e_i        : std_logic                      := '1';
  signal tx_tci_es_i       : std_logic                      := '0';
  signal tx_tci_scb_i      : std_logic                      := '0';
  signal tx_bypass_eapol_i : std_logic                      := '0';
  signal tx_short_len_i    : std_logic_vector(5 downto 0)   := (others => '0');

  -- TX AXI4-Stream
  signal s_axis_tx_tdata  : std_logic_vector(63 downto 0) := (others => '0');
  signal s_axis_tx_tkeep  : std_logic_vector(7 downto 0)  := (others => '0');
  signal s_axis_tx_tvalid : std_logic                     := '0';
  signal s_axis_tx_tready : std_logic;
  signal s_axis_tx_tlast  : std_logic                     := '0';
  signal m_axis_tx_tdata  : std_logic_vector(63 downto 0);
  signal m_axis_tx_tkeep  : std_logic_vector(7 downto 0);
  signal m_axis_tx_tvalid : std_logic;
  signal m_axis_tx_tready : std_logic                     := '1';
  signal m_axis_tx_tlast  : std_logic;
  signal m_axis_tx_tuser  : std_logic_vector(0 downto 0);
  signal tx_pkt_done_o    : std_logic;
  signal tx_bypass_done_o : std_logic;

  -- RX Key & SA
  signal rx_key_i               : std_logic_vector(255 downto 0) := (others => '0');
  signal rx_key_size_i          : std_logic_vector(1 downto 0)   := "00";
  signal rx_key_valid_i         : std_logic                      := '0';
  signal rx_key_ready_o         : std_logic;
  signal rx_key_expanded_o      : std_logic;
  signal rx_key_error_o         : std_logic;
  signal rx_sci_i               : std_logic_vector(63 downto 0)  := (others => '0');
  signal rx_replay_protect_en_i : std_logic                      := '0';
  signal rx_replay_window_i     : std_logic_vector(31 downto 0)  := (others => '0');
  signal rx_lowest_pn_init_i    : std_logic_vector(31 downto 0)  := x"00000001";
  signal rx_lowest_pn_load_i    : std_logic                      := '0';
  signal rx_next_pn_o           : std_logic_vector(31 downto 0);
  signal rx_drop_unprotected_i  : std_logic                      := '0';

  -- RX AXI4-Stream
  signal s_axis_rx_tdata  : std_logic_vector(63 downto 0) := (others => '0');
  signal s_axis_rx_tkeep  : std_logic_vector(7 downto 0)  := (others => '0');
  signal s_axis_rx_tvalid : std_logic                     := '0';
  signal s_axis_rx_tready : std_logic;
  signal s_axis_rx_tlast  : std_logic                     := '0';
  signal m_axis_rx_tdata  : std_logic_vector(63 downto 0);
  signal m_axis_rx_tkeep  : std_logic_vector(7 downto 0);
  signal m_axis_rx_tvalid : std_logic;
  signal m_axis_rx_tready : std_logic                     := '1';
  signal m_axis_rx_tlast  : std_logic;
  signal m_axis_rx_tuser  : std_logic_vector(0 downto 0);
  signal rx_icv_ok_o      : std_logic;
  signal rx_icv_fail_o    : std_logic;
  signal rx_replay_err_o  : std_logic;
  signal rx_bypass_done_o : std_logic;
  signal rx_pn_o          : std_logic_vector(31 downto 0);
  signal rx_an_o          : std_logic_vector(1 downto 0);
  signal rx_sci_o         : std_logic_vector(63 downto 0);

  -- Pulse monitors (latched per test transaction so brief 1-cycle pulses are never missed)
  signal r_mon_clear      : std_logic := '0';
  signal r_seen_tx_done   : natural   := 0;
  signal r_seen_tx_bypass : natural   := 0;
  signal r_seen_rx_ok     : natural   := 0;
  signal r_seen_rx_fail   : natural   := 0;
  signal r_seen_rx_replay : natural   := 0;
  signal r_seen_rx_bypass : natural   := 0;

  -- Golden IEEE 802.1AE Annex C.2.1 GCM-AES-128 constants
  constant C_KEY128 : std_logic_vector(255 downto 0) :=
                                                        x"071b113b0ca743fe643d804f1f37388e00000000000000000000000000000000";
  constant C_KEY256 : std_logic_vector(255 downto 0) :=
                                                        x"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
  constant C_SCI    : std_logic_vector(63 downto 0)  := x"12153524c0895e81";
  constant C_V1_PN  : std_logic_vector(31 downto 0)  := x"b2c28465";

  constant C_V1_PLAIN  : t_byte_arr := hex_to_bytes(
                                                    "d609b1f056637a0d46df998d" &
                                                    "08000f101112131415161718191a1b1c" &
                                                    "1d1e1f202122232425262728292a2b2c" &
                                                    "2d2e2f303132333435363738393a3b3c"
                                                  );
  constant C_V1_MACSEC : t_byte_arr := hex_to_bytes(
                                                    "d609b1f056637a0d46df998d" &
                                                    "88e52c00b2c2846512153524c0895e81" &
                                                    "01ccfdfbe678c60166775004cd2ad753" &
                                                    "9d5f0a32c0e66b66a74bbf37841f24f2" &
                                                    "54a862861dcc0d50a7df1275e6808c63" &
                                                    "c56ee3a96759876d6c1118134a030fb1"
                                                  );

  constant C_V2_MACSEC : t_byte_arr := hex_to_bytes(
                                                    "d609b1f056637a0d46df998d" &
                                                    "88e520000000000112153524c0895e81" &
                                                    "08000f101112131415161718191a1b1c" &
                                                    "1d1e1f202122232425262728292a2b2c" &
                                                    "2d2e2f303132333435363738393a3b3c" &
                                                    "5198bdac58f92fbd77ec70ba8cfcf68b"
                                                  );

  constant C_V3_PLAIN  : t_byte_arr := hex_to_bytes(
                                                    "d609b1f056637a0d46df998d" &
                                                    "86dd0102030405060708090a0b0c0d0e0f101112131415"
                                                  );
  constant C_V3_MACSEC : t_byte_arr := hex_to_bytes(
                                                    "d609b1f056637a0d46df998d" &
                                                    "88e50d0000000002" &
                                                    "af2be50dfafa0c68dae33803c9084225ebf4be932bbd25" &
                                                    "9bc20082366ce164c634318da4b2a429"
                                                  );

begin

  aclk <= not aclk after C_CLK_PERIOD / 2;

  test_runner_watchdog(runner, 10 ms);

  -- Status pulse counter process
  p_pulse_mon : process (aclk) is
  begin
    if rising_edge(aclk) then
      if (aresetn = '0' or r_mon_clear = '1') then
        r_seen_tx_done   <= 0;
        r_seen_tx_bypass <= 0;
        r_seen_rx_ok     <= 0;
        r_seen_rx_fail   <= 0;
        r_seen_rx_replay <= 0;
        r_seen_rx_bypass <= 0;
      else
        if (tx_pkt_done_o = '1') then
          r_seen_tx_done <= r_seen_tx_done + 1;
        end if;
        if (tx_bypass_done_o = '1') then
          r_seen_tx_bypass <= r_seen_tx_bypass + 1;
        end if;
        if (rx_icv_ok_o = '1') then
          r_seen_rx_ok <= r_seen_rx_ok + 1;
        end if;
        if (rx_icv_fail_o = '1') then
          r_seen_rx_fail <= r_seen_rx_fail + 1;
        end if;
        if (rx_replay_err_o = '1') then
          r_seen_rx_replay <= r_seen_rx_replay + 1;
        end if;
        if (rx_bypass_done_o = '1') then
          r_seen_rx_bypass <= r_seen_rx_bypass + 1;
        end if;
      end if;
    end if;
  end process p_pulse_mon;

  -- DUT instantiation (10GbE wire-speed configuration: pipelined AES + radix-128 GHASH)
  u_dut : entity work.aes_gcm_macsec_top(rtl)
    generic map (
      G_PIPELINED      => true,
      G_GHASH_RADIX    => 128,
      G_ENABLE_AES192  => false,
      G_COMPACT_SBOX   => false,
      G_ENABLE_ZEROIZE => false
    )
    port map (
      aclk                   => aclk,
      aresetn                => aresetn,
      zeroize_i              => zeroize_i,
      tx_key_i               => tx_key_i,
      tx_key_size_i          => tx_key_size_i,
      tx_key_valid_i         => tx_key_valid_i,
      tx_key_ready_o         => tx_key_ready_o,
      tx_key_expanded_o      => tx_key_expanded_o,
      tx_key_error_o         => tx_key_error_o,
      tx_sci_i               => tx_sci_i,
      tx_pn_init_i           => tx_pn_init_i,
      tx_pn_load_i           => tx_pn_load_i,
      tx_pn_curr_o           => tx_pn_curr_o,
      tx_pn_exhausted_o      => tx_pn_exhausted_o,
      tx_an_i                => tx_an_i,
      tx_tci_sc_i            => tx_tci_sc_i,
      tx_tci_e_i             => tx_tci_e_i,
      tx_tci_es_i            => tx_tci_es_i,
      tx_tci_scb_i           => tx_tci_scb_i,
      tx_bypass_eapol_i      => tx_bypass_eapol_i,
      tx_short_len_i         => tx_short_len_i,
      s_axis_tx_tdata        => s_axis_tx_tdata,
      s_axis_tx_tkeep        => s_axis_tx_tkeep,
      s_axis_tx_tvalid       => s_axis_tx_tvalid,
      s_axis_tx_tready       => s_axis_tx_tready,
      s_axis_tx_tlast        => s_axis_tx_tlast,
      m_axis_tx_tdata        => m_axis_tx_tdata,
      m_axis_tx_tkeep        => m_axis_tx_tkeep,
      m_axis_tx_tvalid       => m_axis_tx_tvalid,
      m_axis_tx_tready       => m_axis_tx_tready,
      m_axis_tx_tlast        => m_axis_tx_tlast,
      m_axis_tx_tuser        => m_axis_tx_tuser,
      tx_pkt_done_o          => tx_pkt_done_o,
      tx_bypass_done_o       => tx_bypass_done_o,
      rx_key_i               => rx_key_i,
      rx_key_size_i          => rx_key_size_i,
      rx_key_valid_i         => rx_key_valid_i,
      rx_key_ready_o         => rx_key_ready_o,
      rx_key_expanded_o      => rx_key_expanded_o,
      rx_key_error_o         => rx_key_error_o,
      rx_sci_i               => rx_sci_i,
      rx_replay_protect_en_i => rx_replay_protect_en_i,
      rx_replay_window_i     => rx_replay_window_i,
      rx_lowest_pn_init_i    => rx_lowest_pn_init_i,
      rx_lowest_pn_load_i    => rx_lowest_pn_load_i,
      rx_next_pn_o           => rx_next_pn_o,
      rx_drop_unprotected_i  => rx_drop_unprotected_i,
      s_axis_rx_tdata        => s_axis_rx_tdata,
      s_axis_rx_tkeep        => s_axis_rx_tkeep,
      s_axis_rx_tvalid       => s_axis_rx_tvalid,
      s_axis_rx_tready       => s_axis_rx_tready,
      s_axis_rx_tlast        => s_axis_rx_tlast,
      m_axis_rx_tdata        => m_axis_rx_tdata,
      m_axis_rx_tkeep        => m_axis_rx_tkeep,
      m_axis_rx_tvalid       => m_axis_rx_tvalid,
      m_axis_rx_tready       => m_axis_rx_tready,
      m_axis_rx_tlast        => m_axis_rx_tlast,
      m_axis_rx_tuser        => m_axis_rx_tuser,
      rx_icv_ok_o            => rx_icv_ok_o,
      rx_icv_fail_o          => rx_icv_fail_o,
      rx_replay_err_o        => rx_replay_err_o,
      rx_bypass_done_o       => rx_bypass_done_o,
      rx_pn_o                => rx_pn_o,
      rx_an_o                => rx_an_o,
      rx_sci_o               => rx_sci_o
    );

  p_main : process is

    procedure clear_monitors is
    begin
      r_mon_clear <= '1';
      wait until rising_edge(aclk);
      r_mon_clear <= '0';
      wait until rising_edge(aclk);
    end procedure clear_monitors;

    procedure reset_dut is
    begin
      aresetn                <= '0';
      tx_key_valid_i         <= '0';
      rx_key_valid_i         <= '0';
      tx_pn_load_i           <= '0';
      rx_lowest_pn_load_i    <= '0';
      s_axis_tx_tvalid       <= '0';
      s_axis_tx_tlast        <= '0';
      s_axis_rx_tvalid       <= '0';
      s_axis_rx_tlast        <= '0';
      m_axis_tx_tready       <= '1';
      m_axis_rx_tready       <= '1';
      tx_tci_sc_i            <= '1';
      tx_tci_e_i             <= '1';
      tx_tci_es_i            <= '0';
      tx_tci_scb_i           <= '0';
      tx_an_i                <= "00";
      tx_bypass_eapol_i      <= '0';
      tx_short_len_i         <= (others => '0');
      rx_replay_protect_en_i <= '0';
      rx_replay_window_i     <= (others => '0');
      rx_drop_unprotected_i  <= '0';
      for i in 1 to 6 loop
        wait until rising_edge(aclk);
      end loop;
      aresetn <= '1';
      wait until rising_edge(aclk);
    end procedure reset_dut;

    procedure load_tx_key (
      key_val : std_logic_vector(255 downto 0);
      ksize   : std_logic_vector(1 downto 0)
    ) is
    begin
      while (tx_key_ready_o /= '1') loop
        wait until rising_edge(aclk);
      end loop;
      tx_key_i       <= key_val;
      tx_key_size_i  <= ksize;
      tx_key_valid_i <= '1';
      wait until rising_edge(aclk);
      tx_key_valid_i <= '0';
      wait until rising_edge(aclk);
      while (tx_key_expanded_o /= '1') loop
        wait until rising_edge(aclk);
      end loop;
      check_equal(tx_key_error_o, '0', "TX key load error");
    end procedure load_tx_key;

    procedure load_rx_key (
      key_val : std_logic_vector(255 downto 0);
      ksize   : std_logic_vector(1 downto 0)
    ) is
    begin
      while (rx_key_ready_o /= '1') loop
        wait until rising_edge(aclk);
      end loop;
      rx_key_i       <= key_val;
      rx_key_size_i  <= ksize;
      rx_key_valid_i <= '1';
      wait until rising_edge(aclk);
      rx_key_valid_i <= '0';
      wait until rising_edge(aclk);
      while (rx_key_expanded_o /= '1') loop
        wait until rising_edge(aclk);
      end loop;
      check_equal(rx_key_error_o, '0', "RX key load error");
    end procedure load_rx_key;

    procedure load_tx_pn (
      pn_val : std_logic_vector(31 downto 0)
    ) is
    begin
      tx_pn_init_i <= pn_val;
      tx_pn_load_i <= '1';
      wait until rising_edge(aclk);
      tx_pn_load_i <= '0';
      wait until rising_edge(aclk);
    end procedure load_tx_pn;

    procedure load_rx_pn (
      pn_val : std_logic_vector(31 downto 0)
    ) is
    begin
      rx_lowest_pn_init_i <= pn_val;
      rx_lowest_pn_load_i <= '1';
      wait until rising_edge(aclk);
      rx_lowest_pn_load_i <= '0';
      wait until rising_edge(aclk);
    end procedure load_rx_pn;

    -- Drive TX input while simultaneously capturing TX output with optional stalls
    procedure run_tx_frame (
      constant in_frame  : in  t_byte_arr;
      variable out_buf   : out t_byte_arr(0 to C_MAX_FRAME - 1);
      variable out_len   : out natural;
      variable out_tuser : out std_logic;
      constant stall_en  : in  boolean := false
    ) is
      variable v_tx_idx   : natural := 0;
      variable v_rx_idx   : natural := 0;
      variable v_tx_done  : boolean := false;
      variable v_rx_done  : boolean := false;
      variable v_cyc      : natural := 0;
      variable v_data     : std_logic_vector(63 downto 0);
      variable v_keep     : std_logic_vector(7 downto 0);
      variable v_rem      : natural;
      variable v_n        : natural;
      variable v_in_fire  : boolean;
      variable v_out_fire : boolean;
      variable v_drv_vld  : std_logic;
      variable v_rdy      : std_logic;
    begin
      out_buf   := (others => x"00");
      out_len   := 0;
      out_tuser := '0';

      while (not (v_tx_done and v_rx_done)) loop
        v_cyc := v_cyc + 1;
        check(v_cyc < 2000, "run_tx_frame timeout");

        -- Prepare input beat
        if (not v_tx_done) then
          if (stall_en and (v_cyc mod 5 = 0)) then
            v_drv_vld := '0';
          else
            v_drv_vld := '1';
          end if;
          v_rem  := in_frame'length - v_tx_idx;
          v_data := (others => '0');
          v_keep := (others => '0');
          for b in 0 to 7 loop
            if (b < v_rem) then
              v_data(8 * b + 7 downto 8 * b) := in_frame(in_frame'left + v_tx_idx + b);
              v_keep(b)                      := '1';
            end if;
          end loop;
          s_axis_tx_tdata  <= v_data;
          s_axis_tx_tkeep  <= v_keep;
          s_axis_tx_tvalid <= v_drv_vld;
          if (v_rem <= 8) then
            s_axis_tx_tlast <= '1';
          else
            s_axis_tx_tlast <= '0';
          end if;
        else
          v_drv_vld        := '0';
          s_axis_tx_tvalid <= '0';
          s_axis_tx_tlast  <= '0';
        end if;

        if (stall_en and (v_cyc mod 4 = 0)) then
          v_rdy := '0';
        else
          v_rdy := '1';
        end if;
        m_axis_tx_tready <= v_rdy;

        wait until rising_edge(aclk);

        v_in_fire  := (not v_tx_done) and (v_drv_vld = '1') and (s_axis_tx_tready = '1');
        v_out_fire := (not v_rx_done) and (m_axis_tx_tvalid = '1') and (v_rdy = '1');

        if (v_in_fire) then
          if (in_frame'length - v_tx_idx <= 8) then
            v_tx_idx  := in_frame'length;
            v_tx_done := true;
          else
            v_tx_idx := v_tx_idx + 8;
          end if;
        end if;

        if (v_out_fire) then
          v_n := popcount8(m_axis_tx_tkeep);
          if (m_axis_tx_tlast = '0') then
            check_equal(m_axis_tx_tkeep, std_logic_vector'(x"ff"), "TX non-last beat must be packed");
          end if;
          for b in 0 to 7 loop
            if (b < v_n) then
              out_buf(v_rx_idx) := m_axis_tx_tdata(8 * b + 7 downto 8 * b);
              v_rx_idx          := v_rx_idx + 1;
            end if;
          end loop;
          if (m_axis_tx_tlast = '1') then
            out_tuser := m_axis_tx_tuser(0);
            v_rx_done := true;
          end if;
        end if;
      end loop;

      s_axis_tx_tvalid <= '0';
      s_axis_tx_tlast  <= '0';
      m_axis_tx_tready <= '1';
      out_len          := v_rx_idx;
      wait until rising_edge(aclk);
      wait until rising_edge(aclk);
    end procedure run_tx_frame;

    -- Drive RX input while simultaneously capturing RX output with optional stalls
    procedure run_rx_frame (
      constant in_frame    : in  t_byte_arr;
      variable out_buf     : out t_byte_arr(0 to C_MAX_FRAME - 1);
      variable out_len     : out natural;
      variable out_tuser   : out std_logic;
      constant expect_drop : in  boolean := false;
      constant stall_en    : in  boolean := false
    ) is
      variable v_tx_idx   : natural := 0;
      variable v_rx_idx   : natural := 0;
      variable v_tx_done  : boolean := false;
      variable v_rx_done  : boolean := false;
      variable v_cyc      : natural := 0;
      variable v_drop_cnt : natural := 0;
      variable v_data     : std_logic_vector(63 downto 0);
      variable v_keep     : std_logic_vector(7 downto 0);
      variable v_rem      : natural;
      variable v_n        : natural;
      variable v_in_fire  : boolean;
      variable v_out_fire : boolean;
      variable v_drv_vld  : std_logic;
      variable v_rdy      : std_logic;
    begin
      out_buf   := (others => x"00");
      out_len   := 0;
      out_tuser := '0';

      while (not (v_tx_done and v_rx_done)) loop
        v_cyc := v_cyc + 1;
        check(v_cyc < 2000, "run_rx_frame timeout");

        if (not v_tx_done) then
          if (stall_en and (v_cyc mod 5 = 0)) then
            v_drv_vld := '0';
          else
            v_drv_vld := '1';
          end if;
          v_rem  := in_frame'length - v_tx_idx;
          v_data := (others => '0');
          v_keep := (others => '0');
          for b in 0 to 7 loop
            if (b < v_rem) then
              v_data(8 * b + 7 downto 8 * b) := in_frame(in_frame'left + v_tx_idx + b);
              v_keep(b)                      := '1';
            end if;
          end loop;
          s_axis_rx_tdata  <= v_data;
          s_axis_rx_tkeep  <= v_keep;
          s_axis_rx_tvalid <= v_drv_vld;
          if (v_rem <= 8) then
            s_axis_rx_tlast <= '1';
          else
            s_axis_rx_tlast <= '0';
          end if;
        else
          v_drv_vld        := '0';
          s_axis_rx_tvalid <= '0';
          s_axis_rx_tlast  <= '0';
        end if;

        if (stall_en and (v_cyc mod 3 = 0)) then
          v_rdy := '0';
        else
          v_rdy := '1';
        end if;
        m_axis_rx_tready <= v_rdy;

        wait until rising_edge(aclk);

        v_in_fire  := (not v_tx_done) and (v_drv_vld = '1') and (s_axis_rx_tready = '1');
        v_out_fire := (m_axis_rx_tvalid = '1') and (v_rdy = '1');

        if (v_in_fire) then
          if (in_frame'length - v_tx_idx <= 8) then
            v_tx_idx  := in_frame'length;
            v_tx_done := true;
          else
            v_tx_idx := v_tx_idx + 8;
          end if;
        end if;

        if (v_out_fire) then
          check(not expect_drop, "Unexpected output beat for dropped RX frame");
          v_n := popcount8(m_axis_rx_tkeep);
          if (m_axis_rx_tlast = '0') then
            check_equal(m_axis_rx_tkeep, std_logic_vector'(x"ff"), "RX non-last beat must be packed");
          end if;
          for b in 0 to 7 loop
            if (b < v_n) then
              out_buf(v_rx_idx) := m_axis_rx_tdata(8 * b + 7 downto 8 * b);
              v_rx_idx          := v_rx_idx + 1;
            end if;
          end loop;
          if (m_axis_rx_tlast = '1') then
            out_tuser := m_axis_rx_tuser(0);
            v_rx_done := true;
          end if;
        elsif (expect_drop and v_tx_done) then
          v_drop_cnt := v_drop_cnt + 1;
          if (v_drop_cnt >= 20) then
            v_rx_done := true;
          end if;
        end if;
      end loop;

      s_axis_rx_tvalid <= '0';
      s_axis_rx_tlast  <= '0';
      m_axis_rx_tready <= '1';
      out_len          := v_rx_idx;
      wait until rising_edge(aclk);
      wait until rising_edge(aclk);
    end procedure run_rx_frame;

    procedure check_bytes (
      constant actual_buf : in t_byte_arr;
      constant actual_len : in natural;
      constant expect_arr : in t_byte_arr;
      constant msg        : in string
    ) is
    begin
      check_equal(actual_len, expect_arr'length, msg & ": byte length mismatch");
      for i in 0 to expect_arr'length - 1 loop
        check_equal(
                    actual_buf(actual_buf'left + i),
                    expect_arr(expect_arr'left + i),
                    msg & ": byte mismatch at index " & integer'image(i)
                  );
      end loop;
    end procedure check_bytes;

    variable v_tx_out   : t_byte_arr(0 to C_MAX_FRAME - 1);
    variable v_tx_len   : natural;
    variable v_tx_user  : std_logic;
    variable v_rx_out   : t_byte_arr(0 to C_MAX_FRAME - 1);
    variable v_rx_len   : natural;
    variable v_rx_user  : std_logic;
    variable v_corrupt  : t_byte_arr(0 to C_V1_MACSEC'length - 1);
    variable v_plain_sz : natural;
    variable v_t_in     : natural;
    variable v_t_out    : natural;
    variable v_r_in     : natural;
    variable v_r_out    : natural;
    variable v_td_in    : boolean;
    variable v_td_out   : boolean;
    variable v_rd_in    : boolean;
    variable v_rd_out   : boolean;
    variable v_fd_cyc   : natural;
    variable v_fd_d     : std_logic_vector(63 downto 0);
    variable v_fd_k     : std_logic_vector(7 downto 0);
    variable v_fd_rem   : natural;
    variable v_fd_n     : natural;

    type     t_len_arr is array(natural range <>) of natural;
    constant C_SWEEP_LENS : t_len_arr(0 to 6)   := (14, 15, 16, 17, 47, 64, 127);
    constant C_EAPOL      : t_byte_arr(0 to 41) := make_eth_frame(42, x"888e", 3);
    constant C_UNPROT     : t_byte_arr(0 to 37) := make_eth_frame(38, x"0800", 5);
    constant C_FD_TX_IN   : t_byte_arr(0 to 63) := make_eth_frame(64, x"0800", 9);

    procedure run_sweep_len (
      constant frame_len : in natural;
      constant seed_val  : in natural
    ) is
      constant C_PLAIN : t_byte_arr(0 to frame_len - 1) := make_eth_frame(frame_len, x"0800", seed_val);
      variable v_to    : t_byte_arr(0 to C_MAX_FRAME - 1);
      variable v_tl    : natural;
      variable v_tu    : std_logic;
      variable v_ro    : t_byte_arr(0 to C_MAX_FRAME - 1);
      variable v_rl    : natural;
      variable v_ru    : std_logic;
    begin
      run_tx_frame(C_PLAIN, v_to, v_tl, v_tu, true);
      check_equal(v_tl, frame_len + 32, "AES-256 TX expanded length (+16B SecTAG +16B ICV)");
      check_equal(v_tu, '1', "AES-256 TX tuser");

      run_rx_frame(v_to(0 to v_tl - 1), v_ro, v_rl, v_ru, false, true);
      check_equal(v_ru, '0', "AES-256 RX tuser for len=" & integer'image(frame_len));
      check_bytes(v_ro, v_rl, C_PLAIN, "AES-256 loopback len=" & integer'image(frame_len));
    end procedure run_sweep_len;

  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      reset_dut;

      --------------------------------------------------------------------------
      -- Test 1: IEEE 802.1AE Annex C.2.1 GCM-AES-128 Confidentiality TX & RX
      --------------------------------------------------------------------------
      if run("test_ieee_annex_c_aes128_tx_rx") then
        tx_sci_i <= C_SCI;
        rx_sci_i <= C_SCI;
        load_tx_key(C_KEY128, "00");
        load_rx_key(C_KEY128, "00");
        load_tx_pn(C_V1_PN);
        clear_monitors;

        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        check_equal(v_tx_user, '1', "TX tuser should indicate MACsec protected");
        check_equal(r_seen_tx_done, 1, "tx_pkt_done_o pulse count");
        check_equal(tx_pn_curr_o, std_logic_vector'(x"b2c28466"), "TX PN auto-increment");
        check_bytes(v_tx_out, v_tx_len, C_V1_MACSEC, "Annex C.2.1 TX MACsec frame");

        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "RX tuser should indicate GOOD frame");
        check_equal(r_seen_rx_ok, 1, "rx_icv_ok_o pulse count");
        check_equal(r_seen_rx_fail, 0, "rx_icv_fail_o pulse count");
        check_equal(rx_pn_o, C_V1_PN, "RX extracted PN");
        check_equal(rx_sci_o, C_SCI, "RX extracted SCI");
        check_equal(rx_an_o, std_logic_vector'("00"), "RX extracted AN");
        check_bytes(v_rx_out, v_rx_len, C_V1_PLAIN, "Annex C.2.1 RX plaintext frame");

      --------------------------------------------------------------------------
      -- Test 2: Integrity-Only GMAC Mode (SC=1, E=0)
      --------------------------------------------------------------------------
      elsif run("test_integrity_only_mode") then
        tx_sci_i    <= C_SCI;
        rx_sci_i    <= C_SCI;
        tx_tci_sc_i <= '1';
        tx_tci_e_i  <= '0';
        load_tx_key(C_KEY128, "00");
        load_rx_key(C_KEY128, "00");
        load_tx_pn(x"00000001");
        clear_monitors;

        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        check_equal(v_tx_user, '1', "Integrity-only TX tuser");
        check_bytes(v_tx_out, v_tx_len, C_V2_MACSEC, "Integrity-only TX MACsec frame");

        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "Integrity-only RX tuser");
        check_equal(r_seen_rx_ok, 1, "Integrity-only rx_icv_ok_o");
        check_bytes(v_rx_out, v_rx_len, C_V1_PLAIN, "Integrity-only RX plaintext frame");

      --------------------------------------------------------------------------
      -- Test 3: Implicit SCI 8-Byte SecTAG (SC=0, E=1, AN=1, Odd 23B Payload)
      --------------------------------------------------------------------------
      elsif run("test_implicit_sci_8b_sectag") then
        tx_sci_i    <= C_SCI;
        rx_sci_i    <= C_SCI;
        tx_tci_sc_i <= '0';
        tx_tci_e_i  <= '1';
        tx_an_i     <= "01";
        load_tx_key(C_KEY128, "00");
        load_rx_key(C_KEY128, "00");
        load_tx_pn(x"00000002");
        clear_monitors;

        run_tx_frame(C_V3_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        check_equal(v_tx_user, '1', "8B SecTAG TX tuser");
        check_bytes(v_tx_out, v_tx_len, C_V3_MACSEC, "8B SecTAG TX MACsec frame");

        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "8B SecTAG RX tuser");
        check_equal(r_seen_rx_ok, 1, "8B SecTAG rx_icv_ok_o");
        check_equal(rx_an_o, std_logic_vector'("01"), "8B SecTAG RX AN");
        check_equal(rx_sci_o, C_SCI, "8B SecTAG RX implicit SCI");
        check_bytes(v_rx_out, v_rx_len, C_V3_PLAIN, "8B SecTAG RX plaintext frame");

      --------------------------------------------------------------------------
      -- Test 4: AES-256 Frame-Length Sweep (14B..127B) + AXI4-Stream Stalls
      --------------------------------------------------------------------------
      elsif run("test_aes256_various_lengths_and_backpressure") then
        tx_sci_i <= x"aabbccddeeff0001";
        rx_sci_i <= x"aabbccddeeff0001";
        load_tx_key(C_KEY256, "10");
        load_rx_key(C_KEY256, "10");
        load_tx_pn(x"00000100");
        clear_monitors;

        for idx in C_SWEEP_LENS'range loop
          v_plain_sz := C_SWEEP_LENS(idx);
          run_sweep_len(v_plain_sz, idx + 1);
        end loop;
        check_equal(r_seen_tx_done, C_SWEEP_LENS'length, "AES-256 TX done count");
        check_equal(r_seen_rx_ok, C_SWEEP_LENS'length, "AES-256 RX ok count");

      --------------------------------------------------------------------------
      -- Test 5: EAPOL (0x888E) Bypass on TX + Non-MACsec Bypass & Drop on RX
      --------------------------------------------------------------------------
      elsif run("test_eapol_and_unprotected_bypass_drop") then
        tx_sci_i          <= C_SCI;
        rx_sci_i          <= C_SCI;
        tx_bypass_eapol_i <= '1';
        load_tx_key(C_KEY128, "00");
        load_rx_key(C_KEY128, "00");
        clear_monitors;

        -- TX EAPOL bypass
        run_tx_frame(C_EAPOL, v_tx_out, v_tx_len, v_tx_user);
        check_equal(v_tx_user, '0', "EAPOL TX bypass tuser must be 0");
        check_equal(r_seen_tx_bypass, 1, "tx_bypass_done_o count");
        check_equal(r_seen_tx_done, 0, "EAPOL should not increment MACsec TX done");
        check_bytes(v_tx_out, v_tx_len, C_EAPOL, "TX EAPOL bypass frame");

        -- RX non-MACsec bypass (drop_unprotected_i = '0')
        rx_drop_unprotected_i <= '0';
        wait until rising_edge(aclk);
        run_rx_frame(C_UNPROT, v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "RX bypass tuser");
        check_equal(r_seen_rx_bypass, 1, "rx_bypass_done_o count");
        check_bytes(v_rx_out, v_rx_len, C_UNPROT, "RX unprotected bypass frame");

        -- RX non-MACsec silent drop (drop_unprotected_i = '1')
        rx_drop_unprotected_i <= '1';
        wait until rising_edge(aclk);
        run_rx_frame(C_UNPROT, v_rx_out, v_rx_len, v_rx_user, true);
        check_equal(v_rx_len, 0, "Dropped RX frame must emit 0 bytes");

        -- Subsequent valid MACsec frame still succeeds cleanly
        run_rx_frame(C_V1_MACSEC, v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "Post-drop MACsec RX tuser");
        check_equal(r_seen_rx_ok, 1, "Post-drop MACsec rx_icv_ok_o");
        check_bytes(v_rx_out, v_rx_len, C_V1_PLAIN, "Post-drop MACsec RX frame");

      --------------------------------------------------------------------------
      -- Test 6: Tamper Detection (Ciphertext, ICV, SecTAG) & No PN Advance
      --------------------------------------------------------------------------
      elsif run("test_tamper_detection_and_no_pn_advance") then
        rx_sci_i               <= C_SCI;
        rx_replay_protect_en_i <= '1';
        rx_replay_window_i     <= x"00000004";
        load_rx_key(C_KEY128, "00");
        load_rx_pn(x"00000001");
        clear_monitors;

        -- (a) Corrupt 1 bit in Ciphertext (byte 30)
        v_corrupt     := C_V1_MACSEC;
        v_corrupt(30) := v_corrupt(30) xor x"01";
        run_rx_frame(v_corrupt, v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '1', "Tampered ciphertext must flag BAD frame");
        check_equal(r_seen_rx_fail, 1, "Tampered ciphertext rx_icv_fail_o");
        check_equal(rx_next_pn_o, std_logic_vector'(x"00000001"), "PN must NOT advance on CT tamper");

        -- (b) Corrupt 1 bit in ICV (last byte)
        v_corrupt     := C_V1_MACSEC;
        v_corrupt(91) := v_corrupt(91) xor x"80";
        run_rx_frame(v_corrupt, v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '1', "Tampered ICV must flag BAD frame");
        check_equal(r_seen_rx_fail, 2, "Tampered ICV rx_icv_fail_o");
        check_equal(rx_next_pn_o, std_logic_vector'(x"00000001"), "PN must NOT advance on ICV tamper");

        -- (c) Corrupt 1 bit in SecTAG / AAD (SL byte 15)
        v_corrupt     := C_V1_MACSEC;
        v_corrupt(15) := v_corrupt(15) xor x"02";
        run_rx_frame(v_corrupt, v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '1', "Tampered SecTAG AAD must flag BAD frame");
        check_equal(r_seen_rx_fail, 3, "Tampered SecTAG rx_icv_fail_o");
        check_equal(rx_next_pn_o, std_logic_vector'(x"00000001"), "PN must NOT advance on AAD tamper");

      --------------------------------------------------------------------------
      -- Test 7: Anti-Replay Sliding Window (W=4) & Invalid PN=0 Rejection
      --------------------------------------------------------------------------
      elsif run("test_anti_replay_window") then
        tx_sci_i               <= C_SCI;
        rx_sci_i               <= C_SCI;
        rx_replay_protect_en_i <= '1';
        rx_replay_window_i     <= x"00000004";
        load_tx_key(C_KEY128, "00");
        load_rx_key(C_KEY128, "00");
        load_rx_pn(x"00000001");
        clear_monitors;

        -- PN=10: accepted -> next_pn becomes 11 (lowest_pn = 11 - 4 = 7)
        load_tx_pn(x"0000000a");
        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "PN=10 should be accepted");
        check_equal(r_seen_rx_ok, 1, "PN=10 rx_icv_ok_o");
        check_equal(rx_next_pn_o, std_logic_vector'(x"0000000b"), "next_pn after PN=10");

        -- PN=8: within window (>= 7) -> accepted, next_pn remains 11
        load_tx_pn(x"00000008");
        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "PN=8 in window should be accepted");
        check_equal(r_seen_rx_ok, 2, "PN=8 rx_icv_ok_o");
        check_equal(rx_next_pn_o, std_logic_vector'(x"0000000b"), "next_pn unchanged on in-window PN=8");

        -- PN=6: below window (< 7) -> rejected with rx_replay_err_o
        load_tx_pn(x"00000006");
        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '1', "PN=6 below window must be rejected");
        check_equal(r_seen_rx_replay, 1, "PN=6 rx_replay_err_o");

        -- PN=0: invalid per IEEE 802.1AE -> rejected with rx_replay_err_o
        load_tx_pn(x"00000000");
        run_tx_frame(C_V1_PLAIN, v_tx_out, v_tx_len, v_tx_user);
        run_rx_frame(v_tx_out(0 to v_tx_len - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '1', "PN=0 must be rejected");
        check_equal(r_seen_rx_replay, 2, "PN=0 rx_replay_err_o");

      --------------------------------------------------------------------------
      -- Test 8: Full-Duplex Simultaneous TX & RX (Independent Keys & SCIs)
      --------------------------------------------------------------------------
      elsif run("test_full_duplex_simultaneous_tx_rx") then
        -- TX uses AES-256 + SCI_A; RX uses AES-128 + Annex C.2.1 vector simultaneously!
        tx_sci_i <= x"0011223344550001";
        rx_sci_i <= C_SCI;
        load_tx_key(C_KEY256, "10");
        load_rx_key(C_KEY128, "00");
        load_tx_pn(x"00000042");
        clear_monitors;

        v_t_in   := 0;
        v_t_out  := 0;
        v_r_in   := 0;
        v_r_out  := 0;
        v_td_in  := false;
        v_td_out := false;
        v_rd_in  := false;
        v_rd_out := false;
        v_fd_cyc := 0;
        v_tx_out := (others => x"00");
        v_rx_out := (others => x"00");
        while (not (v_td_in and v_td_out and v_rd_in and v_rd_out)) loop
          v_fd_cyc := v_fd_cyc + 1;
          check(v_fd_cyc < 2000, "Full-duplex timeout");

          -- Drive TX input
          if (not v_td_in) then
            v_fd_rem := C_FD_TX_IN'length - v_t_in;
            v_fd_d   := (others => '0');
            v_fd_k   := (others => '0');
            for b in 0 to 7 loop
              if (b < v_fd_rem) then
                v_fd_d(8 * b + 7 downto 8 * b) := C_FD_TX_IN(v_t_in + b);
                v_fd_k(b)                      := '1';
              end if;
            end loop;
            s_axis_tx_tdata  <= v_fd_d;
            s_axis_tx_tkeep  <= v_fd_k;
            s_axis_tx_tvalid <= '1';
            if (v_fd_rem <= 8) then
              s_axis_tx_tlast <= '1';
            else
              s_axis_tx_tlast <= '0';
            end if;
          else
            s_axis_tx_tvalid <= '0';
            s_axis_tx_tlast  <= '0';
          end if;

          -- Drive RX input simultaneously
          if (not v_rd_in) then
            v_fd_rem := C_V1_MACSEC'length - v_r_in;
            v_fd_d   := (others => '0');
            v_fd_k   := (others => '0');
            for b in 0 to 7 loop
              if (b < v_fd_rem) then
                v_fd_d(8 * b + 7 downto 8 * b) := C_V1_MACSEC(v_r_in + b);
                v_fd_k(b)                      := '1';
              end if;
            end loop;
            s_axis_rx_tdata  <= v_fd_d;
            s_axis_rx_tkeep  <= v_fd_k;
            s_axis_rx_tvalid <= '1';
            if (v_fd_rem <= 8) then
              s_axis_rx_tlast <= '1';
            else
              s_axis_rx_tlast <= '0';
            end if;
          else
            s_axis_rx_tvalid <= '0';
            s_axis_rx_tlast  <= '0';
          end if;

          m_axis_tx_tready <= '1';
          m_axis_rx_tready <= '1';
          wait until rising_edge(aclk);

          if ((not v_td_in) and s_axis_tx_tready = '1') then
            if (C_FD_TX_IN'length - v_t_in <= 8) then
              v_td_in := true;
            else
              v_t_in := v_t_in + 8;
            end if;
          end if;
          if ((not v_rd_in) and s_axis_rx_tready = '1') then
            if (C_V1_MACSEC'length - v_r_in <= 8) then
              v_rd_in := true;
            else
              v_r_in := v_r_in + 8;
            end if;
          end if;

          if ((not v_td_out) and m_axis_tx_tvalid = '1') then
            v_fd_n := popcount8(m_axis_tx_tkeep);
            for b in 0 to 7 loop
              if (b < v_fd_n) then
                v_tx_out(v_t_out) := m_axis_tx_tdata(8 * b + 7 downto 8 * b);
                v_t_out           := v_t_out + 1;
              end if;
            end loop;
            if (m_axis_tx_tlast = '1') then
              v_tx_user := m_axis_tx_tuser(0);
              v_td_out  := true;
            end if;
          end if;

          if ((not v_rd_out) and m_axis_rx_tvalid = '1') then
            v_fd_n := popcount8(m_axis_rx_tkeep);
            for b in 0 to 7 loop
              if (b < v_fd_n) then
                v_rx_out(v_r_out) := m_axis_rx_tdata(8 * b + 7 downto 8 * b);
                v_r_out           := v_r_out + 1;
              end if;
            end loop;
            if (m_axis_rx_tlast = '1') then
              v_rx_user := m_axis_rx_tuser(0);
              v_rd_out  := true;
            end if;
          end if;
        end loop;

        s_axis_tx_tvalid <= '0';
        s_axis_rx_tvalid <= '0';
        wait until rising_edge(aclk);
        wait until rising_edge(aclk);

        check_equal(v_t_out, 64 + 32, "Full-duplex TX output length");
        check_equal(v_tx_user, '1', "Full-duplex TX tuser");
        check_equal(v_rx_user, '0', "Full-duplex RX tuser");
        check_equal(r_seen_tx_done, 1, "Full-duplex TX done pulse");
        check_equal(r_seen_rx_ok, 1, "Full-duplex RX ok pulse");
        check_bytes(v_rx_out, v_r_out, C_V1_PLAIN, "Full-duplex RX Annex C.2.1 frame");

        -- Also decrypt the AES-256 TX output via RX to verify TX output integrity
        load_rx_key(C_KEY256, "10");
        run_rx_frame(v_tx_out(0 to v_t_out - 1), v_rx_out, v_rx_len, v_rx_user);
        check_equal(v_rx_user, '0', "Full-duplex TX->RX AES-256 verify");
        check_bytes(v_rx_out, v_rx_len, C_FD_TX_IN, "Full-duplex TX->RX AES-256 roundtrip");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

end architecture tb;
