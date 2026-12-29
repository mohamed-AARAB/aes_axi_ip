library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;
  context vunit_lib.com_context;
use vunit_lib.axi_stream_pkg.all;
use vunit_lib.stream_master_pkg.all;
use vunit_lib.stream_slave_pkg.all;
use vunit_lib.sync_pkg.all;

library osvvm;
use osvvm.randompkg.all;

-- End-to-end testbench for axis_width_converter:
-- Chains two converters (EXT_DATA_W -> CORE_DATA_W -> EXT_DATA_W) to mirror
-- the exact front-end + back-end gearbox topology around the 128-bit AES-GCM
-- core, covering upsize->downsize (32/64->128->32/64), bypass (128->128->128),
-- and downsize->upsize (256->128->256), with skid register slices enabled.
entity tb_axis_width_converter is
  generic (
    RUNNER_CFG       : string;
    EXT_DATA_W       : positive := 32;
    CORE_DATA_W      : positive := 128;
    IN_REG_TYPE      : natural  := 2;
    OUT_REG_TYPE     : natural  := 2;
    MASTER_STALL_PCT : natural  := 0;
    SLAVE_STALL_PCT  : natural  := 0
  );
end entity tb_axis_width_converter;

architecture tb of tb_axis_width_converter is

  constant C_CLK_PERIOD  : time     := 10 ns;
  constant C_EXT_KEEP_W  : positive := EXT_DATA_W / 8;
  constant C_CORE_KEEP_W : positive := CORE_DATA_W / 8;
  constant C_ID_W        : positive := 4;
  constant C_DEST_W      : positive := 4;
  constant C_USER_W      : positive := 1; -- models is_aad

  constant C_MASTER_STALL : stall_config_t := new_stall_config(
                                                               stall_probability => real(MASTER_STALL_PCT) / 100.0,
                                                               min_stall_cycles  => 1,
                                                               max_stall_cycles  => 4
                                                             );

  constant C_SLAVE_STALL : stall_config_t := new_stall_config(
                                                              stall_probability => real(SLAVE_STALL_PCT) / 100.0,
                                                              min_stall_cycles  => 1,
                                                              max_stall_cycles  => 4
                                                            );

  constant C_AXIS_MASTER : axi_stream_master_t := new_axi_stream_master(
                                                                        data_length  => EXT_DATA_W,
                                                                        stall_config => C_MASTER_STALL,
                                                                        id_length    => C_ID_W,
                                                                        dest_length  => C_DEST_W,
                                                                        user_length  => C_USER_W
                                                                      );

  constant C_AXIS_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                     data_length  => EXT_DATA_W,
                                                                     stall_config => C_SLAVE_STALL,
                                                                     id_length    => C_ID_W,
                                                                     dest_length  => C_DEST_W,
                                                                     user_length  => C_USER_W
                                                                   );

  constant C_S_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => EXT_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 300
                                                                                        );

  constant C_CORE_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                             data_length => CORE_DATA_W,
                                                                                             id_length   => C_ID_W,
                                                                                             dest_length => C_DEST_W,
                                                                                             user_length => C_USER_W,
                                                                                             max_waits   => 300
                                                                                           );

  constant C_M_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => EXT_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 300
                                                                                        );

  signal clk     : std_logic := '0';
  signal rst     : std_logic := '1';
  signal w_rst_n : std_logic;

  -- External input bus
  signal w_s_tdata  : std_logic_vector(EXT_DATA_W - 1 downto 0);
  signal w_s_tkeep  : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
  signal w_s_tstrb  : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
  signal w_s_tvalid : std_logic;
  signal w_s_tready : std_logic;
  signal w_s_tlast  : std_logic;
  signal w_s_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal w_s_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal w_s_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  -- Internal core-width bus (128-bit)
  signal w_c_tdata  : std_logic_vector(CORE_DATA_W - 1 downto 0);
  signal w_c_tkeep  : std_logic_vector(C_CORE_KEEP_W - 1 downto 0);
  signal w_c_tstrb  : std_logic_vector(C_CORE_KEEP_W - 1 downto 0);
  signal w_c_tvalid : std_logic;
  signal w_c_tready : std_logic;
  signal w_c_tlast  : std_logic;
  signal w_c_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal w_c_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal w_c_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  -- External output bus
  signal w_m_tdata  : std_logic_vector(EXT_DATA_W - 1 downto 0);
  signal w_m_tkeep  : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
  signal w_m_tstrb  : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
  signal w_m_tvalid : std_logic;
  signal w_m_tready : std_logic;
  signal w_m_tlast  : std_logic;
  signal w_m_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal w_m_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal w_m_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  type byte_arr_t is array(natural range <>) of std_logic_vector(7 downto 0);

begin

  clk     <= not clk after C_CLK_PERIOD / 2;
  w_rst_n <= not rst;

  -- Front-end gearbox: EXT_DATA_W -> CORE_DATA_W (128b)
  u_in_gearbox : entity work.axis_width_converter(rtl)
    generic map (
      S_DATA_W             => EXT_DATA_W,
      M_DATA_W             => CORE_DATA_W,
      KEEP_EN              => true,
      STRB_EN              => false,
      LAST_EN              => true,
      ID_EN                => true,
      ID_W                 => C_ID_W,
      DEST_EN              => true,
      DEST_W               => C_DEST_W,
      USER_EN              => true,
      USER_W               => C_USER_W,
      FLUSH_ON_USER_CHANGE => true,
      SKIP_NULL_SLICES     => true,
      IN_REG_TYPE          => IN_REG_TYPE,
      OUT_REG_TYPE         => OUT_REG_TYPE
    )
    port map (
      clk           => clk,
      rst           => rst,
      s_axis_tdata  => w_s_tdata,
      s_axis_tkeep  => w_s_tkeep,
      s_axis_tstrb  => w_s_tstrb,
      s_axis_tvalid => w_s_tvalid,
      s_axis_tready => w_s_tready,
      s_axis_tlast  => w_s_tlast,
      s_axis_tid    => w_s_tid,
      s_axis_tdest  => w_s_tdest,
      s_axis_tuser  => w_s_tuser,
      m_axis_tdata  => w_c_tdata,
      m_axis_tkeep  => w_c_tkeep,
      m_axis_tstrb  => w_c_tstrb,
      m_axis_tvalid => w_c_tvalid,
      m_axis_tready => w_c_tready,
      m_axis_tlast  => w_c_tlast,
      m_axis_tid    => w_c_tid,
      m_axis_tdest  => w_c_tdest,
      m_axis_tuser  => w_c_tuser
    );

  -- Back-end gearbox: CORE_DATA_W (128b) -> EXT_DATA_W
  u_out_gearbox : entity work.axis_width_converter(rtl)
    generic map (
      S_DATA_W             => CORE_DATA_W,
      M_DATA_W             => EXT_DATA_W,
      KEEP_EN              => true,
      STRB_EN              => false,
      LAST_EN              => true,
      ID_EN                => true,
      ID_W                 => C_ID_W,
      DEST_EN              => true,
      DEST_W               => C_DEST_W,
      USER_EN              => true,
      USER_W               => C_USER_W,
      FLUSH_ON_USER_CHANGE => true,
      SKIP_NULL_SLICES     => true,
      IN_REG_TYPE          => IN_REG_TYPE,
      OUT_REG_TYPE         => OUT_REG_TYPE
    )
    port map (
      clk           => clk,
      rst           => rst,
      s_axis_tdata  => w_c_tdata,
      s_axis_tkeep  => w_c_tkeep,
      s_axis_tstrb  => w_c_tstrb,
      s_axis_tvalid => w_c_tvalid,
      s_axis_tready => w_c_tready,
      s_axis_tlast  => w_c_tlast,
      s_axis_tid    => w_c_tid,
      s_axis_tdest  => w_c_tdest,
      s_axis_tuser  => w_c_tuser,
      m_axis_tdata  => w_m_tdata,
      m_axis_tkeep  => w_m_tkeep,
      m_axis_tstrb  => w_m_tstrb,
      m_axis_tvalid => w_m_tvalid,
      m_axis_tready => w_m_tready,
      m_axis_tlast  => w_m_tlast,
      m_axis_tid    => w_m_tid,
      m_axis_tdest  => w_m_tdest,
      m_axis_tuser  => w_m_tuser
    );

  u_axis_master : entity vunit_lib.axi_stream_master(a)
    generic map (
      MASTER => C_AXIS_MASTER
    )
    port map (
      aclk   => clk,
      tvalid => w_s_tvalid,
      tready => w_s_tready,
      tdata  => w_s_tdata,
      tlast  => w_s_tlast,
      tkeep  => w_s_tkeep,
      tstrb  => w_s_tstrb,
      tid    => w_s_tid,
      tdest  => w_s_tdest,
      tuser  => w_s_tuser
    );

  u_axis_slave : entity vunit_lib.axi_stream_slave(a)
    generic map (
      SLAVE => C_AXIS_SLAVE
    )
    port map (
      aclk   => clk,
      tvalid => w_m_tvalid,
      tready => w_m_tready,
      tdata  => w_m_tdata,
      tlast  => w_m_tlast,
      tkeep  => w_m_tkeep,
      tstrb  => w_m_tstrb,
      tid    => w_m_tid,
      tdest  => w_m_tdest,
      tuser  => w_m_tuser
    );

  u_s_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_S_CHECKER
    )
    port map (
      aclk     => clk,
      areset_n => w_rst_n,
      tvalid   => w_s_tvalid,
      tready   => w_s_tready or rst,
      tdata    => w_s_tdata,
      tlast    => w_s_tlast,
      tkeep    => w_s_tkeep,
      tstrb    => w_s_tstrb,
      tid      => w_s_tid,
      tdest    => w_s_tdest,
      tuser    => w_s_tuser
    );

  u_core_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_CORE_CHECKER
    )
    port map (
      aclk     => clk,
      areset_n => w_rst_n,
      tvalid   => w_c_tvalid,
      tready   => w_c_tready or rst,
      tdata    => w_c_tdata,
      tlast    => w_c_tlast,
      tkeep    => w_c_tkeep,
      tstrb    => w_c_tstrb,
      tid      => w_c_tid,
      tdest    => w_c_tdest,
      tuser    => w_c_tuser
    );

  u_m_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_M_CHECKER
    )
    port map (
      aclk     => clk,
      areset_n => w_rst_n,
      tvalid   => w_m_tvalid,
      tready   => w_m_tready or rst,
      tdata    => w_m_tdata,
      tlast    => w_m_tlast,
      tkeep    => w_m_tkeep,
      tstrb    => w_m_tstrb,
      tid      => w_m_tid,
      tdest    => w_m_tdest,
      tuser    => w_m_tuser
    );

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_cycles : positive := 4
    ) is
    begin
      rst <= '1';
      for i in 1 to c_cycles loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

    -- Sends a GCM-formatted packet (AAD bytes + Payload bytes) on EXT_DATA_W
    -- and checks that the round-tripped byte stream, AAD/Payload segmentation,
    -- TID, TDEST, and TLAST match identically on the output!
    procedure run_roundtrip_packet (
      constant c_aad_len : natural;
      constant c_pay_len : natural;
      constant c_tid     : std_logic_vector(C_ID_W - 1 downto 0);
      constant c_tdest   : std_logic_vector(C_DEST_W - 1 downto 0)
    ) is
      variable v_aad_bytes  : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_pay_bytes  : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_rx_aad     : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_rx_pay     : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_rx_aad_cnt : natural              := 0;
      variable v_rx_pay_cnt : natural              := 0;
      variable v_beat_d     : std_logic_vector(EXT_DATA_W - 1 downto 0);
      variable v_beat_k     : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
      variable v_beat_last  : std_logic;
      variable v_n_aad_b    : natural;
      variable v_n_pay_b    : natural;
      variable v_idx        : natural;

      variable v_got_d    : std_logic_vector(EXT_DATA_W - 1 downto 0);
      variable v_got_last : std_logic;
      variable v_got_keep : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
      variable v_got_strb : std_logic_vector(C_EXT_KEEP_W - 1 downto 0);
      variable v_got_id   : std_logic_vector(C_ID_W - 1 downto 0);
      variable v_got_dest : std_logic_vector(C_DEST_W - 1 downto 0);
      variable v_got_user : std_logic_vector(C_USER_W - 1 downto 0);
      variable v_done     : boolean := false;
      variable v_seen_pay : boolean := false;
    begin
      for i in 0 to c_aad_len - 1 loop
        v_aad_bytes(i) := v_rnd.RandSlv(8);
      end loop;
      for i in 0 to c_pay_len - 1 loop
        v_pay_bytes(i) := v_rnd.RandSlv(8);
      end loop;

      -- Push input beats
      if (c_aad_len = 0 and c_pay_len = 0) then
        push_axi_stream(
          net        => net,
          axi_stream => C_AXIS_MASTER,
          tdata      => (EXT_DATA_W - 1 downto 0 => '0'),
          tlast      => '1',
          tkeep      => (C_EXT_KEEP_W - 1 downto 0 => '0'),
          tstrb      => (C_EXT_KEEP_W - 1 downto 0 => '0'),
          tid        => c_tid,
          tdest      => c_tdest,
          tuser      => "0"
        );
      else
        -- AAD segment (tuser = "1")
        if (c_aad_len > 0) then
          v_n_aad_b := (c_aad_len + C_EXT_KEEP_W - 1) / C_EXT_KEEP_W;
          for b in 0 to v_n_aad_b - 1 loop
            v_beat_d := (others => '0');
            v_beat_k := (others => '0');
            for lane in 0 to C_EXT_KEEP_W - 1 loop
              v_idx := b * C_EXT_KEEP_W + lane;
              if (v_idx < c_aad_len) then
                v_beat_d(8 * lane + 7 downto 8 * lane) := v_aad_bytes(v_idx);
                v_beat_k(lane)                         := '1';
              end if;
            end loop;
            v_beat_last := '1' when ((b = v_n_aad_b - 1) and (c_pay_len = 0)) else '0';
            push_axi_stream(
                            net        => net,
                            axi_stream => C_AXIS_MASTER,
                            tdata      => v_beat_d,
                            tlast      => v_beat_last,
                            tkeep      => v_beat_k,
                            tstrb      => v_beat_k,
                            tid        => c_tid,
                            tdest      => c_tdest,
                            tuser      => "1"
                          );
          end loop;
        end if;

        -- Payload segment (tuser = "0")
        if (c_pay_len > 0) then
          v_n_pay_b := (c_pay_len + C_EXT_KEEP_W - 1) / C_EXT_KEEP_W;
          for b in 0 to v_n_pay_b - 1 loop
            v_beat_d := (others => '0');
            v_beat_k := (others => '0');
            for lane in 0 to C_EXT_KEEP_W - 1 loop
              v_idx := b * C_EXT_KEEP_W + lane;
              if (v_idx < c_pay_len) then
                v_beat_d(8 * lane + 7 downto 8 * lane) := v_pay_bytes(v_idx);
                v_beat_k(lane)                         := '1';
              end if;
            end loop;
            v_beat_last := '1' when (b = v_n_pay_b - 1) else '0';
            push_axi_stream(
                            net        => net,
                            axi_stream => C_AXIS_MASTER,
                            tdata      => v_beat_d,
                            tlast      => v_beat_last,
                            tkeep      => v_beat_k,
                            tstrb      => v_beat_k,
                            tid        => c_tid,
                            tdest      => c_tdest,
                            tuser      => "0"
                          );
          end loop;
        end if;
      end if;

      -- Pop output beats until tlast = '1' and verify byte-exact reconstruction
      while not v_done loop
        pop_axi_stream(
                       net        => net,
                       axi_stream => C_AXIS_SLAVE,
                       tdata      => v_got_d,
                       tlast      => v_got_last,
                       tkeep      => v_got_keep,
                       tstrb      => v_got_strb,
                       tid        => v_got_id,
                       tdest      => v_got_dest,
                       tuser      => v_got_user
                     );

        check_equal(v_got_id, c_tid, "TID mismatch on output beat");
        check_equal(v_got_dest, c_tdest, "TDEST mismatch on output beat");
        check_equal(v_got_strb, v_got_keep, "TSTRB must equal TKEEP when STRB_EN=false");

        if (v_got_user = "1") then
          check(not v_seen_pay, "AAD beat arrived after payload started!");
          for lane in 0 to C_EXT_KEEP_W - 1 loop
            if (v_got_keep(lane) = '1') then
              v_rx_aad(v_rx_aad_cnt) := v_got_d(8 * lane + 7 downto 8 * lane);
              v_rx_aad_cnt           := v_rx_aad_cnt + 1;
            end if;
          end loop;
        else
          if (v_got_keep /= (C_EXT_KEEP_W - 1 downto 0 => '0')) then
            v_seen_pay := true;
          end if;
          for lane in 0 to C_EXT_KEEP_W - 1 loop
            if (v_got_keep(lane) = '1') then
              v_rx_pay(v_rx_pay_cnt) := v_got_d(8 * lane + 7 downto 8 * lane);
              v_rx_pay_cnt           := v_rx_pay_cnt + 1;
            end if;
          end loop;
        end if;

        if (v_got_last = '1') then
          v_done := true;
        end if;
      end loop;

      check_equal(v_rx_aad_cnt, c_aad_len, "Round-trip AAD byte count mismatch");
      check_equal(v_rx_pay_cnt, c_pay_len, "Round-trip Payload byte count mismatch");

      for i in 0 to c_aad_len - 1 loop
        check_equal(v_rx_aad(i), v_aad_bytes(i), "AAD byte mismatch at index " & integer'image(i));
      end loop;
      for i in 0 to c_pay_len - 1 loop
        check_equal(v_rx_pay(i), v_pay_bytes(i), "Payload byte mismatch at index " & integer'image(i));
      end loop;
    end procedure run_roundtrip_packet;

    variable v_aad_len : natural;
    variable v_pay_len : natural;
    variable v_tid     : std_logic_vector(C_ID_W - 1 downto 0);
    variable v_tdest   : std_logic_vector(C_DEST_W - 1 downto 0);
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      apply_reset(4);

      if run("test_empty_and_aad_only_roundtrip") then
        -- Empty 0-byte packet
        run_roundtrip_packet(0, 0, x"1", x"1");
        -- AAD-only packets (1B, 16B, 20B, 33B)
        run_roundtrip_packet(1, 0, x"2", x"3");
        run_roundtrip_packet(16, 0, x"3", x"4");
        run_roundtrip_packet(20, 0, x"4", x"5");
        run_roundtrip_packet(33, 0, x"5", x"6");
        -- Payload-only packets
        run_roundtrip_packet(0, 1, x"6", x"7");
        run_roundtrip_packet(0, 16, x"7", x"8");
        run_roundtrip_packet(0, 60, x"8", x"9");
        run_roundtrip_packet(0, 64, x"9", x"A");

      elsif run("test_all_byte_alignments_roundtrip") then
        -- Sweep payload sizes 1..67 bytes with fixed 20-byte AAD (NIST TC4 AAD length!)
        for pay in 1 to 67 loop
          run_roundtrip_packet(
                               20,
                               pay,
                               std_logic_vector(to_unsigned(pay mod (2 ** C_ID_W), C_ID_W)),
                               std_logic_vector(to_unsigned((pay + 3) mod (2 ** C_DEST_W), C_DEST_W))
                             );
        end loop;

      elsif run("test_randomized_gcm_traffic_roundtrip") then
        for pkt in 1 to 40 loop
          v_aad_len := v_rnd.RandInt(0, 65);
          v_pay_len := v_rnd.RandInt(0, 97);
          v_tid     := v_rnd.RandSlv(C_ID_W);
          v_tdest   := v_rnd.RandSlv(C_DEST_W);
          run_roundtrip_packet(v_aad_len, v_pay_len, v_tid, v_tdest);
        end loop;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 10 ms);

end architecture tb;
