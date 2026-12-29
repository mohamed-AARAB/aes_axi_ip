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

entity tb_axis_downsizer is
  generic (
    RUNNER_CFG       : string;
    S_DATA_W         : positive := 128;
    M_DATA_W         : positive := 32;
    STRB_EN          : boolean  := true;
    SKIP_NULL_SLICES : boolean  := true;
    MASTER_STALL_PCT : natural  := 0;
    SLAVE_STALL_PCT  : natural  := 0
  );
end entity tb_axis_downsizer;

architecture tb of tb_axis_downsizer is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_S_KEEP_W   : positive := S_DATA_W / 8;
  constant C_M_KEEP_W   : positive := M_DATA_W / 8;
  constant C_RATIO      : positive := S_DATA_W / M_DATA_W;
  constant C_ID_W       : positive := 4;
  constant C_DEST_W     : positive := 4;
  constant C_USER_W     : positive := 2;

  constant C_ZERO_M_KEEP : std_logic_vector(C_M_KEEP_W - 1 downto 0) := (others => '0');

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
                                                                        data_length  => S_DATA_W,
                                                                        stall_config => C_MASTER_STALL,
                                                                        id_length    => C_ID_W,
                                                                        dest_length  => C_DEST_W,
                                                                        user_length  => C_USER_W
                                                                      );

  constant C_AXIS_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                     data_length  => M_DATA_W,
                                                                     stall_config => C_SLAVE_STALL,
                                                                     id_length    => C_ID_W,
                                                                     dest_length  => C_DEST_W,
                                                                     user_length  => C_USER_W
                                                                   );

  constant C_S_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => S_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 200
                                                                                        );

  constant C_M_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => M_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 200
                                                                                        );

  signal clk     : std_logic := '0';
  signal rst     : std_logic := '1';
  signal w_rst_n : std_logic;

  signal w_s_axis_tdata  : std_logic_vector(S_DATA_W - 1 downto 0);
  signal w_s_axis_tkeep  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_s_axis_tstrb  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_s_axis_tvalid : std_logic;
  signal w_s_axis_tready : std_logic;
  signal w_s_axis_tlast  : std_logic;
  signal w_s_axis_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal w_s_axis_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal w_s_axis_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  signal w_m_axis_tdata  : std_logic_vector(M_DATA_W - 1 downto 0);
  signal w_m_axis_tkeep  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal w_m_axis_tstrb  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal w_m_axis_tvalid : std_logic;
  signal w_m_axis_tready : std_logic;
  signal w_m_axis_tlast  : std_logic;
  signal w_m_axis_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal w_m_axis_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal w_m_axis_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  signal w_force_backpressure : std_logic := '0';
  signal w_vc_m_axis_tvalid   : std_logic;
  signal w_vc_m_axis_tready   : std_logic;

  signal r_cycle_cnt  : natural   := 0;
  signal r_s_beat_cnt : natural   := 0;
  signal r_m_beat_cnt : natural   := 0;
  signal w_clear_cnt  : std_logic := '0';

begin

  clk     <= not clk after C_CLK_PERIOD / 2;
  w_rst_n <= not rst;

  w_m_axis_tready    <= w_vc_m_axis_tready and (not w_force_backpressure);
  w_vc_m_axis_tvalid <= w_m_axis_tvalid    and (not w_force_backpressure);

  u_dut : entity work.axis_downsizer(rtl)
    generic map (
      S_DATA_W         => S_DATA_W,
      M_DATA_W         => M_DATA_W,
      KEEP_EN          => true,
      STRB_EN          => STRB_EN,
      LAST_EN          => true,
      ID_EN            => true,
      ID_W             => C_ID_W,
      DEST_EN          => true,
      DEST_W           => C_DEST_W,
      USER_EN          => true,
      USER_W           => C_USER_W,
      SKIP_NULL_SLICES => SKIP_NULL_SLICES
    )
    port map (
      clk           => clk,
      rst           => rst,
      s_axis_tdata  => w_s_axis_tdata,
      s_axis_tkeep  => w_s_axis_tkeep,
      s_axis_tstrb  => w_s_axis_tstrb,
      s_axis_tvalid => w_s_axis_tvalid,
      s_axis_tready => w_s_axis_tready,
      s_axis_tlast  => w_s_axis_tlast,
      s_axis_tid    => w_s_axis_tid,
      s_axis_tdest  => w_s_axis_tdest,
      s_axis_tuser  => w_s_axis_tuser,
      m_axis_tdata  => w_m_axis_tdata,
      m_axis_tkeep  => w_m_axis_tkeep,
      m_axis_tstrb  => w_m_axis_tstrb,
      m_axis_tvalid => w_m_axis_tvalid,
      m_axis_tready => w_m_axis_tready,
      m_axis_tlast  => w_m_axis_tlast,
      m_axis_tid    => w_m_axis_tid,
      m_axis_tdest  => w_m_axis_tdest,
      m_axis_tuser  => w_m_axis_tuser
    );

  u_axis_master : entity vunit_lib.axi_stream_master(a)
    generic map (
      MASTER => C_AXIS_MASTER
    )
    port map (
      aclk   => clk,
      tvalid => w_s_axis_tvalid,
      tready => w_s_axis_tready,
      tdata  => w_s_axis_tdata,
      tlast  => w_s_axis_tlast,
      tkeep  => w_s_axis_tkeep,
      tstrb  => w_s_axis_tstrb,
      tid    => w_s_axis_tid,
      tdest  => w_s_axis_tdest,
      tuser  => w_s_axis_tuser
    );

  u_axis_slave : entity vunit_lib.axi_stream_slave(a)
    generic map (
      SLAVE => C_AXIS_SLAVE
    )
    port map (
      aclk   => clk,
      tvalid => w_vc_m_axis_tvalid,
      tready => w_vc_m_axis_tready,
      tdata  => w_m_axis_tdata,
      tlast  => w_m_axis_tlast,
      tkeep  => w_m_axis_tkeep,
      tstrb  => w_m_axis_tstrb,
      tid    => w_m_axis_tid,
      tdest  => w_m_axis_tdest,
      tuser  => w_m_axis_tuser
    );

  u_s_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_S_CHECKER
    )
    port map (
      aclk     => clk,
      areset_n => w_rst_n,
      tvalid   => w_s_axis_tvalid,
      tready   => w_s_axis_tready or rst,
      tdata    => w_s_axis_tdata,
      tlast    => w_s_axis_tlast,
      tkeep    => w_s_axis_tkeep,
      tstrb    => w_s_axis_tstrb,
      tid      => w_s_axis_tid,
      tdest    => w_s_axis_tdest,
      tuser    => w_s_axis_tuser
    );

  u_m_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_M_CHECKER
    )
    port map (
      aclk     => clk,
      areset_n => w_rst_n,
      tvalid   => w_m_axis_tvalid,
      tready   => w_m_axis_tready or rst,
      tdata    => w_m_axis_tdata,
      tlast    => w_m_axis_tlast,
      tkeep    => w_m_axis_tkeep,
      tstrb    => w_m_axis_tstrb,
      tid      => w_m_axis_tid,
      tdest    => w_m_axis_tdest,
      tuser    => w_m_axis_tuser
    );

  p_monitor : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1' or w_clear_cnt = '1') then
        r_cycle_cnt  <= 0;
        r_s_beat_cnt <= 0;
        r_m_beat_cnt <= 0;
      else
        r_cycle_cnt <= r_cycle_cnt + 1;
        if (w_s_axis_tvalid = '1' and w_s_axis_tready = '1') then
          r_s_beat_cnt <= r_s_beat_cnt + 1;
        end if;
        if (w_m_axis_tvalid = '1' and w_m_axis_tready = '1') then
          r_m_beat_cnt <= r_m_beat_cnt + 1;
        end if;
      end if;
    end if;
  end process p_monitor;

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

    procedure wait_all_idle is
    begin
      wait_until_idle(net, as_sync(C_AXIS_MASTER));
      wait_until_idle(net, as_sync(C_AXIS_SLAVE));
      wait until rising_edge(clk);
    end procedure wait_all_idle;

    function make_le_keep (
      constant c_num_bytes : natural;
      constant c_keep_w    : positive
    ) return std_logic_vector is
      variable v_keep : std_logic_vector(c_keep_w - 1 downto 0) := (others => '0');
    begin
      for b in 0 to c_keep_w - 1 loop
        if (b < c_num_bytes) then
          v_keep(b) := '1';
        end if;
      end loop;
      return v_keep;
    end function make_le_keep;

    -- Golden reference downsizer model for one wide beat
    procedure send_and_expect_beat (
      constant c_data  : std_logic_vector(S_DATA_W - 1 downto 0);
      constant c_keep  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
      constant c_strb  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
      constant c_last  : std_logic;
      constant c_tid   : std_logic_vector(C_ID_W - 1 downto 0);
      constant c_tdest : std_logic_vector(C_DEST_W - 1 downto 0);
      constant c_user  : std_logic_vector(C_USER_W - 1 downto 0)
    ) is
      variable v_last_idx  : natural := 0;
      variable v_slice_d   : std_logic_vector(M_DATA_W - 1 downto 0);
      variable v_slice_k   : std_logic_vector(C_M_KEEP_W - 1 downto 0);
      variable v_slice_s   : std_logic_vector(C_M_KEEP_W - 1 downto 0);
      variable v_slice_lst : std_logic;
    begin
      push_axi_stream(
                      net        => net,
                      axi_stream => C_AXIS_MASTER,
                      tdata      => c_data,
                      tlast      => c_last,
                      tkeep      => c_keep,
                      tstrb      => c_strb,
                      tid        => c_tid,
                      tdest      => c_tdest,
                      tuser      => c_user
                    );

      if (SKIP_NULL_SLICES) then
        v_last_idx := 0;
        for s in 0 to C_RATIO - 1 loop
          if (c_keep((s + 1) * C_M_KEEP_W - 1 downto s * C_M_KEEP_W) /= C_ZERO_M_KEEP) then
            v_last_idx := s;
          end if;
        end loop;
      else
        v_last_idx := C_RATIO - 1;
      end if;

      for s in 0 to v_last_idx loop
        v_slice_d := c_data((s + 1) * M_DATA_W - 1 downto s * M_DATA_W);
        v_slice_k := c_keep((s + 1) * C_M_KEEP_W - 1 downto s * C_M_KEEP_W);
        if (STRB_EN) then
          v_slice_s := c_strb((s + 1) * C_M_KEEP_W - 1 downto s * C_M_KEEP_W);
        else
          v_slice_s := v_slice_k;
        end if;
        v_slice_lst := c_last when (s = v_last_idx) else '0';

        check_axi_stream(
                         net        => net,
                         axi_stream => C_AXIS_SLAVE,
                         expected   => v_slice_d,
                         tlast      => v_slice_lst,
                         tkeep      => v_slice_k,
                         tstrb      => v_slice_s,
                         tid        => c_tid,
                         tdest      => c_tdest,
                         tuser      => c_user,
                         blocking   => false
                       );
      end loop;
    end procedure send_and_expect_beat;

    variable v_tdata     : std_logic_vector(S_DATA_W - 1 downto 0);
    variable v_tkeep     : std_logic_vector(C_S_KEEP_W - 1 downto 0);
    variable v_tstrb     : std_logic_vector(C_S_KEEP_W - 1 downto 0);
    variable v_tlast     : std_logic;
    variable v_tid       : std_logic_vector(C_ID_W - 1 downto 0);
    variable v_tdest     : std_logic_vector(C_DEST_W - 1 downto 0);
    variable v_tuser     : std_logic_vector(C_USER_W - 1 downto 0);
    variable v_start_cyc : natural;
    variable v_elapsed   : natural;
    variable v_pkt_len   : natural;
    variable v_tot_out   : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      w_force_backpressure <= '0';
      w_clear_cnt          <= '0';
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. Reset state check
      --------------------------------------------------------------------------
      if run("test_reset_state") then
        rst <= '1';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(w_m_axis_tvalid, '0', "m_axis_tvalid must be 0 during reset");
        rst <= '0';
        wait until rising_edge(clk);

      --------------------------------------------------------------------------
      -- 2. Full-word zero-bubble throughput verification
      --------------------------------------------------------------------------
      elsif run("test_full_words_throughput") then
        if (MASTER_STALL_PCT = 0 and SLAVE_STALL_PCT = 0) then
          w_clear_cnt <= '1';
          wait until rising_edge(clk);
          w_clear_cnt <= '0';

          -- Send 8 full wide beats -> 8 * C_RATIO narrow beats back-to-back
          v_tot_out := 8 * C_RATIO;
          for i in 0 to 7 loop
            v_tdata := v_rnd.RandSlv(S_DATA_W);
            v_tkeep := (others => '1');
            v_tstrb := (others => '1');
            v_tlast := '1' when (i = 7) else '0';
            send_and_expect_beat(v_tdata, v_tkeep, v_tstrb, v_tlast, x"2", x"5", "00");
          end loop;

          wait until rising_edge(clk) and r_m_beat_cnt = 1;
          v_start_cyc := r_cycle_cnt;
          wait until rising_edge(clk) and r_m_beat_cnt = v_tot_out;
          v_elapsed   := r_cycle_cnt - v_start_cyc;
          wait_all_idle;

          -- 0 bubble cycles = (v_tot_out - 1) cycles between beat 1 and beat v_tot_out
          check_equal(v_elapsed, v_tot_out - 1, "Expected 0 bubble cycles (100% downsizer line rate)");
        else
          info("Skipping strict throughput check because random VC stalls are enabled.");
        end if;

      --------------------------------------------------------------------------
      -- 3. Exhaustive partial byte counts and trailing null-slice skipping
      --------------------------------------------------------------------------
      elsif run("test_all_partial_lengths_and_null_skip") then
        for nbytes in 1 to C_S_KEEP_W loop
          v_tdata := v_rnd.RandSlv(S_DATA_W);
          v_tkeep := make_le_keep(nbytes, C_S_KEEP_W);
          v_tstrb := v_rnd.RandSlv(C_S_KEEP_W) and v_tkeep;
          v_tid   := std_logic_vector(to_unsigned(nbytes mod (2 ** C_ID_W), C_ID_W));
          v_tdest := std_logic_vector(to_unsigned((nbytes + 3) mod (2 ** C_DEST_W), C_DEST_W));
          v_tuser := std_logic_vector(to_unsigned(nbytes mod 4, C_USER_W));

          send_and_expect_beat(v_tdata, v_tkeep, v_tstrb, '1', v_tid, v_tdest, v_tuser);
        end loop;
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 4. Empty frame, mid-packet partial AAD beat, and sparse non-trailing nulls
      --------------------------------------------------------------------------
      elsif run("test_empty_and_aad_partial_beats") then
        -- Truly empty 0-byte frame (keep = 0, last = 1) -> must emit 1 empty beat when SKIP_NULL_SLICES=true
        send_and_expect_beat(
          (S_DATA_W - 1 downto 0 => '0'),
          (C_S_KEEP_W - 1 downto 0 => '0'),
          (C_S_KEEP_W - 1 downto 0 => '0'),
          '1', x"1", x"1", "00"
        );

        -- Mid-packet partial AAD beat (tlast = 0, only lower bytes valid) followed by payload beat (tlast = 1)
        v_tdata := v_rnd.RandSlv(S_DATA_W);
        v_tkeep := make_le_keep(1, C_S_KEEP_W);
        send_and_expect_beat(v_tdata, v_tkeep, v_tkeep, '0', x"2", x"3", "01");

        v_tdata := v_rnd.RandSlv(S_DATA_W);
        v_tkeep := make_le_keep(C_S_KEEP_W - 1, C_S_KEEP_W);
        send_and_expect_beat(v_tdata, v_tkeep, v_tkeep, '1', x"2", x"3", "00");

        -- Sparse beat: slice 0 all-zero keep, highest slice non-zero -> must preserve slice 0
        v_tdata                                                := v_rnd.RandSlv(S_DATA_W);
        v_tkeep                                                := (others => '0');
        v_tkeep(C_S_KEEP_W - 1 downto C_S_KEEP_W - C_M_KEEP_W) := (others => '1');
        send_and_expect_beat(v_tdata, v_tkeep, v_tkeep, '1', x"4", x"5", "10");

        wait_all_idle;

      --------------------------------------------------------------------------
      -- 5. Randomized multi-packet stress under heavy backpressure
      --------------------------------------------------------------------------
      elsif run("test_backpressure_and_random_stress") then
        for pkt in 1 to 35 loop
          v_pkt_len := v_rnd.RandInt(1, 8);
          v_tid     := v_rnd.RandSlv(C_ID_W);
          v_tdest   := v_rnd.RandSlv(C_DEST_W);

          for b in 1 to v_pkt_len loop
            v_tdata := v_rnd.RandSlv(S_DATA_W);
            v_tlast := '1' when (b = v_pkt_len) else '0';
            if (b = 1 and v_pkt_len > 1) then
              -- Optional partial AAD beat
              v_tuser := "01";
              v_tkeep := make_le_keep(v_rnd.RandInt(1, C_S_KEEP_W), C_S_KEEP_W);
            elsif (v_tlast = '1') then
              v_tuser := "00";
              v_tkeep := make_le_keep(v_rnd.RandInt(0, C_S_KEEP_W), C_S_KEEP_W);
            else
              v_tuser := "00";
              v_tkeep := (others => '1');
            end if;
            v_tstrb := v_rnd.RandSlv(C_S_KEEP_W) and v_tkeep;
            send_and_expect_beat(v_tdata, v_tkeep, v_tstrb, v_tlast, v_tid, v_tdest, v_tuser);
          end loop;
        end loop;

        -- Periodic hard backpressure bursts
        for burst in 1 to 4 loop
          for i in 1 to 6 loop
            wait until rising_edge(clk);
          end loop;
          w_force_backpressure <= '1';
          for i in 1 to 7 loop
            wait until rising_edge(clk);
          end loop;
          w_force_backpressure <= '0';
        end loop;

        wait_all_idle;

      --------------------------------------------------------------------------
      -- 6. Mid-packet synchronous reset and clean recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_packet_reset_recovery") then
        w_force_backpressure <= '1';
        wait until rising_edge(clk);

        push_axi_stream(
          net        => net,
          axi_stream => C_AXIS_MASTER,
          tdata      => v_rnd.RandSlv(S_DATA_W),
          tlast      => '0',
          tkeep      => (C_S_KEEP_W - 1 downto 0 => '1'),
          tstrb      => (C_S_KEEP_W - 1 downto 0 => '1'),
          tid        => x"9",
          tdest      => x"4",
          tuser      => "01"
        );

        wait_until_idle(net, as_sync(C_AXIS_MASTER));
        wait until rising_edge(clk);
        check_equal(w_m_axis_tvalid, '1', "Output must be valid while unfolding wide beat");

        apply_reset(2);
        wait for 1 ns;
        check_equal(w_m_axis_tvalid, '0', "m_axis_tvalid must clear after mid-packet reset");

        w_force_backpressure <= '0';
        wait until rising_edge(clk);

        v_tdata := v_rnd.RandSlv(S_DATA_W);
        v_tkeep := make_le_keep(C_M_KEEP_W, C_S_KEEP_W);
        send_and_expect_beat(v_tdata, v_tkeep, v_tkeep, '1', x"5", x"6", "00");
        wait_all_idle;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 5 ms);

end architecture tb;
