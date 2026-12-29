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

entity tb_axis_upsizer is
  generic (
    RUNNER_CFG           : string;
    S_DATA_W             : positive := 32;
    M_DATA_W             : positive := 128;
    STRB_EN              : boolean  := true;
    FLUSH_ON_USER_CHANGE : boolean  := true;
    MASTER_STALL_PCT     : natural  := 0;
    SLAVE_STALL_PCT      : natural  := 0
  );
end entity tb_axis_upsizer;

architecture tb of tb_axis_upsizer is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_S_KEEP_W   : positive := S_DATA_W / 8;
  constant C_M_KEEP_W   : positive := M_DATA_W / 8;
  constant C_RATIO      : positive := M_DATA_W / S_DATA_W;
  constant C_ID_W       : positive := 4;
  constant C_DEST_W     : positive := 4;
  constant C_USER_W     : positive := 2;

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

  type s_data_arr_t is array(natural range <>) of std_logic_vector(S_DATA_W - 1 downto 0);
  type s_keep_arr_t is array(natural range <>) of std_logic_vector(C_S_KEEP_W - 1 downto 0);
  type user_arr_t is array(natural range <>) of std_logic_vector(C_USER_W - 1 downto 0);

begin

  clk     <= not clk after C_CLK_PERIOD / 2;
  w_rst_n <= not rst;

  w_m_axis_tready    <= w_vc_m_axis_tready and (not w_force_backpressure);
  w_vc_m_axis_tvalid <= w_m_axis_tvalid    and (not w_force_backpressure);

  u_dut : entity work.axis_upsizer(rtl)
    generic map (
      S_DATA_W             => S_DATA_W,
      M_DATA_W             => M_DATA_W,
      KEEP_EN              => true,
      STRB_EN              => STRB_EN,
      LAST_EN              => true,
      ID_EN                => true,
      ID_W                 => C_ID_W,
      DEST_EN              => true,
      DEST_W               => C_DEST_W,
      USER_EN              => true,
      USER_W               => C_USER_W,
      FLUSH_ON_USER_CHANGE => FLUSH_ON_USER_CHANGE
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

    -- Golden reference upsizer model: pushes narrow packet and enqueues exact expected wide beats
    procedure send_and_expect_packet (
      constant c_data  : s_data_arr_t;
      constant c_keep  : s_keep_arr_t;
      constant c_strb  : s_keep_arr_t;
      constant c_user  : user_arr_t;
      constant c_tid   : std_logic_vector(C_ID_W - 1 downto 0);
      constant c_tdest : std_logic_vector(C_DEST_W - 1 downto 0)
    ) is
      variable v_acc_data : std_logic_vector(M_DATA_W - 1 downto 0)   := (others => '0');
      variable v_acc_keep : std_logic_vector(C_M_KEEP_W - 1 downto 0) := (others => '0');
      variable v_acc_strb : std_logic_vector(C_M_KEEP_W - 1 downto 0) := (others => '0');
      variable v_acc_user : std_logic_vector(C_USER_W - 1 downto 0)   := (others => '0');
      variable v_acc_idx  : natural                                   := 0;
      variable v_eff_strb : std_logic_vector(C_S_KEEP_W - 1 downto 0);
      variable v_is_last  : std_logic;
    begin
      for i in c_data'range loop
        v_is_last := '1' when (i = c_data'high) else '0';
        if (STRB_EN) then
          v_eff_strb := c_strb(i);
        else
          v_eff_strb := c_keep(i);
        end if;

        push_axi_stream(
                        net        => net,
                        axi_stream => C_AXIS_MASTER,
                        tdata      => c_data(i),
                        tlast      => v_is_last,
                        tkeep      => c_keep(i),
                        tstrb      => c_strb(i),
                        tid        => c_tid,
                        tdest      => c_tdest,
                        tuser      => c_user(i)
                      );

        -- Model flush-on-user-change boundary
        if (FLUSH_ON_USER_CHANGE and (v_acc_idx > 0) and (c_user(i) /= v_acc_user)) then
          check_axi_stream(
                           net        => net,
                           axi_stream => C_AXIS_SLAVE,
                           expected   => v_acc_data,
                           tlast      => '0',
                           tkeep      => v_acc_keep,
                           tstrb      => v_acc_strb,
                           tid        => c_tid,
                           tdest      => c_tdest,
                           tuser      => v_acc_user,
                           blocking   => false
                         );
          v_acc_data := (others => '0');
          v_acc_keep := (others => '0');
          v_acc_strb := (others => '0');
          v_acc_idx  := 0;
        end if;

        if (v_acc_idx = 0) then
          v_acc_data := (others => '0');
          v_acc_keep := (others => '0');
          v_acc_strb := (others => '0');
          v_acc_user := c_user(i);
        end if;

        v_acc_data((v_acc_idx + 1) * S_DATA_W - 1 downto v_acc_idx * S_DATA_W)     := c_data(i);
        v_acc_keep((v_acc_idx + 1) * C_S_KEEP_W - 1 downto v_acc_idx * C_S_KEEP_W) := c_keep(i);
        v_acc_strb((v_acc_idx + 1) * C_S_KEEP_W - 1 downto v_acc_idx * C_S_KEEP_W) := v_eff_strb;

        if ((v_acc_idx = C_RATIO - 1) or (v_is_last = '1')) then
          check_axi_stream(
                           net        => net,
                           axi_stream => C_AXIS_SLAVE,
                           expected   => v_acc_data,
                           tlast      => v_is_last,
                           tkeep      => v_acc_keep,
                           tstrb      => v_acc_strb,
                           tid        => c_tid,
                           tdest      => c_tdest,
                           tuser      => v_acc_user,
                           blocking   => false
                         );
          v_acc_idx := 0;
        else
          v_acc_idx := v_acc_idx + 1;
        end if;
      end loop;
    end procedure send_and_expect_packet;

    variable v_start_cyc : natural;
    variable v_elapsed   : natural;
    variable v_n_beats   : natural;
    variable v_rem_bytes : natural;
    variable v_tid       : std_logic_vector(C_ID_W - 1 downto 0);
    variable v_tdest     : std_logic_vector(C_DEST_W - 1 downto 0);
    variable v_aad_beats : natural;
    variable v_pay_beats : natural;
    variable v_pkt_len   : natural;
    variable v_cur_user  : std_logic_vector(C_USER_W - 1 downto 0);

    variable v_buf_data : s_data_arr_t(0 to 8 * C_RATIO + 16);
    variable v_buf_keep : s_keep_arr_t(0 to 8 * C_RATIO + 16);
    variable v_buf_strb : s_keep_arr_t(0 to 8 * C_RATIO + 16);
    variable v_buf_user : user_arr_t(0 to 8 * C_RATIO + 16);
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

          -- Send 8 full wide words (= 8 * C_RATIO narrow beats) back-to-back
          v_n_beats := 8 * C_RATIO;
          v_tid     := x"3";
          v_tdest   := x"a";
          for i in 0 to v_n_beats - 1 loop
            v_buf_data(i) := std_logic_vector(to_unsigned(16#10# + i, S_DATA_W));
            v_buf_keep(i) := (others => '1');
            v_buf_strb(i) := (others => '1');
            v_buf_user(i) := "00";
          end loop;
          send_and_expect_packet(
                                 v_buf_data(0 to v_n_beats - 1),
                                 v_buf_keep(0 to v_n_beats - 1),
                                 v_buf_strb(0 to v_n_beats - 1),
                                 v_buf_user(0 to v_n_beats - 1),
                                 v_tid,
                                 v_tdest
                               );

          wait until rising_edge(clk) and r_m_beat_cnt = 1;
          v_start_cyc := r_cycle_cnt;
          wait until rising_edge(clk) and r_m_beat_cnt = 8;
          v_elapsed   := r_cycle_cnt - v_start_cyc;
          wait_all_idle;

          -- 8 wide words with 0 bubbles = 7 * C_RATIO cycles between output beat 1 and beat 8
          check_equal(v_elapsed, 7 * C_RATIO, "Expected 0 bubble cycles (100% upsizer line rate)");
        else
          info("Skipping strict throughput check because random VC stalls are enabled.");
        end if;

      --------------------------------------------------------------------------
      -- 3. Exhaustive partial byte lengths (1 byte through 2 full wide words + 3 bytes)
      --------------------------------------------------------------------------
      elsif run("test_all_partial_lengths") then
        for total_bytes in 1 to (2 * C_M_KEEP_W + 3) loop
          v_n_beats := (total_bytes + C_S_KEEP_W - 1) / C_S_KEEP_W;
          v_tid     := std_logic_vector(to_unsigned(total_bytes mod (2 ** C_ID_W), C_ID_W));
          v_tdest   := std_logic_vector(to_unsigned((total_bytes + 5) mod (2 ** C_DEST_W), C_DEST_W));

          for i in 0 to v_n_beats - 1 loop
            v_buf_data(i) := v_rnd.RandSlv(S_DATA_W);
            if (i = v_n_beats - 1) then
              v_rem_bytes   := total_bytes - i * C_S_KEEP_W;
              v_buf_keep(i) := make_le_keep(v_rem_bytes, C_S_KEEP_W);
            else
              v_buf_keep(i) := (others => '1');
            end if;
            v_buf_strb(i) := v_rnd.RandSlv(C_S_KEEP_W) and v_buf_keep(i);
            v_buf_user(i) := "00";
          end loop;

          send_and_expect_packet(
                                 v_buf_data(0 to v_n_beats - 1),
                                 v_buf_keep(0 to v_n_beats - 1),
                                 v_buf_strb(0 to v_n_beats - 1),
                                 v_buf_user(0 to v_n_beats - 1),
                                 v_tid,
                                 v_tdest
                               );
        end loop;
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 4. Empty frames and back-to-back single-beat packets
      --------------------------------------------------------------------------
      elsif run("test_empty_and_single_beat_packets") then
        -- Empty 0-byte frame (tkeep = 0, tlast = 1)
        v_buf_data(0) := (others => '0');
        v_buf_keep(0) := (others => '0');
        v_buf_strb(0) := (others => '0');
        v_buf_user(0) := "00";
        send_and_expect_packet(v_buf_data(0 to 0), v_buf_keep(0 to 0), v_buf_strb(0 to 0), v_buf_user(0 to 0), x"1", x"2");

        -- 8 back-to-back single narrow beat packets (every beat has tlast = '1')
        for p in 0 to 7 loop
          v_buf_data(0) := v_rnd.RandSlv(S_DATA_W);
          v_buf_keep(0) := make_le_keep((p mod C_S_KEEP_W) + 1, C_S_KEEP_W);
          v_buf_strb(0) := v_buf_keep(0);
          v_buf_user(0) := std_logic_vector(to_unsigned(p mod 4, C_USER_W));
          send_and_expect_packet(
                                 v_buf_data(0 to 0),
                                 v_buf_keep(0 to 0),
                                 v_buf_strb(0 to 0),
                                 v_buf_user(0 to 0),
                                 std_logic_vector(to_unsigned(p, C_ID_W)),
                                 std_logic_vector(to_unsigned(15 - p, C_DEST_W))
                               );
        end loop;
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 5. GCM-style AAD -> Payload boundary flush (FLUSH_ON_USER_CHANGE)
      --------------------------------------------------------------------------
      elsif run("test_flush_on_user_change") then
        -- Sweep AAD lengths from 1 to C_RATIO + 2 narrow beats, followed by 1 to C_RATIO + 1 payload beats
        for aad_len in 1 to C_RATIO + 2 loop
          for pay_len in 1 to C_RATIO + 1 loop
            v_n_beats := aad_len + pay_len;
            v_tid     := std_logic_vector(to_unsigned((aad_len + pay_len) mod (2 ** C_ID_W), C_ID_W));
            v_tdest   := std_logic_vector(to_unsigned(aad_len mod (2 ** C_DEST_W), C_DEST_W));

            for i in 0 to aad_len - 1 loop
              v_buf_data(i) := v_rnd.RandSlv(S_DATA_W);
              if (i = aad_len - 1) then
                v_buf_keep(i) := make_le_keep((aad_len mod C_S_KEEP_W) + 1, C_S_KEEP_W);
              else
                v_buf_keep(i) := (others => '1');
              end if;
              v_buf_strb(i) := v_buf_keep(i);
              v_buf_user(i) := "01";                                                                                                -- AAD segment
            end loop;

            for i in 0 to pay_len - 1 loop
              v_buf_data(aad_len + i) := v_rnd.RandSlv(S_DATA_W);
              if (i = pay_len - 1) then
                v_buf_keep(aad_len + i) := make_le_keep((pay_len mod C_S_KEEP_W) + 1, C_S_KEEP_W);
              else
                v_buf_keep(aad_len + i) := (others => '1');
              end if;
              v_buf_strb(aad_len + i) := v_buf_keep(aad_len + i);
              v_buf_user(aad_len + i) := "00";                                                                                      -- Payload segment
            end loop;

            send_and_expect_packet(
                                   v_buf_data(0 to v_n_beats - 1),
                                   v_buf_keep(0 to v_n_beats - 1),
                                   v_buf_strb(0 to v_n_beats - 1),
                                   v_buf_user(0 to v_n_beats - 1),
                                   v_tid,
                                   v_tdest
                                 );
          end loop;
          wait_all_idle;
        end loop;

      --------------------------------------------------------------------------
      -- 6. Randomized multi-packet stress under heavy backpressure
      --------------------------------------------------------------------------
      elsif run("test_backpressure_and_random_stress") then
        for pkt in 1 to 35 loop
          v_aad_beats := v_rnd.RandInt(0, C_RATIO * 2 + 1);
          v_pay_beats := v_rnd.RandInt(0, C_RATIO * 3 + 1);
          v_pkt_len   := v_aad_beats + v_pay_beats;
          v_tid       := v_rnd.RandSlv(C_ID_W);
          v_tdest     := v_rnd.RandSlv(C_DEST_W);

          if (v_pkt_len = 0) then
            v_buf_data(0) := (others => '0');
            v_buf_keep(0) := (others => '0');
            v_buf_strb(0) := (others => '0');
            v_buf_user(0) := "00";
            send_and_expect_packet(v_buf_data(0 to 0), v_buf_keep(0 to 0), v_buf_strb(0 to 0), v_buf_user(0 to 0), v_tid, v_tdest);
          else
            for i in 0 to v_pkt_len - 1 loop
              v_buf_data(i) := v_rnd.RandSlv(S_DATA_W);
              if (i < v_aad_beats) then
                v_cur_user := "01";
                if (i = v_aad_beats - 1) then
                  v_buf_keep(i) := make_le_keep(v_rnd.RandInt(1, C_S_KEEP_W), C_S_KEEP_W);
                else
                  v_buf_keep(i) := (others => '1');
                end if;
              else
                v_cur_user := "00";
                if (i = v_pkt_len - 1) then
                  v_buf_keep(i) := make_le_keep(v_rnd.RandInt(1, C_S_KEEP_W), C_S_KEEP_W);
                else
                  v_buf_keep(i) := (others => '1');
                end if;
              end if;
              v_buf_strb(i) := v_rnd.RandSlv(C_S_KEEP_W) and v_buf_keep(i);
              v_buf_user(i) := v_cur_user;
            end loop;

            send_and_expect_packet(
                                   v_buf_data(0 to v_pkt_len - 1),
                                   v_buf_keep(0 to v_pkt_len - 1),
                                   v_buf_strb(0 to v_pkt_len - 1),
                                   v_buf_user(0 to v_pkt_len - 1),
                                   v_tid,
                                   v_tdest
                                 );
          end if;
        end loop;

        -- Inject periodic hard backpressure bursts mid-stream
        for burst in 1 to 4 loop
          for i in 1 to 5 loop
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
      -- 7. Mid-packet synchronous reset and clean recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_packet_reset_recovery") then
        w_force_backpressure <= '1';
        wait until rising_edge(clk);

        -- Fill output register (1 full wide beat) + partial accumulator (1 slice)
        for i in 0 to C_RATIO loop
          push_axi_stream(
            net        => net,
            axi_stream => C_AXIS_MASTER,
            tdata      => std_logic_vector(to_unsigned(16#55# + i, S_DATA_W)),
            tlast      => '0',
            tkeep      => (C_S_KEEP_W - 1 downto 0 => '1'),
            tstrb      => (C_S_KEEP_W - 1 downto 0 => '1'),
            tid        => x"7",
            tdest      => x"2",
            tuser      => "01"
          );
        end loop;

        wait_until_idle(net, as_sync(C_AXIS_MASTER));
        wait until rising_edge(clk);
        check_equal(w_m_axis_tvalid, '1', "Output register should hold valid beat before reset");

        apply_reset(2);
        wait for 1 ns;
        check_equal(w_m_axis_tvalid, '0', "m_axis_tvalid must clear after mid-packet reset");

        -- Release backpressure and confirm fresh packet passes cleanly with no stale accumulator data
        w_force_backpressure <= '0';
        wait until rising_edge(clk);

        v_buf_data(0) := std_logic_vector(to_unsigned(16#AB#, S_DATA_W));
        v_buf_keep(0) := (others => '1');
        v_buf_strb(0) := (others => '1');
        v_buf_user(0) := "00";
        -- Use same TID (x"7") so VUnit rule 9 observes stream 7 cleanly terminated after reset
        send_and_expect_packet(v_buf_data(0 to 0), v_buf_keep(0 to 0), v_buf_strb(0 to 0), v_buf_user(0 to 0), x"7", x"2");
        wait_all_idle;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 5 ms);

end architecture tb;
