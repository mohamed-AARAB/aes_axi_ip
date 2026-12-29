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

entity tb_axis_register is
  generic (
    RUNNER_CFG       : string;
    REG_TYPE         : natural  := 2;
    DATA_W           : positive := 32;
    KEEP_EN          : boolean  := true;
    STRB_EN          : boolean  := true;
    LAST_EN          : boolean  := true;
    ID_EN            : boolean  := true;
    DEST_EN          : boolean  := true;
    USER_EN          : boolean  := true;
    ID_W             : positive := 4;
    DEST_W           : positive := 4;
    USER_W           : positive := 4;
    MASTER_STALL_PCT : natural  := 0;
    SLAVE_STALL_PCT  : natural  := 0
  );
end entity tb_axis_register;

architecture tb of tb_axis_register is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_KEEP_W     : positive := DATA_W / 8;

  -- VUnit AXI4-Stream VC handles
  constant C_MASTER_STALL : stall_config_t := new_stall_config(
                                                               stall_probability => real(MASTER_STALL_PCT) / 100.0,
                                                               min_stall_cycles  => 1,
                                                               max_stall_cycles  => 5
                                                             );

  constant C_SLAVE_STALL : stall_config_t := new_stall_config(
                                                              stall_probability => real(SLAVE_STALL_PCT) / 100.0,
                                                              min_stall_cycles  => 1,
                                                              max_stall_cycles  => 5
                                                            );

  constant C_AXIS_MASTER : axi_stream_master_t := new_axi_stream_master(
                                                                        data_length  => DATA_W,
                                                                        stall_config => C_MASTER_STALL,
                                                                        id_length    => ID_W,
                                                                        dest_length  => DEST_W,
                                                                        user_length  => USER_W
                                                                      );

  constant C_AXIS_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                     data_length  => DATA_W,
                                                                     stall_config => C_SLAVE_STALL,
                                                                     id_length    => ID_W,
                                                                     dest_length  => DEST_W,
                                                                     user_length  => USER_W
                                                                   );

  constant C_S_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => DATA_W,
                                                                                          id_length   => ID_W,
                                                                                          dest_length => DEST_W,
                                                                                          user_length => USER_W,
                                                                                          max_waits   => 100
                                                                                        );

  constant C_M_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => DATA_W,
                                                                                          id_length   => ID_W,
                                                                                          dest_length => DEST_W,
                                                                                          user_length => USER_W,
                                                                                          max_waits   => 100
                                                                                        );

  -- Clock and reset
  signal clk     : std_logic := '0';
  signal rst     : std_logic := '1';
  signal w_rst_n : std_logic;

  -- Sink side (VC Master -> DUT)
  signal w_s_axis_tdata  : std_logic_vector(DATA_W - 1 downto 0);
  signal w_s_axis_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_s_axis_tstrb  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_s_axis_tvalid : std_logic;
  signal w_s_axis_tready : std_logic;
  signal w_s_axis_tlast  : std_logic;
  signal w_s_axis_tid    : std_logic_vector(ID_W - 1 downto 0);
  signal w_s_axis_tdest  : std_logic_vector(DEST_W - 1 downto 0);
  signal w_s_axis_tuser  : std_logic_vector(USER_W - 1 downto 0);

  -- Source side (DUT -> VC Slave)
  signal w_m_axis_tdata  : std_logic_vector(DATA_W - 1 downto 0);
  signal w_m_axis_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_m_axis_tstrb  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_m_axis_tvalid : std_logic;
  signal w_m_axis_tready : std_logic;
  signal w_m_axis_tlast  : std_logic;
  signal w_m_axis_tid    : std_logic_vector(ID_W - 1 downto 0);
  signal w_m_axis_tdest  : std_logic_vector(DEST_W - 1 downto 0);
  signal w_m_axis_tuser  : std_logic_vector(USER_W - 1 downto 0);

  -- Backpressure override for targeted skid-buffer & reset tests
  signal w_force_backpressure : std_logic := '0';
  signal w_vc_m_axis_tvalid   : std_logic;
  signal w_vc_m_axis_tready   : std_logic;

  -- Performance counters
  signal r_cycle_cnt  : natural   := 0;
  signal r_s_beat_cnt : natural   := 0;
  signal r_m_beat_cnt : natural   := 0;
  signal w_clear_cnt  : std_logic := '0';

begin

  clk     <= not clk after C_CLK_PERIOD / 2;
  w_rst_n <= not rst;

  -- Gate m_axis handshake cleanly when forcing manual backpressure
  w_m_axis_tready    <= w_vc_m_axis_tready and (not w_force_backpressure);
  w_vc_m_axis_tvalid <= w_m_axis_tvalid    and (not w_force_backpressure);

  ------------------------------------------------------------------------------
  -- DUT
  ------------------------------------------------------------------------------
  u_dut : entity work.axis_register(rtl)
    generic map (
      REG_TYPE => REG_TYPE,
      DATA_W   => DATA_W,
      KEEP_EN  => KEEP_EN,
      KEEP_W   => C_KEEP_W,
      STRB_EN  => STRB_EN,
      LAST_EN  => LAST_EN,
      ID_EN    => ID_EN,
      ID_W     => ID_W,
      DEST_EN  => DEST_EN,
      DEST_W   => DEST_W,
      USER_EN  => USER_EN,
      USER_W   => USER_W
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

  ------------------------------------------------------------------------------
  -- VUnit Verification Components
  ------------------------------------------------------------------------------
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
      -- Close VUnit check_stable windows cleanly when synchronous reset aborts a stalled beat
      tready => w_s_axis_tready or rst,
      tdata  => w_s_axis_tdata,
      tlast  => w_s_axis_tlast,
      tkeep  => w_s_axis_tkeep,
      tstrb  => w_s_axis_tstrb,
      tid    => w_s_axis_tid,
      tdest  => w_s_axis_tdest,
      tuser  => w_s_axis_tuser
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

  ------------------------------------------------------------------------------
  -- Beat & Cycle Monitor
  ------------------------------------------------------------------------------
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

  ------------------------------------------------------------------------------
  -- Main Test Sequencer
  ------------------------------------------------------------------------------
  p_main : process is
    variable v_rnd : randomptype;

    -- Helper: push one beat and queue its expected masked output
    procedure send_and_expect (
      constant c_tdata : std_logic_vector(DATA_W - 1 downto 0);
      constant c_tkeep : std_logic_vector(C_KEEP_W - 1 downto 0);
      constant c_tstrb : std_logic_vector(C_KEEP_W - 1 downto 0);
      constant c_tlast : std_logic;
      constant c_tid   : std_logic_vector(ID_W - 1 downto 0);
      constant c_tdest : std_logic_vector(DEST_W - 1 downto 0);
      constant c_tuser : std_logic_vector(USER_W - 1 downto 0)
    ) is
      variable v_exp_tkeep : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_exp_tstrb : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_exp_tlast : std_logic;
      variable v_exp_tid   : std_logic_vector(ID_W - 1 downto 0);
      variable v_exp_tdest : std_logic_vector(DEST_W - 1 downto 0);
      variable v_exp_tuser : std_logic_vector(USER_W - 1 downto 0);
    begin
      -- Compute expected sideband masking per RTL generics
      if (KEEP_EN) then
        v_exp_tkeep := c_tkeep;
      else
        v_exp_tkeep := (others => '1');
      end if;

      if (STRB_EN) then
        v_exp_tstrb := c_tstrb;
      else
        v_exp_tstrb := v_exp_tkeep;
      end if;

      if (LAST_EN) then
        v_exp_tlast := c_tlast;
      else
        v_exp_tlast := '1';
      end if;

      if (ID_EN) then
        v_exp_tid := c_tid;
      else
        v_exp_tid := (others => '0');
      end if;

      if (DEST_EN) then
        v_exp_tdest := c_tdest;
      else
        v_exp_tdest := (others => '0');
      end if;

      if (USER_EN) then
        v_exp_tuser := c_tuser;
      else
        v_exp_tuser := (others => '0');
      end if;

      push_axi_stream(
                      net        => net,
                      axi_stream => C_AXIS_MASTER,
                      tdata      => c_tdata,
                      tlast      => c_tlast,
                      tkeep      => c_tkeep,
                      tstrb      => c_tstrb,
                      tid        => c_tid,
                      tdest      => c_tdest,
                      tuser      => c_tuser
                    );

      check_axi_stream(
                       net        => net,
                       axi_stream => C_AXIS_SLAVE,
                       expected   => c_tdata,
                       tlast      => v_exp_tlast,
                       tkeep      => v_exp_tkeep,
                       tstrb      => v_exp_tstrb,
                       tid        => v_exp_tid,
                       tdest      => v_exp_tdest,
                       tuser      => v_exp_tuser,
                       blocking   => false
                     );
    end procedure send_and_expect;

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

    variable v_tdata     : std_logic_vector(DATA_W - 1 downto 0);
    variable v_tkeep     : std_logic_vector(C_KEEP_W - 1 downto 0);
    variable v_tstrb     : std_logic_vector(C_KEEP_W - 1 downto 0);
    variable v_tlast     : std_logic;
    variable v_tid       : std_logic_vector(ID_W - 1 downto 0);
    variable v_tdest     : std_logic_vector(DEST_W - 1 downto 0);
    variable v_tuser     : std_logic_vector(USER_W - 1 downto 0);
    variable v_start_cyc : natural;
    variable v_elapsed   : natural;
    variable v_pkt_len   : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop

      w_force_backpressure <= '0';
      w_clear_cnt          <= '0';
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. Reset State Check
      --------------------------------------------------------------------------
      if run("test_reset_state") then
        rst <= '1';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(w_m_axis_tvalid, '0', "m_axis_tvalid must be 0 under reset");
        if (REG_TYPE >= 1) then
          check_equal(w_s_axis_tready, '0', "s_axis_tready must be 0 under reset for registered modes");
        end if;
        rst <= '0';
        wait until rising_edge(clk);

      --------------------------------------------------------------------------
      -- 2. Single Beat & Sideband Masking Check
      --------------------------------------------------------------------------
      elsif run("test_single_beat_and_sidebands") then
        v_tdata := v_rnd.RandSlv(DATA_W);
        v_tkeep := v_rnd.RandSlv(C_KEEP_W);
        -- AXI4-Stream rule 20: TSTRB cannot be '1' where TKEEP is '0'
        v_tstrb := v_rnd.RandSlv(C_KEEP_W) and v_tkeep;
        v_tlast := '0'; -- Intentionally '0' to verify LAST_EN=false forces '1'
        v_tid   := (others => '1');
        v_tdest := (others => '1');
        v_tuser := (others => '1');

        send_and_expect(v_tdata, v_tkeep, v_tstrb, v_tlast, v_tid, v_tdest, v_tuser);
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 3. Back-to-Back Throughput / Bubble-Cycle Verification
      --------------------------------------------------------------------------
      elsif run("test_back_to_back_throughput") then
        -- Meaningful only when no artificial VC stalls are configured
        if (MASTER_STALL_PCT = 0 and SLAVE_STALL_PCT = 0) then
          w_clear_cnt <= '1';
          wait until rising_edge(clk);
          w_clear_cnt <= '0';

          -- Keep TID/TDEST constant per packet per AXI4-Stream rule 9 (4 packets of 8 beats)
          for i in 0 to 31 loop
            v_tdata := std_logic_vector(to_unsigned(i + 16#A0#, DATA_W));
            v_tkeep := (others => '1');
            v_tstrb := (others => '1');
            v_tlast := '1' when ((i mod 8) = 7) else '0';
            v_tid   := std_logic_vector(to_unsigned((i / 8) mod (2 ** ID_W), ID_W));
            v_tdest := std_logic_vector(to_unsigned((i / 8) mod (2 ** DEST_W), DEST_W));
            v_tuser := std_logic_vector(to_unsigned(i mod (2 ** USER_W), USER_W));
            send_and_expect(v_tdata, v_tkeep, v_tstrb, v_tlast, v_tid, v_tdest, v_tuser);
          end loop;

          -- Measure exact cycles from first output beat to 32nd output beat (both registered)
          wait until rising_edge(clk) and r_m_beat_cnt = 1;
          v_start_cyc := r_cycle_cnt;
          wait until rising_edge(clk) and r_m_beat_cnt = 32;
          v_elapsed   := r_cycle_cnt - v_start_cyc;

          wait_all_idle;

          if (REG_TYPE = 0 or REG_TYPE >= 2) then
            -- 32 beats with 0 bubble cycles = 31 cycles between beat 1 and beat 32
            check_equal(v_elapsed, 31, "Expected 0 bubble cycles (100% throughput)");
          else
            -- REG_TYPE = 1 inserts 1 bubble cycle per beat = 62 cycles between beat 1 and beat 32
            check_equal(v_elapsed, 62, "Expected 1 bubble cycle per beat (50% throughput) for REG_TYPE=1");
          end if;
        else
          info("Skipping strict throughput check because random VC stalls are enabled.");
        end if;

      --------------------------------------------------------------------------
      -- 4. Targeted Skid-Buffer Backpressure Exercise
      --------------------------------------------------------------------------
      elsif run("test_skid_backpressure") then
        -- Queue 16 beats (2 packets of 8 beats with constant TID/TDEST per packet)
        for i in 0 to 15 loop
          if (i = 0 or i = 8) then
            v_tid   := v_rnd.RandSlv(ID_W);
            v_tdest := v_rnd.RandSlv(DEST_W);
          end if;
          v_tdata := std_logic_vector(to_unsigned(16#100# + i, DATA_W));
          v_tkeep := v_rnd.RandSlv(C_KEEP_W);
          v_tstrb := v_rnd.RandSlv(C_KEEP_W) and v_tkeep;
          v_tlast := '1' when (i = 7 or i = 15) else '0';
          v_tuser := v_rnd.RandSlv(USER_W);
          send_and_expect(v_tdata, v_tkeep, v_tstrb, v_tlast, v_tid, v_tdest, v_tuser);
        end loop;

        -- Wait until 3 beats pass, then assert hard backpressure for 6 cycles
        wait until rising_edge(clk) and r_m_beat_cnt = 3;
        w_force_backpressure <= '1';
        for i in 1 to 6 loop
          wait until rising_edge(clk);
        end loop;

        -- Release for 1 cycle, then stall again for 4 cycles (tests rapid skid fill/drain)
        w_force_backpressure <= '0';
        wait until rising_edge(clk);
        w_force_backpressure <= '1';
        for i in 1 to 4 loop
          wait until rising_edge(clk);
        end loop;

        w_force_backpressure <= '0';
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 5. Randomized Multi-Packet Stress Test
      --------------------------------------------------------------------------
      elsif run("test_random_stress") then
        for pkt in 1 to 20 loop
          v_pkt_len := v_rnd.RandInt(1, 25);
          v_tid     := v_rnd.RandSlv(ID_W);
          v_tdest   := v_rnd.RandSlv(DEST_W);
          for beat in 1 to v_pkt_len loop
            v_tdata := v_rnd.RandSlv(DATA_W);
            v_tkeep := v_rnd.RandSlv(C_KEEP_W);
            v_tstrb := v_rnd.RandSlv(C_KEEP_W) and v_tkeep;
            v_tlast := '1' when beat = v_pkt_len else '0';
            v_tuser := v_rnd.RandSlv(USER_W);
            send_and_expect(v_tdata, v_tkeep, v_tstrb, v_tlast, v_tid, v_tdest, v_tuser);
          end loop;
        end loop;
        wait_all_idle;

      --------------------------------------------------------------------------
      -- 6. Mid-Burst Synchronous Reset & Recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_burst_reset_recovery") then
        if (REG_TYPE >= 1) then
          -- Block output so DUT latches data internally (output reg + temp skid reg)
          w_force_backpressure <= '1';
          wait until rising_edge(clk);

          -- Push enough beats to completely fill internal registers
          for i in 1 to REG_TYPE loop
            push_axi_stream(
                            net        => net,
                            axi_stream => C_AXIS_MASTER,
                            tdata      => std_logic_vector(to_unsigned(16#DEAD# + i, DATA_W)),
                            tlast      => '0'
                          );
          end loop;

          wait_until_idle(net, as_sync(C_AXIS_MASTER));
          wait until rising_edge(clk);
          check_equal(w_m_axis_tvalid, '1', "Output register should hold valid data before reset");
          check_equal(w_s_axis_tready, '0', "Input should be backpressured when internal regs are full");

          -- Flush via synchronous reset
          apply_reset(2);
          wait for 1 ns;
          check_equal(w_m_axis_tvalid, '0', "m_axis_tvalid must clear after mid-burst reset");

          -- Release backpressure and confirm clean recovery with a fresh sentinel beat
          w_force_backpressure <= '0';
          wait until rising_edge(clk);

          v_tdata := std_logic_vector(to_unsigned(16#5A#, DATA_W));
          send_and_expect(v_tdata, (others => '1'), (others => '1'), '1', (others => '0'), (others => '0'), (others => '0'));
          wait_all_idle;
        else
          info("Skipping internal register flush test for REG_TYPE=0 (bypass).");
        end if;
      end if;

    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 2 ms);

end architecture tb;
