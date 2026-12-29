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

entity tb_axis_aad_tagger is
  generic (
    RUNNER_CFG       : string;
    G_AXIS_DATA_W    : positive := 128;
    MASTER_STALL_PCT : natural  := 0;
    SLAVE_STALL_PCT  : natural  := 0
  );
end entity tb_axis_aad_tagger;

architecture tb of tb_axis_aad_tagger is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_KEEP_W     : positive := G_AXIS_DATA_W / 8;
  constant C_AXI_ADDR_W : positive := 4;
  constant C_USER_W     : positive := 1;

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
                                                                        data_length  => G_AXIS_DATA_W,
                                                                        stall_config => C_MASTER_STALL
                                                                      );

  constant C_AXIS_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                     data_length  => G_AXIS_DATA_W,
                                                                     stall_config => C_SLAVE_STALL,
                                                                     user_length  => C_USER_W
                                                                   );

  constant C_S_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => G_AXIS_DATA_W,
                                                                                          max_waits   => 300
                                                                                        );

  constant C_M_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => G_AXIS_DATA_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 300
                                                                                        );

  signal aclk    : std_logic := '0';
  signal aresetn : std_logic := '0';

  -- AXI4-Lite control interface
  signal w_awaddr  : std_logic_vector(C_AXI_ADDR_W - 1 downto 0) := (others => '0');
  signal w_awprot  : std_logic_vector(2 downto 0)                := (others => '0');
  signal w_awvalid : std_logic                                   := '0';
  signal w_awready : std_logic;
  signal w_wdata   : std_logic_vector(31 downto 0)               := (others => '0');
  signal w_wstrb   : std_logic_vector(3 downto 0)                := (others => '0');
  signal w_wvalid  : std_logic                                   := '0';
  signal w_wready  : std_logic;
  signal w_bresp   : std_logic_vector(1 downto 0);
  signal w_bvalid  : std_logic;
  signal w_bready  : std_logic                                   := '0';
  signal w_araddr  : std_logic_vector(C_AXI_ADDR_W - 1 downto 0) := (others => '0');
  signal w_arprot  : std_logic_vector(2 downto 0)                := (others => '0');
  signal w_arvalid : std_logic                                   := '0';
  signal w_arready : std_logic;
  signal w_rdata   : std_logic_vector(31 downto 0);
  signal w_rresp   : std_logic_vector(1 downto 0);
  signal w_rvalid  : std_logic;
  signal w_rready  : std_logic                                   := '0';

  -- AXI4-Stream slave (input to DUT)
  signal w_s_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_s_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_s_tstrb  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_s_tvalid : std_logic;
  signal w_s_tready : std_logic;
  signal w_s_tlast  : std_logic;

  -- AXI4-Stream master (output from DUT)
  signal w_m_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_m_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal w_m_tvalid : std_logic;
  signal w_m_tready : std_logic;
  signal w_m_tlast  : std_logic;
  signal w_m_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  type byte_arr_t is array(natural range <>) of std_logic_vector(7 downto 0);

begin

  aclk <= not aclk after C_CLK_PERIOD / 2;

  u_dut : entity work.axis_aad_tagger(rtl)
    generic map (
      G_AXIS_DATA_W => G_AXIS_DATA_W,
      G_AXI_ADDR_W  => C_AXI_ADDR_W
    )
    port map (
      aclk          => aclk,
      aresetn       => aresetn,
      s_axi_awaddr  => w_awaddr,
      s_axi_awprot  => w_awprot,
      s_axi_awvalid => w_awvalid,
      s_axi_awready => w_awready,
      s_axi_wdata   => w_wdata,
      s_axi_wstrb   => w_wstrb,
      s_axi_wvalid  => w_wvalid,
      s_axi_wready  => w_wready,
      s_axi_bresp   => w_bresp,
      s_axi_bvalid  => w_bvalid,
      s_axi_bready  => w_bready,
      s_axi_araddr  => w_araddr,
      s_axi_arprot  => w_arprot,
      s_axi_arvalid => w_arvalid,
      s_axi_arready => w_arready,
      s_axi_rdata   => w_rdata,
      s_axi_rresp   => w_rresp,
      s_axi_rvalid  => w_rvalid,
      s_axi_rready  => w_rready,
      s_axis_tdata  => w_s_tdata,
      s_axis_tkeep  => w_s_tkeep,
      s_axis_tvalid => w_s_tvalid,
      s_axis_tready => w_s_tready,
      s_axis_tlast  => w_s_tlast,
      m_axis_tdata  => w_m_tdata,
      m_axis_tkeep  => w_m_tkeep,
      m_axis_tvalid => w_m_tvalid,
      m_axis_tready => w_m_tready,
      m_axis_tlast  => w_m_tlast,
      m_axis_tuser  => w_m_tuser
    );

  u_axis_master : entity vunit_lib.axi_stream_master(a)
    generic map (
      MASTER => C_AXIS_MASTER
    )
    port map (
      aclk   => aclk,
      tvalid => w_s_tvalid,
      tready => w_s_tready,
      tdata  => w_s_tdata,
      tlast  => w_s_tlast,
      tkeep  => w_s_tkeep,
      tstrb  => w_s_tstrb
    );

  u_axis_slave : entity vunit_lib.axi_stream_slave(a)
    generic map (
      SLAVE => C_AXIS_SLAVE
    )
    port map (
      aclk   => aclk,
      tvalid => w_m_tvalid,
      tready => w_m_tready,
      tdata  => w_m_tdata,
      tlast  => w_m_tlast,
      tkeep  => w_m_tkeep,
      tstrb  => w_m_tkeep,
      tuser  => w_m_tuser
    );

  u_s_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_S_CHECKER
    )
    port map (
      aclk     => aclk,
      areset_n => aresetn,
      tvalid   => w_s_tvalid,
      tready   => w_s_tready or (not aresetn),
      tdata    => w_s_tdata,
      tlast    => w_s_tlast,
      tkeep    => w_s_tkeep,
      tstrb    => w_s_tstrb
    );

  u_m_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_M_CHECKER
    )
    port map (
      aclk     => aclk,
      areset_n => aresetn,
      tvalid   => w_m_tvalid,
      tready   => w_m_tready or (not aresetn),
      tdata    => w_m_tdata,
      tlast    => w_m_tlast,
      tkeep    => w_m_tkeep,
      tstrb    => w_m_tkeep,
      tuser    => w_m_tuser
    );

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_cycles : positive := 4
    ) is
    begin
      aresetn   <= '0';
      w_awvalid <= '0';
      w_wvalid  <= '0';
      w_bready  <= '0';
      w_arvalid <= '0';
      w_rready  <= '0';
      for i in 1 to c_cycles loop
        wait until rising_edge(aclk);
      end loop;
      aresetn <= '1';
      wait until rising_edge(aclk);
    end procedure apply_reset;

    procedure axi_lite_write (
      constant c_addr : natural;
      constant c_data : natural
    ) is
      variable v_aw_done : boolean := false;
      variable v_w_done  : boolean := false;
    begin
      w_awaddr  <= std_logic_vector(to_unsigned(c_addr, C_AXI_ADDR_W));
      w_awvalid <= '1';
      w_wdata   <= std_logic_vector(to_unsigned(c_data, 32));
      w_wstrb   <= "1111";
      w_wvalid  <= '1';
      w_bready  <= '1';

      while not (v_aw_done and v_w_done) loop
        wait until rising_edge(aclk);
        if ((w_awvalid = '1') and (w_awready = '1')) then
          v_aw_done := true;
          w_awvalid <= '0';
        end if;
        if ((w_wvalid = '1') and (w_wready = '1')) then
          v_w_done := true;
          w_wvalid <= '0';
        end if;
      end loop;

      while (w_bvalid = '0') loop
        wait until rising_edge(aclk);
      end loop;
      check_equal(w_bresp, std_logic_vector'("00"), "AXI4-Lite BRESP must be OKAY");
      wait until rising_edge(aclk);
      w_bready <= '0';
    end procedure axi_lite_write;

    procedure axi_lite_read (
      constant c_addr : natural;
      variable v_data : out natural
    ) is
    begin
      w_araddr  <= std_logic_vector(to_unsigned(c_addr, C_AXI_ADDR_W));
      w_arvalid <= '1';
      w_rready  <= '1';

      wait until rising_edge(aclk);
      while (w_arready = '0') loop
        wait until rising_edge(aclk);
      end loop;
      w_arvalid <= '0';

      while (w_rvalid = '0') loop
        wait until rising_edge(aclk);
      end loop;
      check_equal(w_rresp, std_logic_vector'("00"), "AXI4-Lite RRESP must be OKAY");
      v_data   := to_integer(unsigned(w_rdata));
      wait until rising_edge(aclk);
      w_rready <= '0';
    end procedure axi_lite_read;

    -- Sends a contiguous DMA frame (aad_len + pay_len bytes) without TUSER
    -- and verifies reconstructed AAD/Payload byte sequences and beat tagging.
    procedure run_dma_frame (
      constant c_aad_len        : natural;
      constant c_pay_len        : natural;
      constant c_check_tc4_128b : boolean := false;
      variable v_out_beats      : out natural
    ) is
      constant C_TOTAL_LEN : natural              := c_aad_len + c_pay_len;
      variable v_tx_bytes  : byte_arr_t(0 to 255) := (others => (others => '0'));
      variable v_rx_aad    : byte_arr_t(0 to 255) := (others => (others => '0'));
      variable v_rx_pay    : byte_arr_t(0 to 255) := (others => (others => '0'));
      variable v_rx_aad_n  : natural              := 0;
      variable v_rx_pay_n  : natural              := 0;
      variable v_n_tx_b    : natural;
      variable v_beat_d    : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
      variable v_beat_k    : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_beat_last : std_logic;
      variable v_idx       : natural;

      variable v_got_d    : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
      variable v_got_last : std_logic;
      variable v_got_keep : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_got_strb : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_got_id   : std_logic_vector(-1 downto 0);
      variable v_got_dest : std_logic_vector(-1 downto 0);
      variable v_got_user : std_logic_vector(C_USER_W - 1 downto 0);
      variable v_done     : boolean := false;
      variable v_seen_pay : boolean := false;
      variable v_beat_idx : natural := 0;
    begin
      axi_lite_write(0, c_aad_len);

      for i in 0 to C_TOTAL_LEN - 1 loop
        v_tx_bytes(i) := v_rnd.RandSlv(8);
      end loop;

      v_n_tx_b := (C_TOTAL_LEN + C_KEEP_W - 1) / C_KEEP_W;
      for b in 0 to v_n_tx_b - 1 loop
        v_beat_d := (others => '0');
        v_beat_k := (others => '0');
        for lane in 0 to C_KEEP_W - 1 loop
          v_idx := b * C_KEEP_W + lane;
          if (v_idx < C_TOTAL_LEN) then
            v_beat_d(8 * lane + 7 downto 8 * lane) := v_tx_bytes(v_idx);
            v_beat_k(lane)                         := '1';
          end if;
        end loop;
        v_beat_last := '1' when (b = v_n_tx_b - 1) else '0';
        push_axi_stream(
                        net        => net,
                        axi_stream => C_AXIS_MASTER,
                        tdata      => v_beat_d,
                        tlast      => v_beat_last,
                        tkeep      => v_beat_k,
                        tstrb      => v_beat_k
                      );
      end loop;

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

        -- Explicit beat-level check for NIST TC4 128-bit mid-beat split
        if (c_check_tc4_128b and (G_AXIS_DATA_W = 128)) then
          if (v_beat_idx = 0) then
            check_equal(v_got_user, std_logic_vector'("1"), "TC4 beat 0 must be AAD");
            check_equal(v_got_keep, std_logic_vector'(x"FFFF"), "TC4 beat 0 tkeep must be 0xFFFF");
            check_equal(v_got_last, '0', "TC4 beat 0 tlast must be 0");
          elsif (v_beat_idx = 1) then
            check_equal(v_got_user, std_logic_vector'("1"), "TC4 beat 1 (split AAD) must be AAD");
            check_equal(v_got_keep, std_logic_vector'(x"000F"), "TC4 beat 1 tkeep must be 0x000F");
            check_equal(v_got_last, '0', "TC4 beat 1 tlast must be 0");
          elsif (v_beat_idx = 2) then
            check_equal(v_got_user, std_logic_vector'("0"), "TC4 beat 2 (split Payload) must be Payload");
            check_equal(v_got_keep, std_logic_vector'(x"0FFF"), "TC4 beat 2 tkeep must be 0x0FFF");
            check_equal(v_got_last, '0', "TC4 beat 2 tlast must be 0");
          end if;
        end if;

        if (v_got_user = "1") then
          check(not v_seen_pay, "AAD beat arrived after payload started!");
          for lane in 0 to C_KEEP_W - 1 loop
            if (v_got_keep(lane) = '1') then
              v_rx_aad(v_rx_aad_n) := v_got_d(8 * lane + 7 downto 8 * lane);
              v_rx_aad_n           := v_rx_aad_n + 1;
            end if;
          end loop;
        else
          v_seen_pay := true;
          for lane in 0 to C_KEEP_W - 1 loop
            if (v_got_keep(lane) = '1') then
              v_rx_pay(v_rx_pay_n) := v_got_d(8 * lane + 7 downto 8 * lane);
              v_rx_pay_n           := v_rx_pay_n + 1;
            end if;
          end loop;
        end if;

        v_beat_idx := v_beat_idx + 1;
        if (v_got_last = '1') then
          v_done := true;
        end if;
      end loop;

      v_out_beats := v_beat_idx;
      check_equal(v_rx_aad_n, c_aad_len, "Reconstructed AAD byte count mismatch");
      check_equal(v_rx_pay_n, c_pay_len, "Reconstructed Payload byte count mismatch");

      for i in 0 to c_aad_len - 1 loop
        check_equal(v_rx_aad(i), v_tx_bytes(i), "AAD byte mismatch at index " & integer'image(i));
      end loop;
      for i in 0 to c_pay_len - 1 loop
        check_equal(v_rx_pay(i), v_tx_bytes(c_aad_len + i), "Payload byte mismatch at index " & integer'image(i));
      end loop;
    end procedure run_dma_frame;

    variable v_beats       : natural;
    variable v_frame_count : natural;
    variable v_aad_reg     : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      apply_reset(4);

      if run("test_zero_aad") then
        run_dma_frame(0, 48, false, v_beats);
        check_equal(v_beats, (48 + C_KEEP_W - 1) / C_KEEP_W, "Zero-AAD beat count mismatch");
        axi_lite_read(4, v_frame_count);
        check_equal(v_frame_count, 1, "FRAME_COUNT should be 1 after 1 frame");

      elsif run("test_aligned_aad") then
        run_dma_frame(16, 32, false, v_beats);
        check_equal(v_beats, (48 + C_KEEP_W - 1) / C_KEEP_W, "Aligned-AAD beat count mismatch");
        axi_lite_read(0, v_aad_reg);
        check_equal(v_aad_reg, 16, "AAD_LEN_BYTES readback mismatch");
        axi_lite_read(4, v_frame_count);
        check_equal(v_frame_count, 1, "FRAME_COUNT should be 1");

      elsif run("test_unaligned_midbeat_split") then
        -- NIST TC4: 20B AAD + 60B payload (80B total)
        run_dma_frame(20, 60, true, v_beats);
        if (G_AXIS_DATA_W = 128) then
          -- 5 input beats -> 6 output beats due to mid-beat split on beat 1
          check_equal(v_beats, 6, "128b NIST TC4 should emit 6 output beats");
        elsif (G_AXIS_DATA_W = 64) then
          -- 10 input beats -> 11 output beats due to mid-beat split on beat 2 (4B AAD + 4B PT)
          check_equal(v_beats, 11, "64b NIST TC4 should emit 11 output beats");
        else
          -- 32b: 20B is 4B-aligned -> 20 input beats -> 20 output beats
          check_equal(v_beats, 20, "32b NIST TC4 should emit 20 output beats");
        end if;
        axi_lite_read(4, v_frame_count);
        check_equal(v_frame_count, 1, "FRAME_COUNT should be 1");

      elsif run("test_gmac_aad_only") then
        run_dma_frame(20, 0, false, v_beats);
        check_equal(v_beats, (20 + C_KEEP_W - 1) / C_KEEP_W, "GMAC AAD-only beat count mismatch");
        axi_lite_read(4, v_frame_count);
        check_equal(v_frame_count, 1, "FRAME_COUNT should increment on AAD-only frame");

      elsif run("test_back_to_back_frames") then
        run_dma_frame(0, 32, false, v_beats);
        run_dma_frame(20, 60, true, v_beats);
        run_dma_frame(7, 25, false, v_beats);
        axi_lite_read(4, v_frame_count);
        check_equal(v_frame_count, 3, "FRAME_COUNT should be 3 after 3 back-to-back frames");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 10 ms);

end architecture tb;
