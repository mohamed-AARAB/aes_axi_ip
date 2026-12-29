library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

library osvvm;
use osvvm.randompkg.all;

entity tb_sync_fifo is
  generic (
    RUNNER_CFG : string;
    DATA_WIDTH : positive := 32;
    DEPTH      : positive := 16
  );
end entity tb_sync_fifo;

architecture tb of tb_sync_fifo is

  constant CLK_PERIOD : time := 10 ns;
  -- Total capacity is DEPTH (RAM) + 1 (FWFT output prefetch register)
  constant MAX_WORDS : positive := DEPTH + 1;

  signal clk : std_logic := '0';
  signal rst : std_logic := '1';

  signal s_data  : std_logic_vector(DATA_WIDTH - 1 downto 0) := (others => '0');
  signal s_valid : std_logic                                 := '0';
  signal s_ready : std_logic;

  signal m_data  : std_logic_vector(DATA_WIDTH - 1 downto 0);
  signal m_valid : std_logic;
  signal m_ready : std_logic := '0';

  -- Reference Scoreboard Queue
  type word_array_t is array(natural range <>) of std_logic_vector(DATA_WIDTH - 1 downto 0);

  -- Helper to generate deterministic, unique test patterns per beat index
  function make_word (
    idx : natural;
    width : positive
  ) return std_logic_vector is
    variable res : std_logic_vector(width - 1 downto 0);
    variable val : unsigned(width - 1 downto 0);
  begin
    val := resize(to_unsigned(idx, 32) * x"9e3779b1" + to_unsigned(idx, 32), width);
    res := std_logic_vector(val);
    return res;
  end function make_word;

begin

  clk <= not clk after CLK_PERIOD / 2;

  ------------------------------------------------------------------------------
  -- DUT Instantiation
  ------------------------------------------------------------------------------
  dut : entity work.sync_fifo(rtl)
    generic map (
      DATA_WIDTH => DATA_WIDTH,
      DEPTH      => DEPTH
    )
    port map (
      clk     => clk,
      rst     => rst,
      s_data  => s_data,
      s_valid => s_valid,
      s_ready => s_ready,
      m_data  => m_data,
      m_valid => m_valid,
      m_ready => m_ready
    );

  ------------------------------------------------------------------------------
  -- Concurrent AXI4-Stream / FWFT Output Protocol Monitor
  ------------------------------------------------------------------------------
  p_protocol_checker : process (clk) is
    variable prev_valid : std_logic                                 := '0';
    variable prev_ready : std_logic                                 := '0';
    variable prev_data  : std_logic_vector(DATA_WIDTH - 1 downto 0) := (others => '0');
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        prev_valid := '0';
        prev_ready := '0';
      else
        check(not is_x(m_valid), "Protocol error: m_valid is X/U after reset");
        check(not is_x(s_ready), "Protocol error: s_ready is X/U after reset");

        if (m_valid = '1') then
          check(not is_x(m_data), "Protocol error: m_data contains X/U while m_valid = 1");
        end if;

        -- Rule: Once m_valid is asserted, it must remain asserted and m_data must
        -- stay constant until m_ready is sampled high.
        if ((prev_valid = '1') and (prev_ready = '0')) then
          check_equal(m_valid, '1', "Protocol error: m_valid dropped before m_ready");
          check_equal(m_data, prev_data, "Protocol error: m_data changed while stalled");
        end if;

        prev_valid := m_valid;
        prev_ready := m_ready;
        prev_data  := m_data;
      end if;
    end if;
  end process p_protocol_checker;

  ------------------------------------------------------------------------------
  -- Main VUnit Test Sequencer
  ------------------------------------------------------------------------------
  p_main : process is
    variable rnd      : randomptype;
    variable tx_count : natural;
    variable rx_count : natural;
    variable total_tx : natural;
    variable p_wr     : real;
    variable p_rd     : real;
    variable exp_word : std_logic_vector(DATA_WIDTH - 1 downto 0);

    procedure apply_reset is
    begin
      rst     <= '1';
      s_valid <= '0';
      s_data  <= (others => '0');
      m_ready <= '0';
      wait for 3 * CLK_PERIOD;
      wait until rising_edge(clk);
      rst     <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

  begin
    test_runner_setup(runner, RUNNER_CFG);
    rnd.InitSeed(rnd'instance_name);

    while test_suite loop

      --------------------------------------------------------------------------
      -- TEST 1: Reset & Empty State Verification
      --------------------------------------------------------------------------
      if run("test_reset_and_empty") then
        apply_reset;
        check_equal(m_valid, '0', "FIFO should be empty after reset");
        check_equal(s_ready, '1', "FIFO should accept writes after reset");

        -- Push 3 words, then assert mid-stream reset
        for i in 0 to 2 loop
          s_data  <= make_word(i, DATA_WIDTH);
          s_valid <= '1';
          wait until rising_edge(clk);
        end loop;
        s_valid <= '0';
        wait until rising_edge(clk);
        check_equal(m_valid, '1', "FIFO should hold data before mid-stream reset");

        apply_reset;
        check_equal(m_valid, '0', "Mid-stream reset must clear m_valid");
        check_equal(s_ready, '1', "Mid-stream reset must restore s_ready");

      --------------------------------------------------------------------------
      -- TEST 2: First-Word Fall-Through (FWFT) Prefetch Behavior
      --------------------------------------------------------------------------
      elsif run("test_fwft_behavior") then
        apply_reset;

        -- Write a single word with m_ready = '0'
        s_data  <= make_word(42, DATA_WIDTH);
        s_valid <= '1';
        m_ready <= '0';
        wait until rising_edge(clk);
        s_valid <= '0';

        -- Next rising edge transfers word from RAM into FWFT output register
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(m_valid, '1', "FWFT: m_valid must assert automatically without m_ready");
        check_equal(m_data, make_word(42, DATA_WIDTH), "FWFT: m_data must appear on output automatically");

        -- Hold m_ready = '0' for 5 cycles; output must remain valid and unchanged
        for c in 1 to 5 loop
          wait until rising_edge(clk);
          wait for 1 ns;
          check_equal(m_valid, '1', "FWFT: m_valid must stay high while unread");
          check_equal(m_data, make_word(42, DATA_WIDTH), "FWFT: m_data must stay valid while unread");
        end loop;

        -- Assert m_ready for 1 cycle to consume the word
        m_ready <= '1';
        wait until rising_edge(clk);
        m_ready <= '0';
        wait for 1 ns;
        check_equal(m_valid, '0', "FWFT: m_valid must deassert after single word is consumed");

      --------------------------------------------------------------------------
      -- TEST 3: Exact Capacity (DEPTH + 1), Full Flag, & Overflow Protection
      --------------------------------------------------------------------------
      elsif run("test_exact_capacity_and_full") then
        apply_reset;
        m_ready <= '0';

        -- Write MAX_WORDS (DEPTH + 1) items into the FIFO
        for i in 0 to MAX_WORDS - 1 loop
          wait for 1 ns;
          check_equal(s_ready, '1', "s_ready dropped prematurely at word " & to_string(i));
          s_data  <= make_word(i, DATA_WIDTH);
          s_valid <= '1';
          wait until rising_edge(clk);
        end loop;

        -- Allow 1 cycle for the first word to settle into the output register
        -- and the remaining DEPTH words to occupy ram_mem
        s_valid <= '0';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(s_ready, '0', "s_ready must be 0 when FIFO holds DEPTH + 1 words");
        check_equal(m_valid, '1', "m_valid must be 1 when FIFO is full");

        -- Attempt an illegal extra write while full; must be ignored cleanly
        s_data  <= (others => '1');
        s_valid <= '1';
        wait until rising_edge(clk);
        s_valid <= '0';
        wait for 1 ns;
        check_equal(s_ready, '0', "s_ready must remain 0 after blocked write");

        -- Drain all MAX_WORDS and verify exact order and integrity
        for i in 0 to MAX_WORDS - 1 loop
          wait for 1 ns;
          check_equal(m_valid, '1', "Expected valid data while draining word " & to_string(i));
          check_equal(m_data, make_word(i, DATA_WIDTH), "Data mismatch at word " & to_string(i));
          m_ready <= '1';
          wait until rising_edge(clk);
        end loop;

        m_ready <= '0';
        wait for 1 ns;
        check_equal(m_valid, '0', "FIFO must be empty after draining all MAX_WORDS");
        check_equal(s_ready, '1', "s_ready must be 1 after draining");

      --------------------------------------------------------------------------
      -- TEST 4: Continuous 1-Word/Cycle Full-Throughput Streaming
      --------------------------------------------------------------------------
      elsif run("test_full_throughput_streaming") then
        apply_reset;
        total_tx := 500;
        tx_count := 0;
        rx_count := 0;

        -- Pre-fill halfway so we test simultaneous read+write at steady occupancy
        for i in 0 to (DEPTH / 2) - 1 loop
          s_data   <= make_word(tx_count, DATA_WIDTH);
          s_valid  <= '1';
          wait until rising_edge(clk);
          tx_count := tx_count + 1;
        end loop;

        -- Stream continuously with both s_valid = '1' and m_ready = '1'
        m_ready <= '1';
        while rx_count < total_tx loop
          if (tx_count < total_tx) then
            s_data  <= make_word(tx_count, DATA_WIDTH);
            s_valid <= '1';
          else
            s_valid <= '0';
          end if;

          wait until rising_edge(clk);

          if ((s_valid = '1') and (s_ready = '1')) then
            tx_count := tx_count + 1;
          end if;

          if ((m_valid = '1') and (m_ready = '1')) then
            exp_word := make_word(rx_count, DATA_WIDTH);
            check_equal(m_data, exp_word, "Streaming data mismatch at beat " & to_string(rx_count));
            rx_count := rx_count + 1;
          end if;
        end loop;

        s_valid <= '0';
        m_ready <= '0';
        wait for 1 ns;
        check_equal(m_valid, '0', "FIFO should be empty after streaming completes");

      --------------------------------------------------------------------------
      -- TEST 5: Constrained-Random Backpressure & Bursty Traffic (2,000 Beats)
      --------------------------------------------------------------------------
      elsif run("test_random_backpressure") then
        apply_reset;
        total_tx := 2000;
        tx_count := 0;
        rx_count := 0;

        while rx_count < total_tx loop
          -- Vary traffic phases to exercise empty, full, and oscillating states
          if (rx_count < 600) then
            p_wr := 0.85;                                                                                   -- Fast producer, slow consumer (forces full stalls)
            p_rd := 0.30;
          elsif (rx_count < 1200) then
            p_wr := 0.30;                                                                                   -- Slow producer, fast consumer (forces empty stalls)
            p_rd := 0.85;
          else
            p_wr := 0.55;                                                                                   -- Bursty random backpressure
            p_rd := 0.55;
          end if;

          -- Master driver: obey AXI-Stream rule (keep s_valid & s_data stable if stalled)
          if ((s_valid = '0') or (s_ready = '1')) then
            if ((tx_count < total_tx) and (rnd.Uniform(0.0, 1.0) < p_wr)) then
              s_data  <= make_word(tx_count, DATA_WIDTH);
              s_valid <= '1';
            else
              s_valid <= '0';
            end if;
          end if;

          -- Slave driver: randomly assert/deassert m_ready
          if (rnd.Uniform(0.0, 1.0) < p_rd) then
            m_ready <= '1';
          else
            m_ready <= '0';
          end if;

          wait until rising_edge(clk);

          if ((s_valid = '1') and (s_ready = '1')) then
            tx_count := tx_count + 1;
          end if;

          if ((m_valid = '1') and (m_ready = '1')) then
            exp_word := make_word(rx_count, DATA_WIDTH);
            check_equal(m_data, exp_word, "Random test mismatch at beat " & to_string(rx_count));
            rx_count := rx_count + 1;
          end if;
        end loop;

        s_valid <= '0';
        m_ready <= '0';
        wait for 1 ns;
        check_equal(m_valid, '0', "FIFO should be empty at end of random test");

      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  -- Watchdog timeout against accidental deadlocks
  test_runner_watchdog(runner, 2 ms);

end architecture tb;
