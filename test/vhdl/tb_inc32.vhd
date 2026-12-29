library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;

library osvvm;
use osvvm.randompkg.all;

entity tb_inc32 is
  generic (
    RUNNER_CFG : string
  );
end entity tb_inc32;

architecture tb of tb_inc32 is

  constant C_CLK_PERIOD : time := 10 ns;

  signal clk             : std_logic                      := '0';
  signal rst             : std_logic                      := '1';
  signal init_i          : std_logic_vector(127 downto 0) := (others => '0');
  signal load_i          : std_logic                      := '0';
  signal inc_i           : std_logic                      := '0';
  signal ready_o         : std_logic;
  signal count_out_data  : std_logic_vector(127 downto 0);
  signal count_out_valid : std_logic;
  signal count_out_ready : std_logic                      := '0';

  -- Reference model: increment only the lower 32 bits (modulo 2^32)
  function inc32_model (
    val : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable res : std_logic_vector(127 downto 0);
  begin
    res(127 downto 32) := val(127 downto 32);
    res(31 downto 0)   := std_logic_vector(unsigned(val(31 downto 0)) + 1);
    return res;
  end function inc32_model;

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  dut : entity work.inc32(rtl)
    port map (
      clk             => clk,
      rst             => rst,
      load_data_i     => init_i,
      load_valid_i    => load_i,
      inc_valid_i     => inc_i,
      ready_o         => ready_o,
      count_out_data  => count_out_data,
      count_out_valid => count_out_valid,
      count_out_ready => count_out_ready
    );

  main : process is
    variable rnd : randomptype;

    procedure apply_reset is
    begin
      rst             <= '1';
      load_i          <= '0';
      inc_i           <= '0';
      count_out_ready <= '0';
      init_i          <= (others => '0');
      for i in 1 to 3 loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

    procedure load_value (
      val : std_logic_vector(127 downto 0)
    ) is
    begin
      init_i <= val;
      load_i <= '1';
      inc_i  <= '0';
      wait until rising_edge(clk) and ready_o = '1';
      load_i <= '0';
    end procedure load_value;

    -- Drives num_increments input handshakes and verifies (num_increments + 1)
    -- output handshakes concurrently to avoid deadlocks regardless of DUT pipelining.
    procedure verify_sequence (
      init_val       : std_logic_vector(127 downto 0);
      num_increments : natural;
      prob_inc       : real := 1.0;
      prob_ready     : real := 1.0
    ) is
      variable expected_val : std_logic_vector(127 downto 0) := init_val;
      variable incs_sent    : natural                        := 0;
      variable outs_rcvd    : natural                        := 0;
      constant TOTAL_OUTS   : natural                        := num_increments + 1;
    begin
      while incs_sent < num_increments or outs_rcvd < TOTAL_OUTS loop
        if (incs_sent < num_increments and (prob_inc >= 1.0 or rnd.RandReal(0.0, 1.0) < prob_inc)) then
          inc_i <= '1';
        else
          inc_i <= '0';
        end if;

        if (outs_rcvd < TOTAL_OUTS and (prob_ready >= 1.0 or rnd.RandReal(0.0, 1.0) < prob_ready)) then
          count_out_ready <= '1';
        else
          count_out_ready <= '0';
        end if;

        wait until rising_edge(clk);

        if (count_out_valid = '1' and count_out_ready = '1') then
          check_equal(
                      count_out_data,
                      expected_val,
                      "Output mismatch at index " & integer'image(outs_rcvd)
                    );
          expected_val := inc32_model(expected_val);
          outs_rcvd    := outs_rcvd + 1;
        end if;

        if (inc_i = '1' and ready_o = '1') then
          incs_sent := incs_sent + 1;
        end if;
      end loop;

      inc_i           <= '0';
      count_out_ready <= '0';
      wait until rising_edge(clk);
    end procedure verify_sequence;

    variable init_val  : std_logic_vector(127 downto 0);
    variable held_data : std_logic_vector(127 downto 0);
  begin
    test_runner_setup(runner, RUNNER_CFG);
    rnd.InitSeed(rnd'instance_name);

    while test_suite loop
      apply_reset;

      if run("test_load_and_basic_increment") then
        init_val := x"01234567_89abcdef_fedcba98_00000001";
        load_value(init_val);
        verify_sequence(init_val, num_increments => 16);

      elsif run("test_32bit_wraparound") then
        -- Lower 32 bits must wrap from FFFFFFFF to 00000000 without carrying into bit 32
        init_val := x"cafebabe_deadbeef_11223344_fffffffd";
        load_value(init_val);
        verify_sequence(init_val, num_increments => 6);

      elsif run("test_output_backpressure_stability") then
        init_val        := x"aabbccdd_eeff0011_22334455_0000000a";
        count_out_ready <= '0';
        load_value(init_val);

        -- Wait until DUT presents the initial loaded value
        while count_out_valid /= '1' loop
          wait until rising_edge(clk);
        end loop;

        held_data := count_out_data;
        check_equal(held_data, init_val, "First output must match init_i");

        -- Keep count_out_ready low and verify valid/data remain stable
        for i in 1 to 5 loop
          wait until rising_edge(clk);
          check_equal(count_out_valid, '1', "count_out_valid dropped under backpressure");
          check_equal(count_out_data, held_data, "count_out_data changed under backpressure");
        end loop;

        -- Release backpressure and continue streaming
        verify_sequence(init_val, num_increments => 8);

      elsif run("test_reload_mid_stream") then
        init_val := x"11111111_22222222_33333333_00000010";
        load_value(init_val);
        verify_sequence(init_val, num_increments => 4);

        -- Reload with a new base value and confirm counter restarts from it
        init_val := x"99999999_88888888_77777777_fffffffe";
        load_value(init_val);
        verify_sequence(init_val, num_increments => 4);

      elsif run("test_randomized_handshakes") then
        init_val := x"0f1e2d3c_4b5a6978_8796a5b4_fffffff0";
        load_value(init_val);
        verify_sequence(
                        init_val       => init_val,
                        num_increments => 50,
                        prob_inc       => 0.6,
                        prob_ready     => 0.5
                      );
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process main;

  test_runner_watchdog(runner, 50 us);

end architecture tb;
