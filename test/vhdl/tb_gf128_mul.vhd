library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;

library osvvm;
use osvvm.randompkg.all;

entity tb_gf128_mul is
  generic (
    RUNNER_CFG       : string;
    G_BITS_PER_CYCLE : positive := 16
  );
end entity tb_gf128_mul;

architecture tb of tb_gf128_mul is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_CYCLES     : positive := 128 / G_BITS_PER_CYCLE;

  signal clk         : std_logic                      := '0';
  signal rst         : std_logic                      := '1';
  signal a_i         : std_logic_vector(127 downto 0) := (others => '0');
  signal b_i         : std_logic_vector(127 downto 0) := (others => '0');
  signal in_valid_i  : std_logic                      := '0';
  signal in_ready_o  : std_logic;
  signal res_o       : std_logic_vector(127 downto 0);
  signal out_valid_o : std_logic;
  signal out_ready_i : std_logic                      := '0';

  -- Independent NIST SP 800-38D Algorithm 1 golden reference model
  function gf128_mul_ref (
    x : std_logic_vector(127 downto 0);
    y : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    constant C_R : std_logic_vector(127 downto 0) := x"e1000000000000000000000000000000";
    variable v_z : std_logic_vector(127 downto 0) := (others => '0');
    variable v_v : std_logic_vector(127 downto 0) := y;
  begin
    for i in 0 to 127 loop
      if (x(127 - i) = '1') then
        v_z := v_z xor v_v;
      end if;
      if (v_v(0) = '0') then
        v_v := '0' & v_v(127 downto 1);
      else
        v_v := ('0' & v_v(127 downto 1)) xor C_R;
      end if;
    end loop;
    return v_z;
  end function gf128_mul_ref;

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  u_dut : entity work.gf128_mul(rtl)
    generic map (
      G_BITS_PER_CYCLE => G_BITS_PER_CYCLE
    )
    port map (
      clk         => clk,
      rst         => rst,
      a_i         => a_i,
      b_i         => b_i,
      in_valid_i  => in_valid_i,
      in_ready_o  => in_ready_o,
      res_o       => res_o,
      out_valid_o => out_valid_o,
      out_ready_i => out_ready_i
    );

  -- Continuous output protocol stability & X-check monitor
  p_proto_mon : process is
    variable v_stalled : boolean := false;
    variable v_prev_d  : std_logic_vector(127 downto 0);
  begin
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_stalled := false;
      else
        check(not is_x(in_ready_o), "in_ready_o is X/U");
        check(not is_x(out_valid_o), "out_valid_o is X/U");
        if (v_stalled) then
          check_equal(out_valid_o, '1', "Protocol violation: out_valid_o dropped while out_ready_i='0'");
          check_equal(res_o, v_prev_d, "Protocol violation: res_o mutated while stalled");
        end if;
        if (out_valid_o = '1') then
          check(not is_x(res_o), "res_o has X/U while out_valid_o='1'");
        end if;
        if (out_valid_o = '1' and out_ready_i = '0') then
          v_stalled := true;
          v_prev_d  := res_o;
        else
          v_stalled := false;
        end if;
      end if;
    end loop;
  end process p_proto_mon;

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_rst_cycles : positive := 4
    ) is
    begin
      rst         <= '1';
      a_i         <= (others => '0');
      b_i         <= (others => '0');
      in_valid_i  <= '0';
      out_ready_i <= '0';
      for i in 1 to c_rst_cycles loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

    procedure mul_and_check (
      constant c_a   : std_logic_vector(127 downto 0);
      constant c_b   : std_logic_vector(127 downto 0);
      constant c_exp : std_logic_vector(127 downto 0);
      constant c_msg : string := "GF(2^128) product mismatch"
    ) is
    begin
      a_i         <= c_a;
      b_i         <= c_b;
      in_valid_i  <= '1';
      out_ready_i <= '1';
      loop
        wait until rising_edge(clk);
        exit when (in_ready_o = '1');
      end loop;
      in_valid_i <= '0';
      -- Corrupt inputs after handshake to ensure DUT latched them
      a_i <= (others => '1');
      b_i <= (others => '1');

      loop
        wait until rising_edge(clk);
        exit when (out_valid_o = '1');
      end loop;
      check_equal(res_o, c_exp, c_msg);
      out_ready_i <= '0';
    end procedure mul_and_check;

    variable v_a   : std_logic_vector(127 downto 0);
    variable v_b   : std_logic_vector(127 downto 0);
    variable v_c   : std_logic_vector(127 downto 0);
    variable v_r1  : std_logic_vector(127 downto 0);
    variable v_r2  : std_logic_vector(127 downto 0);
    variable v_cyc : natural;

    type     slv128_arr_t is array(natural range <>) of std_logic_vector(127 downto 0);
    variable v_a_vec   : slv128_arr_t(0 to 99);
    variable v_b_vec   : slv128_arr_t(0 to 99);
    variable v_exp_vec : slv128_arr_t(0 to 99);
    variable v_tx_idx  : natural;
    variable v_rx_idx  : natural;
    variable v_tx_act  : boolean;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. Reset state check
      --------------------------------------------------------------------------
      if run("test_reset_state") then
        rst <= '1';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(out_valid_o, '0', "out_valid_o must be 0 under reset");
        rst <= '0';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(in_ready_o, '1', "in_ready_o must be 1 after reset");

      --------------------------------------------------------------------------
      -- 2. NIST SP 800-38D vectors & GF(2^128) field corner cases
      --------------------------------------------------------------------------
      elsif run("test_nist_and_corner_vectors") then
        -- Zero element: A * 0 = 0, 0 * B = 0
        mul_and_check(x"0123456789abcdef0123456789abcdef", (127 downto 0 => '0'), (127 downto 0 => '0'), "A * 0");
        mul_and_check((127 downto 0 => '0'), x"fedcba9876543210fedcba9876543210", (127 downto 0 => '0'), "0 * B");

        -- Multiplicative identity in bit-reflected GF(2^128) is x^0 = MSB bit 127 = 0x8000...0000
        v_a := x"deadbeefcafebabe0123456789abcdef";
        mul_and_check(v_a, x"80000000000000000000000000000000", v_a, "A * 1 = A");
        mul_and_check(x"80000000000000000000000000000000", v_a, v_a, "1 * A = A");

        -- Reduction polynomial check: x * x^127 = x^128 mod P(x) = x^7 + x^2 + x + 1 = 0xE100...0000
        mul_and_check(
                      x"40000000000000000000000000000000",
                      x"00000000000000000000000000000001",
                      x"e1000000000000000000000000000000",
                      "x * x^127 = R"
                    );

        -- Official NIST SP 800-38D TC2 step 1: C * H
        mul_and_check(
                      x"0388dace60b6a392f328c2b971b2fe78",
                      x"66e94bd4ef8a2c3b884cfa59ca342b2e",
                      x"5e2ec746917062882c85b0685353deb7",
                      "NIST TC2 Y1 = C * H"
                    );

        -- Official NIST SP 800-38D TC2 step 2: (Y1 xor len_block) * H = GHASH digest
        mul_and_check(
                      x"5e2ec746917062882c85b0685353deb7" xor x"00000000000000000000000000000080",
                      x"66e94bd4ef8a2c3b884cfa59ca342b2e",
                      x"f38cbb1ad69223dcc3457ae5b6b0f885",
                      "NIST TC2 S = GHASH"
                    );

      --------------------------------------------------------------------------
      -- 3. Algebraic field laws: commutativity, distributivity, associativity
      --------------------------------------------------------------------------
      elsif run("test_algebraic_properties") then
        for iter in 1 to 10 loop
          v_a := v_rnd.RandSlv(128);
          v_b := v_rnd.RandSlv(128);
          v_c := v_rnd.RandSlv(128);

          -- Commutativity: A * B = B * A
          v_r1 := gf128_mul_ref(v_a, v_b);
          mul_and_check(v_a, v_b, v_r1, "A * B vs ref");
          mul_and_check(v_b, v_a, v_r1, "Commutativity B * A = A * B");

          -- Distributivity: A * (B xor C) = (A * B) xor (A * C)
          v_r2 := gf128_mul_ref(v_a, v_c);
          mul_and_check(v_a, v_b xor v_c, v_r1 xor v_r2, "Distributivity A*(B+C) = A*B + A*C");

          -- Associativity: (A * B) * C = A * (B * C)
          mul_and_check(v_r1, v_c, gf128_mul_ref(v_a, gf128_mul_ref(v_b, v_c)), "Associativity (A*B)*C = A*(B*C)");
        end loop;

      --------------------------------------------------------------------------
      -- 4. Exact cycle latency and zero-bubble back-to-back throughput
      --------------------------------------------------------------------------
      elsif run("test_exact_cycle_latency_and_throughput") then
        for i in 0 to 7 loop
          v_a_vec(i)   := v_rnd.RandSlv(128);
          v_b_vec(i)   := v_rnd.RandSlv(128);
          v_exp_vec(i) := gf128_mul_ref(v_a_vec(i), v_b_vec(i));
        end loop;

        v_tx_idx    := 0;
        v_rx_idx    := 0;
        v_cyc       := 0;
        out_ready_i <= '1';
        a_i         <= v_a_vec(0);
        b_i         <= v_b_vec(0);
        in_valid_i  <= '1';

        while v_rx_idx < 8 loop
          wait until rising_edge(clk);
          v_cyc := v_cyc + 1;

          if (out_valid_o = '1' and out_ready_i = '1') then
            check_equal(res_o, v_exp_vec(v_rx_idx), "Back-to-back result mismatch at idx " & integer'image(v_rx_idx));
            v_rx_idx := v_rx_idx + 1;
          end if;

          if (in_valid_i = '1' and in_ready_o = '1') then
            v_tx_idx := v_tx_idx + 1;
            if (v_tx_idx < 8) then
              a_i <= v_a_vec(v_tx_idx);
              b_i <= v_b_vec(v_tx_idx);
            else
              in_valid_i <= '0';
            end if;
          end if;
        end loop;

        -- First product appears after C_CYCLES edges; each subsequent takes exactly C_CYCLES edges
        -- Total cycles from first accept edge to 8th output handshake = 8 * C_CYCLES + 1
        check_equal(v_cyc, 8 * C_CYCLES + 1, "Expected exact C_CYCLES per multiply with zero bubbles");
        out_ready_i <= '0';

      --------------------------------------------------------------------------
      -- 5. Output backpressure & concurrent overlap into ST_WAIT_OUT
      --------------------------------------------------------------------------
      elsif run("test_backpressure_and_overlap") then
        v_a_vec(0)   := v_rnd.RandSlv(128);
        v_b_vec(0)   := v_rnd.RandSlv(128);
        v_exp_vec(0) := gf128_mul_ref(v_a_vec(0), v_b_vec(0));

        v_a_vec(1)   := v_rnd.RandSlv(128);
        v_b_vec(1)   := v_rnd.RandSlv(128);
        v_exp_vec(1) := gf128_mul_ref(v_a_vec(1), v_b_vec(1));

        -- Hold output stalled while feeding two consecutive multiplies
        out_ready_i <= '0';
        a_i         <= v_a_vec(0);
        b_i         <= v_b_vec(0);
        in_valid_i  <= '1';
        wait until rising_edge(clk) and in_ready_o = '1';
        in_valid_i  <= '0';

        -- Wait for first product to appear and remain stalled
        loop
          wait until rising_edge(clk);
          exit when (out_valid_o = '1');
        end loop;
        check_equal(res_o, v_exp_vec(0), "First stalled result mismatch");

        -- For iterative mode, engine is already back in ST_IDLE and can overlap multiply #2 into ST_WAIT_OUT
        if (C_CYCLES > 1) then
          a_i        <= v_a_vec(1);
          b_i        <= v_b_vec(1);
          in_valid_i <= '1';
          wait until rising_edge(clk) and in_ready_o = '1';
          in_valid_i <= '0';

          -- Let multiply #2 finish and park in ST_WAIT_OUT for several cycles
          for i in 1 to C_CYCLES + 4 loop
            wait until rising_edge(clk);
            check_equal(out_valid_o, '1', "First result must stay valid under backpressure");
            check_equal(res_o, v_exp_vec(0), "First result must not be overwritten by second multiply");
          end loop;
          check_equal(in_ready_o, '0', "Engine must backpressure input while parked in ST_WAIT_OUT");

          -- Release backpressure and verify both results drain in exact order
          out_ready_i <= '1';
          wait until rising_edge(clk);
          check_equal(res_o, v_exp_vec(0), "Result 0 mismatch on release");
          wait until rising_edge(clk);
          check_equal(out_valid_o, '1', "Result 1 must immediately promote from ST_WAIT_OUT");
          check_equal(res_o, v_exp_vec(1), "Result 1 mismatch on release");
          out_ready_i <= '0';
        else
          -- Single-cycle mode: verify backpressure blocks input cleanly then drains
          for i in 1 to 4 loop
            wait until rising_edge(clk);
            check_equal(in_ready_o, '0', "Single-cycle multiplier must stall input while output is stalled");
          end loop;
          out_ready_i <= '1';
          wait until rising_edge(clk);
          check_equal(res_o, v_exp_vec(0), "Result 0 mismatch after stall");
          out_ready_i <= '0';
          mul_and_check(v_a_vec(1), v_b_vec(1), v_exp_vec(1), "Result 1 after stall");
        end if;

      --------------------------------------------------------------------------
      -- 6. Mid-multiply synchronous reset and clean recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_multiply_reset_recovery") then
        a_i         <= v_rnd.RandSlv(128);
        b_i         <= v_rnd.RandSlv(128);
        in_valid_i  <= '1';
        out_ready_i <= '0';
        wait until rising_edge(clk) and in_ready_o = '1';
        in_valid_i  <= '0';

        if (C_CYCLES > 2) then
          for i in 1 to C_CYCLES / 2 loop
            wait until rising_edge(clk);
          end loop;
        end if;

        apply_reset(3);
        check_equal(out_valid_o, '0', "out_valid_o must be 0 after mid-multiply reset");

        -- Confirm clean NIST vector after reset
        mul_and_check(
                      x"0388dace60b6a392f328c2b971b2fe78",
                      x"66e94bd4ef8a2c3b884cfa59ca342b2e",
                      x"5e2ec746917062882c85b0685353deb7",
                      "Post-reset NIST TC2 product"
                    );

      --------------------------------------------------------------------------
      -- 7. Randomized fuzz stress with random input/output stalls
      --------------------------------------------------------------------------
      elsif run("test_randomized_fuzz_stress") then
        for i in 0 to 99 loop
          v_a_vec(i)   := v_rnd.RandSlv(128);
          v_b_vec(i)   := v_rnd.RandSlv(128);
          v_exp_vec(i) := gf128_mul_ref(v_a_vec(i), v_b_vec(i));
        end loop;

        v_tx_idx := 0;
        v_rx_idx := 0;
        v_tx_act := false;

        while v_rx_idx < 100 loop
          if (not v_tx_act and v_tx_idx < 100) then
            if (v_rnd.RandReal(0.0, 1.0) >= 0.35) then
              a_i        <= v_a_vec(v_tx_idx);
              b_i        <= v_b_vec(v_tx_idx);
              in_valid_i <= '1';
              v_tx_act   := true;
            else
              in_valid_i <= '0';
            end if;
          end if;

          if (v_rnd.RandReal(0.0, 1.0) >= 0.45) then
            out_ready_i <= '1';
          else
            out_ready_i <= '0';
          end if;

          wait until rising_edge(clk);

          if (out_valid_o = '1' and out_ready_i = '1') then
            check_equal(res_o, v_exp_vec(v_rx_idx), "Fuzz mismatch at idx " & integer'image(v_rx_idx));
            v_rx_idx := v_rx_idx + 1;
          end if;

          if (v_tx_act and in_ready_o = '1') then
            v_tx_idx   := v_tx_idx + 1;
            v_tx_act   := false;
            in_valid_i <= '0';
          end if;
        end loop;

        in_valid_i  <= '0';
        out_ready_i <= '0';
        wait until rising_edge(clk);
        check_equal(out_valid_o, '0', "Unexpected trailing out_valid_o after fuzz");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 5 ms);

end architecture tb;
