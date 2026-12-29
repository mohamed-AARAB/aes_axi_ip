library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

use work.aes_pkg.all;

entity tb_aes_key_expansion is
  generic (
    RUNNER_CFG : string
  );
end entity tb_aes_key_expansion;

architecture tb of tb_aes_key_expansion is

  constant C_CLK_PERIOD : time := 10 ns;
  -- Set to 0 if round_key_o is asynchronous (combinational LUTRAM read),
  -- or 1 if round_key_o is registered inside a clocked process.
  constant C_RAM_READ_LATENCY : natural := 1;
  constant C_ENABLE_AES192    : boolean := true;

  -- DUT Signals matching your exact entity ports
  signal clk          : std_logic                      := '0';
  signal rst          : std_logic                      := '1';
  signal key_erro_o   : std_logic;
  signal key_i        : std_logic_vector(255 downto 0) := (others => '0');
  signal key_type_i   : std_logic_vector(1 downto 0)   := C_KT_AES128;
  signal key_ready_o  : std_logic;
  signal key_valid_i  : std_logic                      := '0';
  signal round_idx_i  : std_logic_vector(3 downto 0)   := (others => '0');
  signal round_key_o  : std_logic_vector(127 downto 0);
  signal round_keys_o : round_keys_arr_t;
  signal done_o       : std_logic;

  type t_rk_table is array(natural range <>) of std_logic_vector(127 downto 0);

  -- vsg_off
  -- =========================================================================
  -- NIST FIPS 197 Appendix A Golden Test Vectors
  -- =========================================================================
  constant C_KEY_128 : std_logic_vector(255 downto 0) :=
    x"2b7e151628aed2a6abf7158809cf4f3c" & x"00000000000000000000000000000000";

  constant C_EXP_128 : t_rk_table(0 to 10) := (
    0  => x"2b7e151628aed2a6abf7158809cf4f3c",
    1  => x"a0fafe1788542cb123a339392a6c7605",
    2  => x"f2c295f27a96b9435935807a7359f67f",
    3  => x"3d80477d4716fe3e1e237e446d7a883b",
    4  => x"ef44a541a8525b7fb671253bdb0bad00",
    5  => x"d4d1c6f87c839d87caf2b8bc11f915bc",
    6  => x"6d88a37a110b3efddbf98641ca0093fd",
    7  => x"4e54f70e5f5fc9f384a64fb24ea6dc4f",
    8  => x"ead27321b58dbad2312bf5607f8d292f",
    9  => x"ac7766f319fadc2128d12941575c006e",
    10 => x"d014f9a8c9ee2589e13f0cc8b6630ca6"
  );

  constant C_KEY_192 : std_logic_vector(255 downto 0) :=
    x"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b" & x"0000000000000000";

  constant C_EXP_192 : t_rk_table(0 to 12) := (
    0  => x"8e73b0f7da0e6452c810f32b809079e5",
    1  => x"62f8ead2522c6b7bfe0c91f72402f5a5",
    2  => x"ec12068e6c827f6b0e7a95b95c56fec2",
    3  => x"4db7b4bd69b5411885a74796e92538fd",
    4  => x"e75fad44bb095386485af05721efb14f",
    5  => x"a448f6d94d6dce24aa326360113b30e6",
    6  => x"a25e7ed583b1cf9a27f939436a94f767",
    7  => x"c0a69407d19da4e1ec1786eb6fa64971",
    8  => x"485f703222cb8755e26d135233f0b7b3",
    9  => x"40beeb282f18a2596747d26b458c553e",
    10 => x"a7e1466c9411f1df821f750aad07d753",
    11 => x"ca4005388fcc5006282d166abc3ce7b5",
    12 => x"e98ba06f448c773c8ecc720401002202"
  );

  constant C_KEY_256 : std_logic_vector(255 downto 0) :=
    x"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

  constant C_EXP_256 : t_rk_table(0 to 14) := (
    0  => x"603deb1015ca71be2b73aef0857d7781",
    1  => x"1f352c073b6108d72d9810a30914dff4",
    2  => x"9ba354118e6925afa51a8b5f2067fcde",
    3  => x"a8b09c1a93d194cdbe49846eb75d5b9a",
    4  => x"d59aecb85bf3c917fee94248de8ebe96",
    5  => x"b5a9328a2678a647983122292f6c79b3",
    6  => x"812c81addadf48ba24360af2fab8b464",
    7  => x"98c5bfc9bebd198e268c3ba709e04214",
    8  => x"68007bacb2df331696e939e46c518d80",
    9  => x"c814e20476a9fb8a5025c02d59c58239",
    10 => x"de1369676ccc5a71fa2563959674ee15",
    11 => x"5886ca5d2e2f31d77e0af1fa27cf73c3",
    12 => x"749c47ab18501ddae2757e4f7401905a",
    13 => x"cafaaae3e4d59b349adf6acebd10190d",
    14 => x"fe4890d1e6188d0b046df344706c631e"
  );
  -- vsg_on

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  dut : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192   => C_ENABLE_AES192,
      G_EXPORT_ALL_KEYS => true
    )
    port map (
      clk          => clk,
      rst          => rst,
      zeroize_i    => '0',
      key_i        => key_i,
      key_type_i   => key_type_i,
      key_ready_o  => key_ready_o,
      key_valid_i  => key_valid_i,
      key_error_o  => key_erro_o,
      round_idx_i  => round_idx_i,
      round_key_o  => round_key_o,
      round_keys_o => round_keys_o,
      done_o       => done_o
    );

  main : process is

    procedure apply_reset is
    begin

      rst         <= '1';
      key_valid_i <= '0';
      round_idx_i <= (others => '0');
      wait for 3 * C_CLK_PERIOD;
      wait until rising_edge(clk);
      rst         <= '0';
      wait until rising_edge(clk);
      check_equal(key_ready_o, '1', "key_ready_o must be high after reset");
      check_equal(done_o, '0', "key_expanded_o must be low after reset");

    end procedure apply_reset;

    procedure load_and_expand (
      constant ktype      : in std_logic_vector(1 downto 0);
      constant key_vec    : in std_logic_vector(255 downto 0);
      constant max_cycles : in natural := 25
    ) is

      variable v_cycles : natural := 0;

    begin

      if (ktype = C_KT_AES192 and not C_ENABLE_AES192) then
        info("Skipped load_and_expand for AES-192: not enabled");
      else

        while key_ready_o /= '1' loop
          wait until rising_edge(clk);
        end loop;

        key_type_i  <= ktype;
        key_i       <= key_vec;
        key_valid_i <= '1';
        wait until rising_edge(clk);
        key_valid_i <= '0';
        -- Corrupt key_i right after handshake to verify DUT latched it internally
        key_i <= (others => '1');

        wait until rising_edge(clk);
        check_equal(key_ready_o, '0', "key_ready_o must drop low during expansion");
        check_equal(done_o, '0', "key_expanded_o must drop low during expansion");

        while done_o /= '1' loop
          wait until rising_edge(clk);
          v_cycles := v_cycles + 1;
          check(v_cycles <= max_cycles, "Timeout waiting for key_expanded_o!");
        end loop;

        check_equal(key_ready_o, '1', "key_ready_o must return high when expansion finishes");
        info("Expansion completed in " & integer'image(v_cycles + 1) & " clock cycles");
      end if;

    end procedure load_and_expand;

    procedure verify_round_keys (
      constant expected : in t_rk_table;
      constant reverse  : in boolean := false
    ) is

      variable v_idx : natural;

    begin

      if (expected'length(1) = 13 and not C_ENABLE_AES192) then
        info("Skipped verify_round_keys for AES-192: not enabled");
      else

        for step in expected'range loop

          if (reverse) then
            v_idx := expected'high - step;
          else
            v_idx := step;
          end if;

          round_idx_i <= std_logic_vector(to_unsigned(v_idx, 4));

          if (C_RAM_READ_LATENCY = 0) then
            wait for 1 ns;
          else

            for c in 1 to C_RAM_READ_LATENCY loop
              wait until rising_edge(clk);
            end loop;

            wait for 1 ns;
          end if;

          -- report "i = " & integer'image(v_idx);
          -- report "Got: " & to_hstring(round_key_to_slv128(round_key_o));
          -- report "Exp: " & to_hstring(expected(v_idx));

          check_equal(
                      round_key_o,
                      expected(v_idx),
                      "Round key mismatch at round_idx_i = " & integer'image(v_idx)
                    );
          check_equal(
                      rk_to_slv(round_keys_o(v_idx)),
                      expected(v_idx),
                      "Parallel round_keys_o mismatch at index " & integer'image(v_idx)
                    );
        end loop;

      end if;

    end procedure verify_round_keys;

  begin

    test_runner_setup(runner, RUNNER_CFG);
    set_stop_level(error);

    while test_suite loop

      if run("test_nist_aes128") then
        apply_reset;
        load_and_expand(C_KT_AES128, C_KEY_128);
        verify_round_keys(C_EXP_128, reverse => false);
        verify_round_keys(C_EXP_128, reverse => true);
      elsif run("test_nist_aes192") then
        apply_reset;
        load_and_expand(C_KT_AES192, C_KEY_192);
        verify_round_keys(C_EXP_192, reverse => false);
        verify_round_keys(C_EXP_192, reverse => true);
      elsif run("test_nist_aes256") then
        apply_reset;
        load_and_expand(C_KT_AES256, C_KEY_256);
        verify_round_keys(C_EXP_256, reverse => false);
        verify_round_keys(C_EXP_256, reverse => true);
      elsif run("test_back_to_back_mode_switching") then
        apply_reset;

        load_and_expand(C_KT_AES128, C_KEY_128);
        verify_round_keys(C_EXP_128);

        load_and_expand(C_KT_AES256, C_KEY_256);
        verify_round_keys(C_EXP_256);

        load_and_expand(C_KT_AES192, C_KEY_192);
        verify_round_keys(C_EXP_192);
      elsif run("test_ignore_valid_while_busy") then
        apply_reset;
        key_type_i  <= C_KT_AES256;
        key_i       <= C_KEY_256;
        key_valid_i <= '1';
        wait until rising_edge(clk);
        key_valid_i <= '0';

        -- Pulse key_valid_i mid-expansion with garbage data
        wait for 3 * C_CLK_PERIOD;
        wait until rising_edge(clk);
        check_equal(key_ready_o, '0', "DUT should be busy");
        key_type_i  <= C_KT_AES128;
        key_i       <= (others => '1');
        key_valid_i <= '1';
        wait until rising_edge(clk);
        key_valid_i <= '0';

        while done_o /= '1' loop
          wait until rising_edge(clk);
        end loop;

        verify_round_keys(C_EXP_256);
      elsif run("test_mid_expansion_reset") then
        apply_reset;
        key_type_i  <= C_KT_AES256;
        key_i       <= C_KEY_256;
        key_valid_i <= '1';
        wait until rising_edge(clk);
        key_valid_i <= '0';

        wait for 4 * C_CLK_PERIOD;
        apply_reset;

        load_and_expand(C_KT_AES128, C_KEY_128);
        verify_round_keys(C_EXP_128);
      elsif run("test_key_error") then
        apply_reset;
        key_type_i  <= C_KT_ERR;
        key_i       <= C_KEY_256;
        key_valid_i <= '1';
        wait until rising_edge(clk);
        key_valid_i <= '0';

        wait until falling_edge(clk);
        check_equal(key_erro_o, '1', "DUT should have key error");
        check_equal(key_ready_o, '1', "DUT should be ready for a new key after key error");
        check_equal(done_o, '1', "DUT should be done after key error");

        wait until rising_edge(clk);
        load_and_expand(C_KT_AES256, C_KEY_256);
        verify_round_keys(C_EXP_256);
        load_and_expand(C_KT_AES128, C_KEY_128);
        verify_round_keys(C_EXP_128);
        load_and_expand(C_KT_AES192, C_KEY_192);
        verify_round_keys(C_EXP_192);
      end if;

    end loop;

    test_runner_cleanup(runner);

  end process main;

  test_runner_watchdog(runner, 50 us);

end architecture tb;
