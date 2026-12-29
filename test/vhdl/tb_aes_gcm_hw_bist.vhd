--! @file tb_aes_gcm_hw_bist.vhd
--! @brief VUnit simulation testbench for the generic hardware BIST (`aes_gcm_hw_bist`).
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

entity tb_aes_gcm_hw_bist is
  generic (
    RUNNER_CFG        : string;
    G_PIPELINED       : boolean  := false;
    G_AXIS_DATA_W     : positive := 128;
    G_AXIS_BIG_ENDIAN : boolean  := false;
    G_GHASH_RADIX     : positive := 16;
    G_COMPACT_SBOX    : boolean  := false;
    G_ENABLE_ZEROIZE  : boolean  := true
  );
end entity tb_aes_gcm_hw_bist;

architecture tb of tb_aes_gcm_hw_bist is

  constant C_CLK_PERIOD : time := 10 ns;

  signal clk          : std_logic := '0';
  signal rst_n        : std_logic := '0';
  signal start_i      : std_logic := '0';
  signal continuous_i : std_logic := '0';
  signal busy_o       : std_logic;
  signal done_o       : std_logic;
  signal pass_o       : std_logic;
  signal fail_o       : std_logic;
  signal err_code_o   : std_logic_vector(7 downto 0);
  signal cycles_o     : std_logic_vector(31 downto 0);
  signal pass_count_o : std_logic_vector(31 downto 0);

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  u_bist : entity work.aes_gcm_hw_bist(rtl)
    generic map (
      G_ENABLE_AES192    => true,
      G_PIPELINED        => G_PIPELINED,
      G_AXIS_DATA_W      => G_AXIS_DATA_W,
      G_AXIS_BIG_ENDIAN  => G_AXIS_BIG_ENDIAN,
      G_GHASH_RADIX      => G_GHASH_RADIX,
      G_VERIFY_TAG       => true,
      G_IV_FIFO_DEPTH    => 0,
      G_COMPACT_SBOX     => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE   => G_ENABLE_ZEROIZE,
      G_ENABLE_TAG_TRUNC => false
    )
    port map (
      clk_i        => clk,
      rst_n_i      => rst_n,
      start_i      => start_i,
      continuous_i => continuous_i,
      busy_o       => busy_o,
      done_o       => done_o,
      pass_o       => pass_o,
      fail_o       => fail_o,
      err_code_o   => err_code_o,
      cycles_o     => cycles_o,
      pass_count_o => pass_count_o
    );

  main : process is
    variable v_timeout : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      rst_n        <= '0';
      start_i      <= '0';
      continuous_i <= '0';
      wait for 5 * C_CLK_PERIOD;
      wait until rising_edge(clk);
      rst_n        <= '1';
      wait until rising_edge(clk);

      if run("test_single_shot_bist") then
        start_i <= '1';
        wait until rising_edge(clk);
        start_i <= '0';

        v_timeout := 0;
        while done_o = '0' and v_timeout < 5000 loop
          wait until rising_edge(clk);
          v_timeout := v_timeout + 1;
        end loop;

        check_equal(done_o, '1', "BIST did not complete within timeout");
        check_equal(fail_o, '0', "BIST failed with err_code=" & to_hstring(err_code_o));
        check_equal(pass_o, '1', "BIST pass_o must be high");
        check_equal(err_code_o, std_logic_vector'(x"00"), "err_code_o must be 0x00");
        check_equal(to_integer(unsigned(pass_count_o)), 1, "pass_count_o must be 1");
        check(to_integer(unsigned(cycles_o)) > 0, "cycles_o must be non-zero");
        info("BIST passed in " & integer'image(to_integer(unsigned(cycles_o))) & " cycles");
      elsif run("test_continuous_soak_two_passes") then
        continuous_i <= '1';

        v_timeout := 0;
        while to_integer(unsigned(pass_count_o)) < 2 and v_timeout < 10000 loop
          wait until rising_edge(clk);
          v_timeout := v_timeout + 1;
        end loop;
        continuous_i <= '0';

        check_equal(fail_o, '0', "Continuous BIST failed with err_code=" & to_hstring(err_code_o));
        check_equal(pass_o, '1', "Continuous BIST pass_o must be high");
        check(to_integer(unsigned(pass_count_o)) >= 2, "Expected at least 2 passing iterations");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process main;

end architecture tb;
