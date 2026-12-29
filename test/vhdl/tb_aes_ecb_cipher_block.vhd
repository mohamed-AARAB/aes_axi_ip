library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;

entity tb_aes_ecb_cipher_block is
  generic (
    RUNNER_CFG      : string;
    G_ENABLE_AES192 : boolean := false
  );
end entity tb_aes_ecb_cipher_block;

architecture tb of tb_aes_ecb_cipher_block is

  constant C_CLK_PERIOD : time := 10 ns;

  -- Key size encodings
  constant C_KEY_128 : std_logic_vector(1 downto 0) := "00";
  constant C_KEY_192 : std_logic_vector(1 downto 0) := "01";
  constant C_KEY_256 : std_logic_vector(1 downto 0) := "10";
  constant C_KEY_ERR : std_logic_vector(1 downto 0) := "11";

  -- https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_Core_All.pdf
  -- (AES-128) p1-6
  constant C_KEY_128_V1 : std_logic_vector(255 downto 0) := x"2b7e151628aed2a6abf7158809cf4f3c" & (127 downto 0 => '0');
  constant C_PT_C1      : std_logic_vector(127 downto 0) := x"6bc1bee22e409f96e93d7e117393172a";
  constant C_CT_128_V1  : std_logic_vector(127 downto 0) := x"3ad77bb40d7a3660a89ecaf32466ef97";

  -- NIST FIPS-197 Appendix B (AES-128)
  constant C_KEY_128_V2 : std_logic_vector(255 downto 0) := x"2b7e151628aed2a6abf7158809cf4f3c" & (127 downto 0 => '0');
  constant C_PT_B       : std_logic_vector(127 downto 0) := x"3243f6a8885a308d313198a2e0370734";
  constant C_CT_128_V2  : std_logic_vector(127 downto 0) := x"3925841d02dc09fbdc118597196a0b32";

  -- https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_Core_All.pdf
  -- ECB-AES192 (Encryption) p12-18
  constant C_KEY_192_V1 : std_logic_vector(255 downto 0) := x"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b" & (63 downto 0 => '0');
  constant C_CT_192_V1  : std_logic_vector(127 downto 0) := x"bd334f1d6e45f25ff712a214571fa5cc";

  -- https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_Core_All.pdf
  -- ECB-AES256 (Encryption) p25-33
  constant C_KEY_256_V1 : std_logic_vector(255 downto 0) := x"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
  constant C_CT_256_V1  : std_logic_vector(127 downto 0) := x"f3eed1bdb5d2a03c064b5a7e3db181f8";

  -- DUT signals
  signal clk                : std_logic                      := '0';
  signal rst                : std_logic                      := '1';
  signal key_i              : std_logic_vector(255 downto 0) := (others => '0');
  signal key_size_i         : std_logic_vector(1 downto 0)   := (others => '0');
  signal key_valid_i        : std_logic                      := '0';
  signal key_ready_o        : std_logic;
  signal key_expanded_o     : std_logic;
  signal key_error_o        : std_logic;
  signal palintext_i        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext_valid_i  : std_logic                      := '0';
  signal plaintext_ready_o  : std_logic;
  signal ciphertext_o       : std_logic_vector(127 downto 0);
  signal ciphertext_valid_o : std_logic;
  signal ciphertext_ready_i : std_logic                      := '0';

begin

  -- Clock generation
  clk <= not clk after C_CLK_PERIOD / 2;

  -- DUT instantiation
  dut : entity work.aes_ecb_cipher_block(rtl2)
    generic map (
      G_ENABLE_AES192 => G_ENABLE_AES192
    )
    port map (
      clk                => clk,
      rst                => rst,
      key_i              => key_i,
      key_size_i         => key_size_i,
      key_valid_i        => key_valid_i,
      key_ready_o        => key_ready_o,
      key_done_o         => key_expanded_o,
      key_error_o        => key_error_o,
      plaintext_i        => palintext_i,
      plaintext_valid_i  => plaintext_valid_i,
      plaintext_ready_o  => plaintext_ready_o,
      ciphertext_o       => ciphertext_o,
      ciphertext_valid_o => ciphertext_valid_o,
      ciphertext_ready_i => ciphertext_ready_i
    );

  -- Main VUnit test runner
  p_main : process is

    procedure reset_dut is
    begin
      rst                <= '1';
      key_i              <= (others => '0');
      key_size_i         <= (others => '0');
      key_valid_i        <= '0';
      palintext_i        <= (others => '0');
      plaintext_valid_i  <= '0';
      ciphertext_ready_i <= '0';
      for i in 1 to 4 loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
      -- report "reset done";
    end procedure reset_dut;

    procedure load_key (
      constant key_val      : in std_logic_vector(255 downto 0);
      constant size_val     : in std_logic_vector(1 downto 0);
      constant expect_error : in boolean := false
    ) is
    begin
      key_i       <= key_val;
      key_size_i  <= size_val;
      key_valid_i <= '1';

      loop
        wait until rising_edge(clk);
        exit when key_ready_o = '1';
      end loop;

      -- change data after, read robustness test
      key_i <= (others => '1');

      key_valid_i <= '0';

      if (expect_error) then
        wait until rising_edge(clk) and key_error_o = '1';
        check_equal(key_error_o, '1', "Expected key_error_o to assert");
      else
        loop
          wait until rising_edge(clk);
          check_equal(key_error_o, '0', "Unexpected key_error_o during key expansion");
          exit when key_expanded_o = '1';
        end loop;
      end if;
    end procedure load_key;

    procedure encrypt_and_check (
      constant pt_val       : in std_logic_vector(127 downto 0);
      constant expected_ct  : in std_logic_vector(127 downto 0);
      constant stall_cycles : in natural := 0
    ) is
      variable v_captured_ct : std_logic_vector(127 downto 0);
    begin
      -- Drive plaintext
      palintext_i       <= pt_val;
      plaintext_valid_i <= '1';
      loop
        wait until rising_edge(clk);
        exit when plaintext_ready_o = '1';
      end loop;
      plaintext_valid_i <= '0';

      -- Wait for ciphertext valid
      ciphertext_ready_i <= '0' when stall_cycles > 0 else '1';
      loop
        wait until rising_edge(clk);
        exit when ciphertext_valid_o = '1';
      end loop;

      -- Optional backpressure check: output must stay stable while ready = '0'
      if (stall_cycles > 0) then
        v_captured_ct := ciphertext_o;
        for i in 1 to stall_cycles loop
          wait until rising_edge(clk);
          check_equal(ciphertext_valid_o, '1', "ciphertext_valid_o dropped under backpressure");
          check_equal(ciphertext_o, v_captured_ct, "ciphertext_o changed under backpressure");
        end loop;
        ciphertext_ready_i <= '1';
        wait until rising_edge(clk);
      end if;

      check_equal(ciphertext_o, expected_ct, "Ciphertext mismatch");
      ciphertext_ready_i <= '0';
    end procedure encrypt_and_check;

  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      reset_dut;

      if run("test_aes128_nist") then
        load_key(C_KEY_128_V1, C_KEY_128);
        encrypt_and_check(C_PT_C1, C_CT_128_V1);

      elsif run("test_aes192_nist") then
        if (G_ENABLE_AES192) then
          load_key(C_KEY_192_V1, C_KEY_192, expect_error => false);
          encrypt_and_check(C_PT_C1, C_CT_192_V1);
        else
          load_key(C_KEY_192_V1, C_KEY_192, expect_error => true);
        end if;

      elsif run("test_aes256_nist") then
        load_key(C_KEY_256_V1, C_KEY_256);
        encrypt_and_check(C_PT_C1, C_CT_256_V1);

      elsif run("test_key_error_invalid_size") then
        load_key(C_KEY_128_V1, C_KEY_ERR, expect_error => true);

      elsif run("test_key_reuse_multiple_blocks") then
        -- Load key once, encrypt two blocks without reloading
        load_key(C_KEY_128_V1, C_KEY_128);
        encrypt_and_check(C_PT_C1, C_CT_128_V1);
        encrypt_and_check(C_PT_C1, C_CT_128_V1);

      elsif run("test_key_priority_over_plaintext") then
        -- Load initial key
        load_key(C_KEY_128_V1, C_KEY_128);

        -- Assert new key and plaintext simultaneously; key must take priority
        key_i             <= C_KEY_128_V2;
        key_size_i        <= C_KEY_128;
        key_valid_i       <= '1';
        palintext_i       <= C_PT_B;
        plaintext_valid_i <= '1';

        loop
          wait until rising_edge(clk);
          exit when key_ready_o = '1';
        end loop;
        key_valid_i       <= '0';
        plaintext_valid_i <= '0';

        -- Wait for new key expansion, then encrypt and verify it used KEY_128_V2
        loop
          wait until rising_edge(clk);
          exit when key_expanded_o = '1';
        end loop;
        encrypt_and_check(C_PT_B, C_CT_128_V2);

      elsif run("test_output_backpressure") then
        load_key(C_KEY_128_V1, C_KEY_128);
        encrypt_and_check(C_PT_C1, C_CT_128_V1, stall_cycles => 5);

      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  -- Global watchdog to prevent hangs on missing handshakes
  test_runner_watchdog(runner, 100 us);

end architecture tb;
