library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;

library osvvm;
use osvvm.randompkg.all;

use work.aes_pkg.all;
use work.aes_funcs.all;

entity tb_aes_cipher_block_pipelined is
  generic (
    RUNNER_CFG      : string;
    G_ENABLE_AES192 : boolean := true
  );
end entity tb_aes_cipher_block_pipelined;

architecture tb of tb_aes_cipher_block_pipelined is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_LATENCY    : positive := 15;

  -- NIST FIPS-197 / AES_Core_All vectors
  constant C_KEY128_V1 : std_logic_vector(255 downto 0) := x"2b7e151628aed2a6abf7158809cf4f3c" & (127 downto 0 => '0');
  constant C_KEY192_V1 : std_logic_vector(255 downto 0) := x"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b" & (63 downto 0 => '0');
  constant C_KEY256_V1 : std_logic_vector(255 downto 0) := x"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

  constant C_PT_C1    : std_logic_vector(127 downto 0) := x"6bc1bee22e409f96e93d7e117393172a";
  constant C_CT128_V1 : std_logic_vector(127 downto 0) := x"3ad77bb40d7a3660a89ecaf32466ef97";
  constant C_CT192_V1 : std_logic_vector(127 downto 0) := x"bd334f1d6e45f25ff712a214571fa5cc";
  constant C_CT256_V1 : std_logic_vector(127 downto 0) := x"f3eed1bdb5d2a03c064b5a7e3db181f8";

  signal clk          : std_logic                      := '0';
  signal rst          : std_logic                      := '1';
  signal key_i        : std_logic_vector(255 downto 0) := (others => '0');
  signal key_type_i   : std_logic_vector(1 downto 0)   := C_KT_AES128;
  signal key_valid_i  : std_logic                      := '0';
  signal key_ready_o  : std_logic;
  signal key_done_o   : std_logic;
  signal key_error_o  : std_logic;
  signal key_type_o   : std_logic_vector(1 downto 0);
  signal round_keys_o : round_keys_arr_t;

  signal plaintext_i        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext_valid_i  : std_logic                      := '0';
  signal plaintext_ready_o  : std_logic;
  signal ciphertext_o       : std_logic_vector(127 downto 0);
  signal ciphertext_valid_o : std_logic;
  signal ciphertext_ready_i : std_logic                      := '0';

  type slv128_arr_t is array(natural range <>) of std_logic_vector(127 downto 0);

  function aes_ref (
    key256 : std_logic_vector(255 downto 0);
    ksize  : std_logic_vector(1 downto 0);
    pt     : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable v_nr    : integer;
    variable v_nk    : integer;
    variable v_rks   : round_keys_w_arr_t;
    variable v_rk    : round_key_t;
    variable v_state : state_bytes_t;
  begin
    case ksize is
      when C_KT_AES128 =>
        v_nr := 10;
        v_nk := 4;
      when C_KT_AES192 =>
        v_nr := 12;
        v_nk := 6;
      when others =>
        v_nr := 14;
        v_nk := 8;
    end case;

    v_rks   := aes_key_expansion(slv_to_kw(key256), v_nr, v_nk);
    v_state := slv_to_stb(pt);
    v_rk    := (v_rks(0), v_rks(1), v_rks(2), v_rks(3));
    v_state := aes_add_round_key(v_state, rk_to_stb(v_rk));

    for r in 1 to v_nr loop
      v_state := aes_sub_bytes(v_state);
      v_state := aes_shift_rows(v_state);
      if (r < v_nr) then
        v_state := aes_mix_columns(v_state);
      end if;
      v_rk    := (v_rks(4 * r), v_rks(4 * r + 1), v_rks(4 * r + 2), v_rks(4 * r + 3));
      v_state := aes_add_round_key(v_state, rk_to_stb(v_rk));
    end loop;

    return stb_to_slv(v_state);
  end function aes_ref;

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  u_key_exp : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192   => G_ENABLE_AES192,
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
      key_error_o  => key_error_o,
      done_o       => key_done_o,
      round_idx_i  => (others => '0'),
      round_key_o  => open,
      key_type_o   => key_type_o,
      round_keys_o => round_keys_o
    );

  u_dut : entity work.aes_cipher_block_pipelined(rtl)
    generic map (
      G_ENABLE_AES192 => G_ENABLE_AES192
    )
    port map (
      clk                => clk,
      rst                => rst,
      round_keys_i       => round_keys_o,
      key_size_i         => key_type_o,
      plaintext_i        => plaintext_i,
      plaintext_valid_i  => plaintext_valid_i,
      plaintext_ready_o  => plaintext_ready_o,
      ciphertext_o       => ciphertext_o,
      ciphertext_valid_o => ciphertext_valid_o,
      ciphertext_ready_i => ciphertext_ready_i
    );

  -- Continuous output protocol stability & X-check monitor
  p_proto_mon : process is
    variable v_stalled : boolean := false;
    variable v_prev_ct : std_logic_vector(127 downto 0);
  begin
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_stalled := false;
      else
        check(not is_x(plaintext_ready_o), "plaintext_ready_o is X/U");
        check(not is_x(ciphertext_valid_o), "ciphertext_valid_o is X/U");
        if (v_stalled) then
          check_equal(ciphertext_valid_o, '1', "ciphertext_valid_o dropped while stalled");
          check_equal(ciphertext_o, v_prev_ct, "ciphertext_o mutated while stalled");
        end if;
        if (ciphertext_valid_o = '1') then
          check(not is_x(ciphertext_o), "ciphertext_o has X/U while valid");
        end if;
        if (ciphertext_valid_o = '1' and ciphertext_ready_i = '0') then
          v_stalled := true;
          v_prev_ct := ciphertext_o;
        else
          v_stalled := false;
        end if;
      end if;
    end loop;
  end process p_proto_mon;

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_cycles : positive := 4
    ) is
    begin
      rst                <= '1';
      key_valid_i        <= '0';
      plaintext_valid_i  <= '0';
      ciphertext_ready_i <= '0';
      for i in 1 to c_cycles loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

    procedure load_key (
      constant c_key256 : std_logic_vector(255 downto 0);
      constant c_ksize  : std_logic_vector(1 downto 0)
    ) is
    begin
      key_i       <= c_key256;
      key_type_i  <= c_ksize;
      key_valid_i <= '1';
      wait until rising_edge(clk) and key_ready_o = '1';
      key_valid_i <= '0';
      loop
        wait until rising_edge(clk);
        exit when (key_done_o = '1');
      end loop;
      check_equal(key_error_o, '0', "Unexpected key_error_o");
    end procedure load_key;

    procedure encrypt_single_and_check (
      constant c_pt     : std_logic_vector(127 downto 0);
      constant c_exp_ct : std_logic_vector(127 downto 0)
    ) is
      variable v_lat : natural := 0;
    begin
      plaintext_i        <= c_pt;
      plaintext_valid_i  <= '1';
      ciphertext_ready_i <= '1';
      wait until rising_edge(clk) and plaintext_ready_o = '1';
      plaintext_valid_i  <= '0';

      loop
        wait until rising_edge(clk);
        v_lat := v_lat + 1;
        exit when (ciphertext_valid_o = '1');
      end loop;
      check_equal(v_lat, C_LATENCY, "Expected fixed 15-cycle pipeline latency");
      check_equal(ciphertext_o, c_exp_ct, "Single-block ciphertext mismatch");
      ciphertext_ready_i <= '0';
    end procedure encrypt_single_and_check;

    variable v_pts   : slv128_arr_t(0 to 99);
    variable v_cts   : slv128_arr_t(0 to 99);
    variable v_tx    : natural;
    variable v_rx    : natural;
    variable v_cyc   : natural;
    variable v_start : natural;
    variable v_key   : std_logic_vector(255 downto 0);
    variable v_ksize : std_logic_vector(1 downto 0);
    variable v_act   : boolean;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. NIST FIPS-197 AES-128 / AES-192 / AES-256 single-block + exact 15-cycle latency
      --------------------------------------------------------------------------
      if run("test_nist_all_key_sizes") then
        load_key(C_KEY128_V1, C_KT_AES128);
        encrypt_single_and_check(C_PT_C1, C_CT128_V1);

        if (G_ENABLE_AES192) then
          load_key(C_KEY192_V1, C_KT_AES192);
          encrypt_single_and_check(C_PT_C1, C_CT192_V1);
        end if;

        load_key(C_KEY256_V1, C_KT_AES256);
        encrypt_single_and_check(C_PT_C1, C_CT256_V1);

      --------------------------------------------------------------------------
      -- 2. Strict 100% Line-Rate (1 Block / Clock Cycle, 0 Bubbles) Verification
      --------------------------------------------------------------------------
      elsif run("test_full_line_rate_throughput") then
        for mode in 0 to 2 loop
          if (mode = 0) then
            v_key   := C_KEY128_V1;
            v_ksize := C_KT_AES128;
          elsif (mode = 1) then
            if (not G_ENABLE_AES192) then
              next;
            end if;
            v_key   := C_KEY192_V1;
            v_ksize := C_KT_AES192;
          else
            v_key   := C_KEY256_V1;
            v_ksize := C_KT_AES256;
          end if;

          load_key(v_key, v_ksize);
          for i in 0 to 31 loop
            v_pts(i) := v_rnd.RandSlv(128);
            v_cts(i) := aes_ref(v_key, v_ksize, v_pts(i));
          end loop;

          v_tx               := 0;
          v_rx               := 0;
          v_cyc              := 0;
          v_start            := 0;
          ciphertext_ready_i <= '1';
          plaintext_i        <= v_pts(0);
          plaintext_valid_i  <= '1';

          while v_rx < 32 loop
            wait until rising_edge(clk);
            v_cyc := v_cyc + 1;

            if (ciphertext_valid_o = '1' and ciphertext_ready_i = '1') then
              if (v_rx = 0) then
                v_start := v_cyc;
              end if;
              check_equal(ciphertext_o, v_cts(v_rx), "Line-rate mismatch at block " & integer'image(v_rx));
              v_rx := v_rx + 1;
            end if;

            if (plaintext_valid_i = '1' and plaintext_ready_o = '1') then
              v_tx := v_tx + 1;
              if (v_tx < 32) then
                plaintext_i <= v_pts(v_tx);
              else
                plaintext_valid_i <= '0';
              end if;
            end if;
          end loop;

          -- 32 consecutive blocks with 0 bubble cycles = 31 cycles between block 0 and block 31
          check_equal(v_cyc - v_start, 31, "Expected 0 bubble cycles (strict 128 bits/cycle line rate)");
          ciphertext_ready_i <= '0';
        end loop;

      --------------------------------------------------------------------------
      -- 3. Full Pipeline Backpressure Freeze & Resume + Mid-Flight Reset
      --------------------------------------------------------------------------
      elsif run("test_backpressure_freeze_and_reset") then
        load_key(C_KEY256_V1, C_KT_AES256);
        for i in 0 to 23 loop
          v_pts(i) := v_rnd.RandSlv(128);
          v_cts(i) := aes_ref(C_KEY256_V1, C_KT_AES256, v_pts(i));
        end loop;

        -- Fill all 15 pipeline stages while holding ciphertext_ready_i = '0'
        v_tx               := 0;
        v_rx               := 0;
        ciphertext_ready_i <= '0';
        plaintext_i        <= v_pts(0);
        plaintext_valid_i  <= '1';

        for c in 1 to 22 loop
          wait until rising_edge(clk);
          if (plaintext_valid_i = '1' and plaintext_ready_o = '1') then
            v_tx := v_tx + 1;
            if (v_tx < 24) then
              plaintext_i <= v_pts(v_tx);
            else
              plaintext_valid_i <= '0';
            end if;
          end if;
        end loop;

        -- Pipeline must now be completely frozen (15 blocks in flight, ready=0, valid=1)
        check_equal(v_tx, 15, "Exactly 15 blocks should fill the 15 pipeline stages before stalling");
        check_equal(ciphertext_valid_o, '1', "Output stage must be valid when pipeline is full");
        check_equal(plaintext_ready_o, '0', "Input must be backpressured when pipeline is full");
        check_equal(ciphertext_o, v_cts(0), "Block 0 must be held cleanly at output");

        -- Release backpressure and drain all 24 blocks cleanly
        ciphertext_ready_i <= '1';
        while v_rx < 24 loop
          wait until rising_edge(clk);
          if (ciphertext_valid_o = '1' and ciphertext_ready_i = '1') then
            check_equal(ciphertext_o, v_cts(v_rx), "Post-freeze mismatch at block " & integer'image(v_rx));
            v_rx := v_rx + 1;
          end if;
          if (plaintext_valid_i = '1' and plaintext_ready_o = '1') then
            v_tx := v_tx + 1;
            if (v_tx < 24) then
              plaintext_i <= v_pts(v_tx);
            else
              plaintext_valid_i <= '0';
            end if;
          end if;
        end loop;
        ciphertext_ready_i <= '0';

        -- Mid-flight reset while 8 blocks are in flight
        for i in 0 to 7 loop
          plaintext_i       <= v_pts(i);
          plaintext_valid_i <= '1';
          wait until rising_edge(clk);
        end loop;
        plaintext_valid_i <= '0';
        apply_reset(3);
        check_equal(ciphertext_valid_o, '0', "ciphertext_valid_o must be 0 after reset");
        load_key(C_KEY128_V1, C_KT_AES128);
        encrypt_single_and_check(C_PT_C1, C_CT128_V1);

      --------------------------------------------------------------------------
      -- 4. Randomized 100-Block Fuzz Stress with Random Input/Output Stalls
      --------------------------------------------------------------------------
      elsif run("test_randomized_fuzz_stress") then
        v_key := v_rnd.RandSlv(256);
        load_key(v_key, C_KT_AES256);
        for i in 0 to 99 loop
          v_pts(i) := v_rnd.RandSlv(128);
          v_cts(i) := aes_ref(v_key, C_KT_AES256, v_pts(i));
        end loop;

        v_tx  := 0;
        v_rx  := 0;
        v_act := false;

        while v_rx < 100 loop
          if (not v_act and v_tx < 100) then
            if (v_rnd.RandReal(0.0, 1.0) >= 0.30) then
              plaintext_i       <= v_pts(v_tx);
              plaintext_valid_i <= '1';
              v_act             := true;
            else
              plaintext_valid_i <= '0';
            end if;
          end if;

          if (v_rnd.RandReal(0.0, 1.0) >= 0.40) then
            ciphertext_ready_i <= '1';
          else
            ciphertext_ready_i <= '0';
          end if;

          wait until rising_edge(clk);

          if (ciphertext_valid_o = '1' and ciphertext_ready_i = '1') then
            check_equal(ciphertext_o, v_cts(v_rx), "Fuzz mismatch at block " & integer'image(v_rx));
            v_rx := v_rx + 1;
          end if;

          if (v_act and plaintext_ready_o = '1') then
            v_tx              := v_tx + 1;
            v_act             := false;
            plaintext_valid_i <= '0';
          end if;
        end loop;

        plaintext_valid_i  <= '0';
        ciphertext_ready_i <= '0';
        wait until rising_edge(clk);
        check_equal(ciphertext_valid_o, '0', "Unexpected trailing ciphertext_valid_o after fuzz");
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 5 ms);

end architecture tb;
