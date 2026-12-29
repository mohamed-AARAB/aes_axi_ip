library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;
use work.aes_funcs.all;
use work.aes_pkg.all;

entity tb_aes_funcs is
  generic (
    RUNNER_CFG : string
  );
end entity tb_aes_funcs;

architecture rtl of tb_aes_funcs is

  -- vsg_off
  constant STATE_C : state_bytes_t :=
  (
    x"19", x"3d", x"e3", x"be", x"a0", x"f4", x"e2", x"2b",
    x"9a", x"c6", x"8d", x"2a", x"e9", x"f8", x"48", x"08"
  );

  constant EXPECTED_RESULT_C : state_bytes_t :=
  (
    x"d4", x"27", x"11", x"ae", x"e0", x"bf", x"98", x"f1",
    x"b8", x"b4", x"5d", x"e5", x"1e", x"41", x"52", x"30"
  );

  constant T2_STATE_C     : state_bytes_t :=
  (
    x"32", x"43", x"f6", x"a8", x"88", x"5a", x"30", x"8d",
    x"31", x"31", x"98", x"a2", x"e0", x"37", x"07", x"34"
  );
  constant T2_ROUND_KEY_C : state_bytes_t := (x"2b", x"7e", x"15", x"16", x"28", x"ae", x"d2", x"a6", x"ab", x"f7", x"15", x"88", x"09", x"cf", x"4f", x"3c");

  constant T2_EXPECTED_RESULT_C : state_bytes_t :=
  (
    x"19", x"3d", x"e3", x"be", x"a0", x"f4", x"e2", x"2b",
    x"9a", x"c6", x"8d", x"2a", x"e9", x"f8", x"48", x"08"
  );

  constant T3_STATE_C : state_bytes_t :=
  (
    x"d4", x"bf", x"5d", x"30", x"e0", x"b4", x"52", x"ae",
    x"b8", x"41", x"11", x"f1", x"1e", x"27", x"98", x"e5"
  );

  constant T3_EXPECTED_RESULT_C : state_bytes_t :=
  (
    x"04", x"66", x"81", x"e5", x"e0", x"cb", x"19", x"9a",
    x"48", x"f8", x"d3", x"7a", x"28", x"06", x"26", x"4c"
  );

  constant T4_STATE_C : state_bytes_t :=
  (
    x"d4", x"27", x"11", x"ae", x"e0", x"bf", x"98", x"f1",
    x"b8", x"b4", x"5d", x"e5", x"1e", x"41", x"52", x"30"
  );

  constant T4_EXPECTED_RESULT_C : state_bytes_t :=
  (
    x"d4", x"bf", x"5d", x"30", x"e0", x"b4", x"52", x"ae",
    x"b8", x"41", x"11", x"f1", x"1e", x"27", x"98", x"e5"
  );

  constant T5_KEY_C : key_words_t := (x"2b7e1516", x"28aed2a6", x"abf71588", x"09cf4f3c", others => (others => '0'));

  constant T5_EXPECTED_RKEYS_C : round_keys_w_arr_t := (
    -- Round 0
    x"2b7e1516", x"28aed2a6", x"abf71588", x"09cf4f3c",
    -- Round 1
    x"a0fafe17", x"88542cb1", x"23a33939", x"2a6c7605",
    -- Round 2
    x"f2c295f2", x"7a96b943", x"5935807a", x"7359f67f",
    -- Round 3
    x"3d80477d", x"4716fe3e", x"1e237e44", x"6d7a883b",
    -- Round 4
    x"ef44a541", x"a8525b7f", x"b671253b", x"db0bad00",
    -- Round 5
    x"d4d1c6f8", x"7c839d87", x"caf2b8bc", x"11f915bc",
    -- Round 6
    x"6d88a37a", x"110b3efd", x"dbf98641", x"ca0093fd",
    -- Round 7
    x"4e54f70e", x"5f5fc9f3", x"84a64fb2", x"4ea6dc4f",
    -- Round 8
    x"ead27321", x"b58dbad2", x"312bf560", x"7f8d292f",
    -- Round 9
    x"ac7766f3", x"19fadc21", x"28d12941", x"575c006e",
    -- Round 10
    x"d014f9a8", x"c9ee2589", x"e13f0cc8", x"b6630ca6",
    others => (others => '0'));

  constant T6_KEY_C : key_words_t := (
    x"8e73b0f7", x"da0e6452", x"c810f32b",
    x"809079e5", x"62f8ead2", x"522c6b7b",
    others => (others => '0'));

  constant T6_EXPECTED_RKEYS_C : round_keys_w_arr_t := (
    x"8e73b0f7", x"da0e6452", x"c810f32b", x"809079e5",
    x"62f8ead2", x"522c6b7b", x"fe0c91f7", x"2402f5a5",
    x"ec12068e", x"6c827f6b", x"0e7a95b9", x"5c56fec2",
    x"4db7b4bd", x"69b54118", x"85a74796", x"e92538fd",
    x"e75fad44", x"bb095386", x"485af057", x"21efb14f",
    x"a448f6d9", x"4d6dce24", x"aa326360", x"113b30e6",
    x"a25e7ed5", x"83b1cf9a", x"27f93943", x"6a94f767",
    x"c0a69407", x"d19da4e1", x"ec1786eb", x"6fa64971",
    x"485f7032", x"22cb8755", x"e26d1352", x"33f0b7b3",
    x"40beeb28", x"2f18a259", x"6747d26b", x"458c553e",
    x"a7e1466c", x"9411f1df", x"821f750a", x"ad07d753",
    x"ca400538", x"8fcc5006", x"282d166a", x"bc3ce7b5",
    x"e98ba06f", x"448c773c", x"8ecc7204", x"01002202",
    others => (others => '0'));

  constant T7_KEY_C : key_words_t := (
    x"603deb10", x"15ca71be", x"2b73aef0", x"857d7781",
    x"1f352c07", x"3b6108d7", x"2d9810a3", x"0914dff4");

  constant T7_EXPECTED_RKEYS_C : round_keys_w_arr_t := (
    x"603deb10", x"15ca71be", x"2b73aef0", x"857d7781",
    x"1f352c07", x"3b6108d7", x"2d9810a3", x"0914dff4",
    x"9ba35411", x"8e6925af", x"a51a8b5f", x"2067fcde",
    x"a8b09c1a", x"93d194cd", x"be49846e", x"b75d5b9a",
    x"d59aecb8", x"5bf3c917", x"fee94248", x"de8ebe96",
    x"b5a9328a", x"2678a647", x"98312229", x"2f6c79b3",
    x"812c81ad", x"dadf48ba", x"24360af2", x"fab8b464",
    x"98c5bfc9", x"bebd198e", x"268c3ba7", x"09e04214",
    x"68007bac", x"b2df3316", x"96e939e4", x"6c518d80",
    x"c814e204", x"76a9fb8a", x"5025c02d", x"59c58239",
    x"de136967", x"6ccc5a71", x"fa256395", x"9674ee15",
    x"5886ca5d", x"2e2f31d7", x"7e0af1fa", x"27cf73c3",
    x"749c47ab", x"18501dda", x"e2757e4f", x"7401905a",
    x"cafaaae3", x"e4d59b34", x"9adf6ace", x"bd10190d",
    x"fe4890d1", x"e6188d0b", x"046df344", x"706c631e");
  -- vsg_on
begin

  main : process is

    variable v_result           : state_bytes_t;
    variable v_expansion_result : round_keys_w_arr_t;

  begin

    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      --! Test: aes_sub_bytes
      if run("test_aes_sub_bytes") then
        v_result := aes_sub_bytes(STATE_C);

        for i in 0 to STATE_C'length(1) - 1 loop
          assert v_result(i) = EXPECTED_RESULT_C(i)
            report "Error: at index " & integer'image(i)
            severity error;
        end loop;

      --! Test: aes_add_round_key
      elsif run("test_aes_add_round_key") then
        v_result := aes_add_round_key(T2_STATE_C, T2_ROUND_KEY_C);

        for i in 0 to T2_STATE_C'length(1) - 1 loop
          assert v_result(i) = T2_EXPECTED_RESULT_C(i)
            report "Error: at index " & integer'image(i)
            severity error;
        end loop;

      --! Test: aes_mix_columns
      elsif run("test_aes_mix_columns") then
        v_result := aes_mix_columns(T3_STATE_C);

        for i in 0 to T3_STATE_C'length(1) - 1 loop
          assert v_result(i) = T3_EXPECTED_RESULT_C(i)
            report "Error: at index " & integer'image(i)
            severity error;
        end loop;

      --! Test: aes_shift_rows
      elsif run("test_aes_shift_rows") then
        v_result := aes_shift_rows(T4_STATE_C);

        for i in 0 to T4_STATE_C'length(1) - 1 loop
          assert v_result(i) = T4_EXPECTED_RESULT_C(i)
            report "Error: at index " & integer'image(i)
            severity error;
        end loop;

      --! Test 5: aes_key_expansion_128
      elsif run("test_aes_key_expansion_128") then
        v_expansion_result := aes_key_expansion(T5_KEY_C, 10, 4);

        for i in 0 to 43 loop
          assert v_expansion_result(i) = T5_EXPECTED_RKEYS_C(i)
            report "Error: at index " & integer'image(i)
            severity error;
        end loop;

      --! Test 6: aes_key_expansion_192
      elsif run("test_aes_key_expansion_192") then
        v_expansion_result := aes_key_expansion(key => T6_KEY_C, num_rounds => 12, nk => 6);

        for i in 0 to 51 loop
          assert v_expansion_result(i) = T6_EXPECTED_RKEYS_C(i)
            report "Error: at index " & integer'image(i) & " Got : " & to_hstring(v_expansion_result(i)) &
                   " Expected : " & to_hstring(T6_EXPECTED_RKEYS_C(i))
            severity error;
        end loop;

      --! Test 7: aes_key_expansion_256
      elsif run("test_aes_key_expansion_256") then
        v_expansion_result := aes_key_expansion(key => T7_KEY_C, num_rounds => 14, nk => 8);

        for i in 0 to (14 + 1) * 4 - 1 loop
          assert v_expansion_result(i) = T7_EXPECTED_RKEYS_C(i)
            report "Error: at index " & integer'image(i) & " Got : " & to_hstring(v_expansion_result(i)) &
                   " Expected : " & to_hstring(T7_EXPECTED_RKEYS_C(i))
            severity error;
        end loop;

      --! Test 8: Exhaustive 256/256 verification of Canright composite-field S-box
      elsif run("test_canright_sbox_exhaustive") then
        for i in 0 to 255 loop
          check_equal(
                      aes_sbox_canright(std_logic_vector(to_unsigned(i, 8))),
                      AES_SBOX_C(i),
                      "Canright S-box mismatch at input 0x" & to_hstring(to_unsigned(i, 8))
                    );
        end loop;

      end if;
    end loop;

    test_runner_cleanup(runner);

  end process main;

end architecture rtl;
