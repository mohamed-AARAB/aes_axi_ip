--! @file aes_funcs.vhd
--! @brief Combinational FIPS-197 AES round transforms and key-schedule operations.
--! @details Provides synthesizable SubBytes, ShiftRows, MixColumns, AddRoundKey,
--!          RotWord, SubWord, an iterative single-S-box key-expansion step
--!          procedure (aes_next_round_key), and a full-schedule reference function.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;

--! @brief Package of FIPS-197 AES cipher and key-expansion functions/procedures.
package aes_funcs is

  --! Round constant array type (Rcon[1..10]).
  type rcon_t is array(0 to 9) of word_t;

  --! FIPS-197 round constants used during key expansion.
  -- vsg_off
  constant RCON_C : rcon_t := (
    (x"01", x"00", x"00", x"00"), (x"02", x"00", x"00", x"00"), (x"04", x"00", x"00", x"00"), (x"08", x"00", x"00", x"00"),
    (x"10", x"00", x"00", x"00"), (x"20", x"00", x"00", x"00"), (x"40", x"00", x"00", x"00"), (x"80", x"00", x"00", x"00"),
    (x"1B", x"00", x"00", x"00"), (x"36", x"00", x"00", x"00")
  );
  -- vsg_on

  --! @brief Compute the AES S-box using Canright's composite-field GF(((2^2)^2)^2) logic.
  --! @param data_in Input byte.
  --! @return Substituted byte (bit-exact with FIPS-197 AES_SBOX_C, zero ROM tables).
  function aes_sbox_canright (
    data_in : byte_t
  ) return byte_t;

  --! @brief Apply the AES S-box to all 4 bytes of a 32-bit word.
  --! @param data_in Input 32-bit word.
  --! @param compact_sbox Use Canright composite-field S-box instead of 256x8 ROM LUT.
  --! @return Substituted 32-bit word.
  function aes_subword (
    data_in      : word_t;
    compact_sbox : boolean := false
  ) return word_t;

  --! @brief Apply FIPS-197 SubBytes across all 16 bytes of the AES state.
  --! @param state Input 16-byte AES state.
  --! @param compact_sbox Use Canright composite-field S-box instead of 256x8 ROM LUT.
  --! @return Substituted 16-byte AES state.
  function aes_sub_bytes (
    state        : state_bytes_t;
    compact_sbox : boolean := false
  ) return state_bytes_t;

  --! @brief Apply FIPS-197 ShiftRows permutation to the 4x4 state matrix.
  --! @param state Input 16-byte AES state.
  --! @return Row-shifted 16-byte AES state.
  function aes_shift_rows (
    state: state_bytes_t
  ) return state_bytes_t;

  --! @brief Apply FIPS-197 MixColumns over GF(2^8) to all 4 state columns.
  --! @param state Input 16-byte AES state.
  --! @return Column-mixed 16-byte AES state.
  function aes_mix_columns (
    state: state_bytes_t
  ) return state_bytes_t;

  --! @brief XOR the 16-byte AES state with a 16-byte round key.
  --! @param state Input 16-byte AES state.
  --! @param round_key 16-byte round key.
  --! @return Updated 16-byte AES state.
  function aes_add_round_key (
    state: state_bytes_t;
    round_key: state_bytes_t
  ) return state_bytes_t;

  --! @brief Rotate a 32-bit word left by 1 byte (FIPS-197 RotWord).
  --! @param data_in Input 32-bit word.
  --! @return Rotated 32-bit word.
  function rot_word (
    data_in: word_t
  ) return word_t;

  --! @brief Expand a complete AES key schedule combinationally (reference/testing).
  --! @param key Base key words (Nk valid words starting at index 0).
  --! @param num_rounds Number of AES rounds (10, 12, or 14).
  --! @param nk Number of 32-bit words in the base key (4, 6, or 8).
  --! @return Flat word array of expanded round keys.
  function aes_key_expansion (
    key: key_words_t;
    num_rounds: integer;
    nk: integer
  ) return round_keys_w_arr_t;

  --! @brief Advance iterative key expansion by one 128-bit round key using a single shared SubWord instance.
  --! @param enable_aes192 Compile-time enable for AES-192 phase logic.
  --! @param key_type_i Active key size (KT_AES128, KT_AES192, or KT_AES256).
  --! @param is_round_odd_i LSB of the current round index (selects AES-256 SubWord vs. RotWord+Rcon step).
  --! @param phase192_i Modulo-3 alignment phase counter for AES-192 (Nk = 6).
  --! @param key_state_v_io Shift-register window holding the most recent 8 key words.
  --! @param rcon_r_io Running GF(2^8) round constant register updated via xtimes2.
  --! @param next_round_key_v_o Resulting 4-word (128-bit) round key for the current step.
  procedure aes_next_round_key (
    constant enable_aes192      : boolean;
    constant key_type_i         : in key_type_t;
    constant is_round_odd_i     : in std_logic;
    constant phase192_i         : in unsigned(1 downto 0);
    variable key_state_v_io     : inout key_words_t;
    signal rcon_r_io            : inout std_logic_vector(7 downto 0);
    variable next_round_key_v_o : out round_key_t;
    constant compact_sbox       : boolean := false
  );

end package aes_funcs;

package body aes_funcs is

  ------------------------------------------------------
  --! Canright GF(((2^2)^2)^2) Composite-Field AES S-Box
  ------------------------------------------------------

  function gf_sq_2 (
    a : std_logic_vector(1 downto 0)
  ) return std_logic_vector is
  begin
    return a(0) & a(1);
  end function gf_sq_2;

  function gf_sclw_2 (
    a : std_logic_vector(1 downto 0)
  ) return std_logic_vector is
  begin
    return a(0) & (a(1) xor a(0));
  end function gf_sclw_2;

  function gf_mul_2 (
    a : std_logic_vector(1 downto 0);
    b : std_logic_vector(1 downto 0)
  ) return std_logic_vector is
    variable v_ab : std_logic;
  begin
    v_ab := (a(1) xor a(0)) and (b(1) xor b(0));
    return ((a(1) and b(1)) xor v_ab) & ((a(0) and b(0)) xor v_ab);
  end function gf_mul_2;

  function gf_mul_4 (
    a : std_logic_vector(3 downto 0);
    b : std_logic_vector(3 downto 0)
  ) return std_logic_vector is
    variable v_ph : std_logic_vector(1 downto 0);
    variable v_pl : std_logic_vector(1 downto 0);
    variable v_p  : std_logic_vector(1 downto 0);
  begin
    v_ph := gf_mul_2(a(3 downto 2), b(3 downto 2));
    v_pl := gf_mul_2(a(1 downto 0), b(1 downto 0));
    v_p  := gf_sclw_2(gf_mul_2(a(3 downto 2) xor a(1 downto 0), b(3 downto 2) xor b(1 downto 0)));
    return (v_ph xor v_p) & (v_pl xor v_p);
  end function gf_mul_4;

  function gf_inv_4 (
    a : std_logic_vector(3 downto 0)
  ) return std_logic_vector is
    variable v_aa : std_logic_vector(1 downto 0);
    variable v_ab : std_logic_vector(1 downto 0);
    variable v_d  : std_logic_vector(1 downto 0);
  begin
    v_aa := gf_sclw_2(gf_sq_2(a(3 downto 2) xor a(1 downto 0)));
    v_ab := gf_mul_2(a(3 downto 2), a(1 downto 0));
    v_d  := gf_sq_2(v_aa xor v_ab);
    return gf_mul_2(v_d, a(1 downto 0)) & gf_mul_2(v_d, a(3 downto 2));
  end function gf_inv_4;

  function gf_sq_scl_4 (
    a : std_logic_vector(3 downto 0)
  ) return std_logic_vector is
  begin
    return (a(3) xor a(2)) & a(2) & (a(2) xor a(0)) & (a(3) xor a(1));
  end function gf_sq_scl_4;

  function aes_sbox_canright (
    data_in : byte_t
  ) return byte_t is
    variable v_y  : byte_t;
    variable v_aa : std_logic_vector(3 downto 0);
    variable v_ab : std_logic_vector(3 downto 0);
    variable v_d  : std_logic_vector(3 downto 0);
    variable v_z  : byte_t;
    variable v_o  : byte_t;
  begin
    -- Basis change: GF(2^8) polynomial -> Canright normal basis [Y^16,Y]x[Z^4,Z]x[W^2,W]
    v_y(7) := data_in(7) xor data_in(6) xor data_in(3) xor data_in(0);
    v_y(6) := data_in(7) xor data_in(6) xor data_in(4) xor data_in(3) xor data_in(0);
    v_y(5) := data_in(5) xor data_in(3) xor data_in(1) xor data_in(0);
    v_y(4) := data_in(7) xor data_in(3) xor data_in(2) xor data_in(0);
    v_y(3) := data_in(4) xor data_in(3) xor data_in(0);
    v_y(2) := data_in(6) xor data_in(5) xor data_in(4) xor data_in(3) xor data_in(1) xor data_in(0);
    v_y(1) := data_in(5) xor data_in(2) xor data_in(0);
    v_y(0) := data_in(6) xor data_in(4) xor data_in(0);

    -- Multiplicative inverse in GF((2^4)^2) normal basis
    v_aa := gf_sq_scl_4(v_y(7 downto 4) xor v_y(3 downto 0));
    v_ab := gf_mul_4(v_y(7 downto 4), v_y(3 downto 0));
    v_d  := gf_inv_4(v_aa xor v_ab);
    v_z  := gf_mul_4(v_d, v_y(3 downto 0)) & gf_mul_4(v_d, v_y(7 downto 4));

    -- Combined inverse basis change + FIPS-197 affine transformation (xor 0x63)
    v_o(7) := v_z(5) xor v_z(4) xor v_z(2) xor v_z(1);
    v_o(6) := v_z(7) xor v_z(6) xor v_z(5) xor v_z(3) xor v_z(2) xor v_z(1) xor '1';
    v_o(5) := v_z(7) xor v_z(5) xor v_z(4) xor v_z(0) xor '1';
    v_o(4) := v_z(7) xor v_z(6) xor v_z(2) xor v_z(1) xor v_z(0);
    v_o(3) := v_z(7) xor v_z(5) xor v_z(3) xor v_z(1) xor v_z(0);
    v_o(2) := v_z(7) xor v_z(5) xor v_z(1);
    v_o(1) := v_z(7) xor v_z(2) xor v_z(0) xor '1';
    v_o(0) := v_z(7) xor v_z(6) xor v_z(5) xor v_z(4) xor v_z(3) xor v_z(2) xor v_z(1) xor '1';
    return v_o;
  end function aes_sbox_canright;

  ------------------------------------------------------
  --! AES sbox (ROM LUT or Canright composite-field)
  ------------------------------------------------------

  function aes_sbox (
    data_in      : byte_t;
    compact_sbox : boolean := false
  ) return byte_t is
  begin

    if (compact_sbox) then
      return aes_sbox_canright(data_in);
    else
      return AES_SBOX_C(to_integer(unsigned(data_in)));
    end if;

  end function aes_sbox;

  ------------------------------------------------------
  --! AES subword
  ------------------------------------------------------

  function aes_subword (
    data_in      : word_t;
    compact_sbox : boolean := false
  ) return word_t is

    variable temp : word_t;

  begin

    temp(31 downto 24) := aes_sbox(data_in(31 downto 24), compact_sbox);
    temp(23 downto 16) := aes_sbox(data_in(23 downto 16), compact_sbox);
    temp(15 downto 8)  := aes_sbox(data_in(15 downto 8), compact_sbox);
    temp(7 downto 0)   := aes_sbox(data_in(7 downto 0), compact_sbox);

    return temp;

  end function aes_subword;

  ------------------------------------------------------
  --! AES sub_bytes
  ------------------------------------------------------

  function aes_sub_bytes (
    state        : state_bytes_t;
    compact_sbox : boolean := false
  ) return state_bytes_t is

    variable next_state : state_bytes_t;

  begin

    for i in 0 to C_NB_STATE - 1 loop
      next_state(i) := aes_sbox(state(i), compact_sbox);
    end loop;

    return next_state;

  end function aes_sub_bytes;

  --    X
  -- row-major     column-major
  --  0  1  2  3   0  4  8 12
  --  4  5  6  7   1  5  9 13
  --  8  9 10 11   2  6 10 14
  -- 12 13 14 15   3  7 11 15

  function aes_shift_rows (
    state: state_bytes_t
  ) return state_bytes_t is

    variable next_state : state_bytes_t;

  begin

    -- first row not shifted
    next_state(0)  := state(0);
    next_state(4)  := state(4);
    next_state(8)  := state(8);
    next_state(12) := state(12);

    -- second row shifted left once
    next_state(1)  := state(5);
    next_state(5)  := state(9);
    next_state(9)  := state(13);
    next_state(13) := state(1);

    -- third row shifted left twice
    next_state(2)  := state(10);
    next_state(10) := state(2);
    next_state(6)  := state(14);
    next_state(14) := state(6);

    -- forth row shifted left thrice => shif right once
    next_state(15) := state(11);
    next_state(11) := state(7);
    next_state(7)  := state(3);
    next_state(3)  := state(15);

    return next_state;

  end function aes_shift_rows;

  function xtimes2 (
    input_in: byte_t
  ) return byte_t is

    variable temp_v : byte_t;

  begin

    if (input_in(7) = '0') then
      temp_v := input_in(6 downto 0) & '0';
    else
      temp_v := (input_in(6 downto 0) & '0') xor b"00011011";
    end if;

    return temp_v;

  end function xtimes2;

  function xtimes3 (
    input_in: byte_t
  ) return byte_t is

    variable temp_v : byte_t;

  begin

    temp_v := xtimes2(input_in) xor input_in;
    return temp_v;

  end function xtimes3;

  function aes_mix_columns (
    state: state_bytes_t
  ) return state_bytes_t is

    variable next_state_v : state_bytes_t;
    variable col_v        : integer;

  begin

    for i in 0 to 3 loop
      col_v                   := i * 4;
      next_state_v(0 + col_v) := xtimes2(state(0 + col_v)) xor xtimes3(state(1 + col_v))
                                 xor state(2 + col_v) xor state(3 + col_v);
      next_state_v(1 + col_v) := state(0 + col_v) xor xtimes2(state(1 + col_v))
                                 xor xtimes3(state(2 + col_v)) xor state(3 + col_v);
      next_state_v(2 + col_v) := state(0 + col_v) xor state(1 + col_v)
                                 xor xtimes2(state(2 + col_v)) xor xtimes3(state(3 + col_v));
      next_state_v(3 + col_v) := xtimes3(state(0 + col_v)) xor state(1 + col_v)
                                 xor state(2 + col_v) xor xtimes2(state(3 + col_v));
    end loop;

    return next_state_v;

  end function aes_mix_columns;

  function aes_add_round_key (
    state: state_bytes_t;
    round_key: state_bytes_t
  ) return state_bytes_t is

    variable next_state_v : state_bytes_t;
    variable col_v        : integer;

  begin

    for i in 0 to 3 loop
      col_v                   := i * 4;
      next_state_v(col_v + 0) := state(col_v + 0) xor round_key(col_v + 0);
      next_state_v(col_v + 1) := state(col_v + 1) xor round_key(col_v + 1);
      next_state_v(col_v + 2) := state(col_v + 2) xor round_key(col_v + 2);
      next_state_v(col_v + 3) := state(col_v + 3) xor round_key(col_v + 3);
    end loop;

    return next_state_v;

  end function aes_add_round_key;

  function rot_word (
    data_in: word_t
  ) return word_t is

    variable temp_v : word_t;

  begin

    temp_v := data_in(31 - 8 downto 0) & data_in(31 downto 31 - 8 + 1);
    return temp_v;

  end function rot_word;

  function aes_key_expansion (
    key: key_words_t;
    num_rounds: integer;
    nk: integer
  ) return round_keys_w_arr_t is

    variable round_keys  : round_keys_w_arr_t;
    variable v_w_idx_ctr : integer;
    variable v_temp      : word_t;
  begin

    v_w_idx_ctr := 0;

    while (v_w_idx_ctr < nk) loop
      round_keys(v_w_idx_ctr) := key(v_w_idx_ctr);
      v_w_idx_ctr             := v_w_idx_ctr + 1;
    end loop;

    while (v_w_idx_ctr <= 4 * num_rounds + 3) loop
      v_temp := round_keys(v_w_idx_ctr - 1);

      if ((v_w_idx_ctr mod nk) = 0) then
        v_temp := aes_subword(rot_word(v_temp)) xor RCON_C(v_w_idx_ctr / nk - 1);
      elsif (nk = 8 and (v_w_idx_ctr mod nk) = 4) then
        v_temp := aes_subword(v_temp);
      end if;

      round_keys(v_w_idx_ctr) := round_keys(v_w_idx_ctr - nk) xor v_temp;
      v_w_idx_ctr             := v_w_idx_ctr + 1;
    end loop;

    return round_keys;

  end function aes_key_expansion;

  procedure aes_next_round_key (
    constant enable_aes192      : boolean;
    constant key_type_i         : in key_type_t;
    constant is_round_odd_i     : in std_logic;
    constant phase192_i         : in unsigned(1 downto 0);
    variable key_state_v_io     : inout key_words_t;
    signal rcon_r_io            : inout std_logic_vector(7 downto 0);
    variable next_round_key_v_o : out round_key_t;
    constant compact_sbox       : boolean := false
  ) is

    variable v_temp     : word_t;
    variable v_nw0 : word_t;
    variable v_nw1 : word_t;
    variable v_nw2 : word_t;
    variable v_nw3 : word_t;
    variable v_subword_in, v_subword_out : word_t;

  begin

    case key_type_i is
      when kt_aes128 =>
        v_subword_in := rot_word(key_state_v_io(7));
      when kt_aes256 =>
        if (is_round_odd_i = '0') then
          v_subword_in := rot_word(key_state_v_io(7));
        else
          v_subword_in := key_state_v_io(7);
        end if;
      when kt_aes192 =>
        if (enable_aes192) then
          if (phase192_i = "01") then
            v_nw0        := key_state_v_io(2) xor key_state_v_io(7);
            v_nw1        := key_state_v_io(3) xor v_nw0;
            v_subword_in := rot_word(v_nw1);
          else
            v_subword_in := rot_word(key_state_v_io(7));
          end if;
        end if;
    end case;

    v_subword_out := aes_subword(v_subword_in, compact_sbox);

    case key_type_i is
      when kt_aes128 =>
        v_temp    := v_subword_out xor (rcon_r_io & x"000000");
        v_nw0     := key_state_v_io(4) xor v_temp;
        v_nw1     := key_state_v_io(5) xor v_nw0;
        v_nw2     := key_state_v_io(6) xor v_nw1;
        v_nw3     := key_state_v_io(7) xor v_nw2;
        rcon_r_io <= xtimes2(rcon_r_io);
      when kt_aes256 =>
        if (is_round_odd_i = '0') then
          v_temp    := v_subword_out xor (rcon_r_io & x"000000");
          v_nw0     := key_state_v_io(0) xor v_temp;
          v_nw1     := key_state_v_io(1) xor v_nw0;
          v_nw2     := key_state_v_io(2) xor v_nw1;
          v_nw3     := key_state_v_io(3) xor v_nw2;
          rcon_r_io <= xtimes2(rcon_r_io);
        else
          v_temp := v_subword_out;
          v_nw0  := key_state_v_io(0) xor v_temp;
          v_nw1  := key_state_v_io(1) xor v_nw0;
          v_nw2  := key_state_v_io(2) xor v_nw1;
          v_nw3  := key_state_v_io(3) xor v_nw2;
        end if;
      when kt_aes192 =>
        if (enable_aes192) then
          case phase192_i is
            when "00" =>
              v_temp    := v_subword_out xor (rcon_r_io & x"000000");
              v_nw0     := key_state_v_io(2) xor v_temp;
              v_nw1     := key_state_v_io(3) xor v_nw0;
              v_nw2     := key_state_v_io(4) xor v_nw1;
              v_nw3     := key_state_v_io(5) xor v_nw2;
              rcon_r_io <= xtimes2(rcon_r_io);
            when "01" =>
              v_temp    := v_subword_out xor (rcon_r_io & x"000000");
              v_nw2     := key_state_v_io(4) xor v_temp;
              v_nw3     := key_state_v_io(5) xor v_nw2;
              rcon_r_io <= xtimes2(rcon_r_io);
            when others => -- "10"
              v_nw0 := key_state_v_io(2) xor key_state_v_io(7);
              v_nw1 := key_state_v_io(3) xor v_nw0;
              v_nw2 := key_state_v_io(4) xor v_nw1;
              v_nw3 := key_state_v_io(5) xor v_nw2;
          end case;
        end if;
    end case;

    -- Shift the new values into the key state shift register array
    key_state_v_io(0 to 3) := key_state_v_io(4 to 7);
    key_state_v_io(4)      := v_nw0;
    key_state_v_io(5)      := v_nw1;
    key_state_v_io(6)      := v_nw2;
    key_state_v_io(7)      := v_nw3;

    -- for AES-192 Nk = 6 is missalined with the 4-word boundary so the shif by 2 compared to 128 and 256
    if (enable_aes192) then
      if (key_type_i = kt_aes192) then
        next_round_key_v_o := (key_state_v_io(2), key_state_v_io(3), key_state_v_io(4), key_state_v_io(5));
      else
        next_round_key_v_o := (key_state_v_io(4), key_state_v_io(5), key_state_v_io(6), key_state_v_io(7));
      end if;
    else
      next_round_key_v_o := (key_state_v_io(4), key_state_v_io(5), key_state_v_io(6), key_state_v_io(7));
    end if;

  end procedure aes_next_round_key;

end package body aes_funcs;
