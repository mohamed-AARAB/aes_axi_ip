--! @file aes_pkg.vhd
--! @brief Core AES constants, types, S-box lookup table, and packing utilities.
--! @details Defines FIPS-197 AES state/key data types, key-size encodings, the
--!          forward S-box table, and conversion functions between packed
--!          big-endian std_logic_vector representations and structured arrays.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Shared AES package containing constants, types, and conversion helpers.
package aes_pkg is

  --! @name AES Dimension & Key-Size Constants
  --! @{
  constant C_NB_WORD          : natural := 4;  --!< Number of bytes per 32-bit AES word.
  constant C_MAX_NW_KEY       : natural := 8;  --!< Maximum key length in 32-bit words (AES-256).
  constant C_MAX_N_ROUND_KEYS : natural := 15; --!< Maximum number of 128-bit round keys (AES-256: Nr + 1).
  constant C_NB_STATE         : natural := 16; --!< Number of bytes in the 128-bit AES state matrix.

  constant C_NWK_AES128 : natural := 4; --!< AES-128 key length in 32-bit words (Nk = 4).
  constant C_NWK_AES192 : natural := 6; --!< AES-192 key length in 32-bit words (Nk = 6).
  constant C_NWK_AES256 : natural := 8; --!< AES-256 key length in 32-bit words (Nk = 8).

  constant C_NRK_AES128 : natural := 11; --!< AES-128 total round keys (Nr + 1 = 11).
  constant C_NRK_AES192 : natural := 13; --!< AES-192 total round keys (Nr + 1 = 13).
  constant C_NRK_AES256 : natural := 15; --!< AES-256 total round keys (Nr + 1 = 15).

  constant C_KT_AES128 : std_logic_vector(1 downto 0) := "00"; --!< Key-size encoding for AES-128.
  constant C_KT_AES192 : std_logic_vector(1 downto 0) := "01"; --!< Key-size encoding for AES-192.
  constant C_KT_AES256 : std_logic_vector(1 downto 0) := "10"; --!< Key-size encoding for AES-256.
  constant C_KT_ERR    : std_logic_vector(1 downto 0) := "11"; --!< Reserved/invalid key-size encoding.
  --! @}

  --! @name AES Data Types
  --! @{
  subtype byte_t is std_logic_vector(7 downto 0); --!< Single AES byte (GF(2^8) element).

  subtype word_t is std_logic_vector(31 downto 0); --!< 32-bit AES word (4 big-endian bytes).

  type sbox_array_t is array(0 to 255) of byte_t; --!< 256-entry forward AES S-box LUT type.

  type key_words_t is array(0 to C_MAX_NW_KEY - 1) of word_t; --!< Up to 8 words holding a 256-bit key state.

  type round_key_t is array(0 to 3) of word_t; --!< Single 128-bit round key represented as 4 words.

  type round_keys_arr_t is array(0 to C_NRK_AES256 - 1) of round_key_t; --!< Array of all AES round keys.

  type round_keys_w_arr_t is array(0 to C_NRK_AES256 * 4 - 1) of word_t; --!< Flat word array for full key schedule.

  --! Internal enumerated key-size selector.
  type key_type_t is (KT_AES128, KT_AES192, KT_AES256);

  --! 16-byte AES state array ordered column-major per FIPS-197 byte indexing (0..15).
  type state_bytes_t is array(0 to C_NB_STATE - 1) of byte_t;
  --! @}

  --! Forward FIPS-197 AES SubBytes substitution table.
  constant AES_SBOX_C : sbox_array_t :=
  (
    x"63", x"7c", x"77", x"7b", x"f2", x"6b", x"6f", x"c5", x"30", x"01", x"67", x"2b",
    x"fe", x"d7", x"ab", x"76", x"ca", x"82", x"c9", x"7d", x"fa", x"59", x"47", x"f0",
    x"ad", x"d4", x"a2", x"af", x"9c", x"a4", x"72", x"c0", x"b7", x"fd", x"93", x"26",
    x"36", x"3f", x"f7", x"cc", x"34", x"a5", x"e5", x"f1", x"71", x"d8", x"31", x"15",
    x"04", x"c7", x"23", x"c3", x"18", x"96", x"05", x"9a", x"07", x"12", x"80", x"e2",
    x"eb", x"27", x"b2", x"75", x"09", x"83", x"2c", x"1a", x"1b", x"6e", x"5a", x"a0",
    x"52", x"3b", x"d6", x"b3", x"29", x"e3", x"2f", x"84", x"53", x"d1", x"00", x"ed",
    x"20", x"fc", x"b1", x"5b", x"6a", x"cb", x"be", x"39", x"4a", x"4c", x"58", x"cf",
    x"d0", x"ef", x"aa", x"fb", x"43", x"4d", x"33", x"85", x"45", x"f9", x"02", x"7f",
    x"50", x"3c", x"9f", x"a8", x"51", x"a3", x"40", x"8f", x"92", x"9d", x"38", x"f5",
    x"bc", x"b6", x"da", x"21", x"10", x"ff", x"f3", x"d2", x"cd", x"0c", x"13", x"ec",
    x"5f", x"97", x"44", x"17", x"c4", x"a7", x"7e", x"3d", x"64", x"5d", x"19", x"73",
    x"60", x"81", x"4f", x"dc", x"22", x"2a", x"90", x"88", x"46", x"ee", x"b8", x"14",
    x"de", x"5e", x"0b", x"db", x"e0", x"32", x"3a", x"0a", x"49", x"06", x"24", x"5c",
    x"c2", x"d3", x"ac", x"62", x"91", x"95", x"e4", x"79", x"e7", x"c8", x"37", x"6d",
    x"8d", x"d5", x"4e", x"a9", x"6c", x"56", x"f4", x"ea", x"65", x"7a", x"ae", x"08",
    x"ba", x"78", x"25", x"2e", x"1c", x"a6", x"b4", x"c6", x"e8", x"dd", x"74", x"1f",
    x"4b", x"bd", x"8b", x"8a", x"70", x"3e", x"b5", x"66", x"48", x"03", x"f6", x"0e",
    x"61", x"35", x"57", x"b9", x"86", x"c1", x"1d", x"9e", x"e1", x"f8", x"98", x"11",
    x"69", x"d9", x"8e", x"94", x"9b", x"1e", x"87", x"e9", x"ce", x"55", x"28", x"df",
    x"8c", x"a1", x"89", x"0d", x"bf", x"e6", x"42", x"68", x"41", x"99", x"2d", x"0f",
    x"b0", x"54", x"bb", x"16"
  );

  --! @name Packing & Conversion Functions
  --! @{

  --! @brief Unpack a big-endian 256-bit key vector into 8 32-bit words (word 0 = MSB).
  --! @param data_in 256-bit big-endian key vector.
  --! @return Array of 8 32-bit key words.
  function slv_to_kw (
    data_in: std_logic_vector(255 downto 0)
  ) return key_words_t;

  --! @brief Pack 8 32-bit key words into a big-endian 256-bit vector.
  --! @param data_in Array of 8 32-bit key words.
  --! @return 256-bit big-endian key vector.
  function kw_to_slv (
    data_in: key_words_t
  ) return std_logic_vector;

  --! @brief Unpack a big-endian 128-bit vector into a 16-byte AES state array (byte 0 = MSB).
  --! @param data_in 128-bit big-endian data block.
  --! @return 16-byte state array.
  function slv_to_stb (
    data_in: std_logic_vector(127 downto 0)
  ) return state_bytes_t;

  --! @brief Pack a 16-byte AES state array into a big-endian 128-bit vector.
  --! @param data_in 16-byte state array.
  --! @return 128-bit big-endian data block.
  function stb_to_slv (
    data_in: state_bytes_t
  ) return std_logic_vector;

  --! @brief Convert a 4-word round key into a 16-byte AES state array.
  --! @param data_in 4-word round key.
  --! @return 16-byte state array.
  function rk_to_stb (
    data_in: round_key_t
  ) return state_bytes_t;

  --! @brief Pack a 4-word round key into a big-endian 128-bit vector.
  --! @param data_in 4-word round key.
  --! @return 128-bit big-endian round key vector.
  function rk_to_slv (
    data_in: round_key_t
  ) return std_logic_vector;
  --! @}
end package aes_pkg;

package body aes_pkg is

  function kw_to_slv (
    data_in: key_words_t
  )
    return std_logic_vector is

    variable v_temp : std_logic_vector(255 downto 0);

  begin

    v_temp := data_in(0) & data_in(1) & data_in(2) & data_in(3) &
              data_in(4) & data_in(5) & data_in(6) & data_in(7);
    return v_temp;

  end function kw_to_slv;

  function slv_to_kw (
    data_in: std_logic_vector(255 downto 0)
  )
    return key_words_t is

    variable v_temp : key_words_t;

  begin

    v_temp(0) := data_in(255 downto 224);
    v_temp(1) := data_in(223 downto 192);
    v_temp(2) := data_in(191 downto 160);
    v_temp(3) := data_in(159 downto 128);
    v_temp(4) := data_in(127 downto 96);
    v_temp(5) := data_in(95 downto 64);
    v_temp(6) := data_in(63 downto 32);
    v_temp(7) := data_in(31 downto 0);
    return v_temp;

  end function slv_to_kw;

  function slv_to_stb (
    data_in: std_logic_vector(127 downto 0)
  ) return state_bytes_t is

    variable v_temp      : state_bytes_t;
    constant C_TEMP_HIGH : integer := v_temp'high;

  begin

    for i in v_temp'range loop
      v_temp(C_TEMP_HIGH - i) := data_in((8 * (i + 1) - 1) downto 8 * i);
    end loop;

    return v_temp;

  end function slv_to_stb;

  function stb_to_slv (
    data_in: state_bytes_t

  ) return std_logic_vector is

    variable v_temp : std_logic_vector(127 downto 0);

  begin

    v_temp := data_in(0) & data_in(1) & data_in(2) & data_in(3) &
              data_in(4) & data_in(5) & data_in(6) & data_in(7) &
              data_in(8) & data_in(9) & data_in(10) & data_in(11) &
              data_in(12) & data_in(13) & data_in(14) & data_in(15);
    return v_temp;

  end function stb_to_slv;

  function rk_to_stb (
    data_in: round_key_t
  ) return state_bytes_t is

    variable v_temp : state_bytes_t;

  begin

    for w in data_in'range loop
      -- report "w: " & integer'image(w) & " data_in'high: " & integer'image(data_in'high);
      v_temp(w * 4)     := data_in(w)(31 downto 24);
      v_temp(w * 4 + 1) := data_in(w)(23 downto 16);
      v_temp(w * 4 + 2) := data_in(w)(15 downto 8);
      v_temp(w * 4 + 3) := data_in(w)(7 downto 0);
    end loop;

    return v_temp;

  end function rk_to_stb;

  function rk_to_slv (
    data_in: round_key_t
  ) return std_logic_vector is

    variable v_temp : std_logic_vector(127 downto 0);

  begin

    v_temp(127 downto 96) := data_in(0);
    v_temp(95 downto 64)  := data_in(1);
    v_temp(63 downto 32)  := data_in(2);
    v_temp(31 downto 0)   := data_in(3);

    return v_temp;

  end function rk_to_slv;

end package body aes_pkg;
