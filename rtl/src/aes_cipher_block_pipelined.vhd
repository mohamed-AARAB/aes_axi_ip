--! @file aes_cipher_block_pipelined.vhd
--! @brief Fully unrolled, 15-stage pipelined FIPS-197 AES-128/192/256 encryption core.
--! @details Sustains 100% line rate (one 128-bit block every clock cycle, zero
--!          bubble cycles) across AES-128, optional AES-192, and AES-256 with
--!          a fixed 15-cycle latency (stage 0 initial AddRoundKey + stages
--!          1..14 rounds). Shorter key sizes execute their final no-MixColumns
--!          round at stage 10 (AES-128) or stage 12 (AES-192) and bypass
--!          remaining stages so output ordering is strictly preserved even
--!          across runtime key-size transitions. Global stall control freezes
--!          all pipeline registers cleanly under downstream backpressure while
--!          keeping plaintext_ready_o independent of plaintext_valid_i.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;
use work.aes_funcs.all;

--! @brief Line-rate 1-block/cycle pipelined AES-128/192/256 encryption block.
entity aes_cipher_block_pipelined is
  generic (
    G_ENABLE_AES192 : boolean := true; --!< Enable AES-192 final-round tap at stage 12 (pruned when false).
    G_COMPACT_SBOX  : boolean := false --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Parallel Round-Key Bank Interface
    --! @{
    round_keys_i : in    round_keys_arr_t;             --!< All 15 128-bit round keys (0..14) supplied simultaneously.
    key_size_i   : in    std_logic_vector(1 downto 0); --!< Key size encoding: "00"=128, "01"=192, "10"=256.
    --! @}

    --! @name Plaintext Input Stream (1 Block / Cycle)
    --! @{
    plaintext_i       : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian input block.
    plaintext_valid_i : in    std_logic;                      --!< Input block valid handshake.
    plaintext_ready_o : out   std_logic;                      --!< Pipeline advance ready (indep. of valid).
    --! @}

    --! @name Ciphertext Output Stream (1 Block / Cycle)
    --! @{
    ciphertext_o       : out   std_logic_vector(127 downto 0); --!< Registered 128-bit big-endian encrypted block.
    ciphertext_valid_o : out   std_logic;                      --!< Output block valid handshake.
    ciphertext_ready_i : in    std_logic                       --!< Downstream ready handshake.
  --! @}
  );
end entity aes_cipher_block_pipelined;

architecture rtl of aes_cipher_block_pipelined is

  constant C_STAGES : positive := 15; -- Stage 0 (AddRoundKey0) + Stages 1..14 (AES rounds)

  type state_pipe_t is array(0 to C_STAGES - 1) of state_bytes_t;
  type ksize_pipe_t is array(0 to C_STAGES - 1) of std_logic_vector(1 downto 0);

  signal r_state : state_pipe_t;
  signal r_ksize : ksize_pipe_t;
  signal r_valid : std_logic_vector(0 to C_STAGES - 1);

  signal w_pipe_en : std_logic;

  --! @brief Execute one AES cipher round (SubBytes -> ShiftRows -> [MixColumns] -> AddRoundKey).
  function aes_round (
    state    : state_bytes_t;
    rk       : round_key_t;
    mix_cols : boolean
  ) return state_bytes_t is
    variable v_s : state_bytes_t;
  begin
    v_s := aes_sub_bytes(state, G_COMPACT_SBOX);
    v_s := aes_shift_rows(v_s);
    if (mix_cols) then
      v_s := aes_mix_columns(v_s);
    end if;
    v_s := aes_add_round_key(v_s, rk_to_stb(rk));
    return v_s;
  end function aes_round;

begin

  -- Pipeline advances whenever output register is empty or being consumed now
  w_pipe_en         <= (not r_valid(C_STAGES - 1)) or ciphertext_ready_i;
  plaintext_ready_o <= w_pipe_en;

  ciphertext_o       <= stb_to_slv(r_state(C_STAGES - 1));
  ciphertext_valid_o <= r_valid(C_STAGES - 1);

  p_pipeline : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_valid <= (others => '0');
        r_ksize <= (others => C_KT_AES128);
        r_state <= (others => (others => (others => '0')));
      elsif (w_pipe_en = '1') then
        ------------------------------------------------------------------------
        -- Stage 0: Initial AddRoundKey (RK[0])
        ------------------------------------------------------------------------
        r_valid(0) <= plaintext_valid_i;
        if (plaintext_valid_i = '1') then
          r_ksize(0) <= key_size_i;
          r_state(0) <= aes_add_round_key(slv_to_stb(plaintext_i), rk_to_stb(round_keys_i(0)));
        end if;

        ------------------------------------------------------------------------
        -- Stages 1..9: Full AES rounds common to AES-128, AES-192, and AES-256
        ------------------------------------------------------------------------
        for s in 1 to 9 loop
          r_valid(s) <= r_valid(s - 1);
          if (r_valid(s - 1) = '1') then
            r_ksize(s) <= r_ksize(s - 1);
            r_state(s) <= aes_round(r_state(s - 1), round_keys_i(s), mix_cols => true);
          end if;
        end loop;

        ------------------------------------------------------------------------
        -- Stage 10: Final round for AES-128 (no MixColumns); normal round for 192/256
        ------------------------------------------------------------------------
        r_valid(10) <= r_valid(9);
        if (r_valid(9) = '1') then
          r_ksize(10) <= r_ksize(9);
          if (r_ksize(9) = C_KT_AES128) then
            r_state(10) <= aes_round(r_state(9), round_keys_i(10), mix_cols => false);
          else
            r_state(10) <= aes_round(r_state(9), round_keys_i(10), mix_cols => true);
          end if;
        end if;

        ------------------------------------------------------------------------
        -- Stage 11: Bypass for AES-128; normal round for AES-192/256
        ------------------------------------------------------------------------
        r_valid(11) <= r_valid(10);
        if (r_valid(10) = '1') then
          r_ksize(11) <= r_ksize(10);
          if (r_ksize(10) = C_KT_AES128) then
            r_state(11) <= r_state(10);
          else
            r_state(11) <= aes_round(r_state(10), round_keys_i(11), mix_cols => true);
          end if;
        end if;

        ------------------------------------------------------------------------
        -- Stage 12: Bypass for 128; final round for 192; normal round for 256
        ------------------------------------------------------------------------
        r_valid(12) <= r_valid(11);
        if (r_valid(11) = '1') then
          r_ksize(12) <= r_ksize(11);
          if (r_ksize(11) = C_KT_AES128) then
            r_state(12) <= r_state(11);
          elsif (G_ENABLE_AES192 and (r_ksize(11) = C_KT_AES192)) then
            r_state(12) <= aes_round(r_state(11), round_keys_i(12), mix_cols => false);
          else
            r_state(12) <= aes_round(r_state(11), round_keys_i(12), mix_cols => true);
          end if;
        end if;

        ------------------------------------------------------------------------
        -- Stage 13: Normal round for AES-256; bypass for AES-128/192
        ------------------------------------------------------------------------
        r_valid(13) <= r_valid(12);
        if (r_valid(12) = '1') then
          r_ksize(13) <= r_ksize(12);
          if (r_ksize(12) = C_KT_AES256) then
            r_state(13) <= aes_round(r_state(12), round_keys_i(13), mix_cols => true);
          else
            r_state(13) <= r_state(12);
          end if;
        end if;

        ------------------------------------------------------------------------
        -- Stage 14: Final round for AES-256 (no MixColumns); bypass for AES-128/192
        ------------------------------------------------------------------------
        r_valid(14) <= r_valid(13);
        if (r_valid(13) = '1') then
          r_ksize(14) <= r_ksize(13);
          if (r_ksize(13) = C_KT_AES256) then
            r_state(14) <= aes_round(r_state(13), round_keys_i(14), mix_cols => false);
          else
            r_state(14) <= r_state(13);
          end if;
        end if;
      end if;
    end if;
  end process p_pipeline;

end architecture rtl;
