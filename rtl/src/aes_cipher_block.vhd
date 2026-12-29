--! @file aes_cipher_block.vhd
--! @brief Iterative FIPS-197 AES-128/192/256 encryption block with lookahead capture.
--! @details Performs one AES round per clock cycle with 1-cycle lookahead round-key
--!          address prefetching to match a synchronous registered round-key RAM.
--!          Final-round lookahead capture publishes directly to the registered
--!          output stage and returns immediately to ST_IDLE when unblocked,
--!          achieving 11/13/15 cycles per block for AES-128/192/256 respectively.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;
use work.aes_funcs.all;

--! @brief Iterative 128-bit AES encryption engine with valid/ready streaming ports.
--! @note Assumes round_key_i has 1-cycle synchronous read latency relative to
--!       round_idx_o and holds round key 0 while the engine is idle.
entity aes_cipher_block is
  generic (
    G_COMPACT_SBOX : boolean := false --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Round-Key Lookahead Read Interface
    --! @{
    round_idx_o : out   std_logic_vector(3 downto 0);   --!< Prefetched round-key index driven 1 cycle ahead of use.
    round_key_i : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian round key from registered key RAM.
    key_size_i  : in    std_logic_vector(1 downto 0);   --!< Key size encoding: "00"=128, "01"=192, "10"=256.
    --! @}

    --! @name Plaintext Input Stream
    --! @{
    plaintext_i       : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian input block.
    plaintext_valid_i : in    std_logic;                      --!< Input block valid handshake.
    plaintext_ready_o : out   std_logic;                      --!< High when in ST_IDLE and ready for a block.
    --! @}

    --! @name Ciphertext Output Stream
    --! @{
    ciphertext_o       : out   std_logic_vector(127 downto 0); --!< Registered 128-bit big-endian encrypted block.
    ciphertext_valid_o : out   std_logic;                      --!< Output block valid handshake.
    ciphertext_ready_i : in    std_logic                       --!< Downstream ready handshake.
  --! @}
  );
end entity aes_cipher_block;

-- In this arch the ciphtertext output is registered from the state register
-- rather than derived directly for the state variable

architecture rtl of aes_cipher_block is

  type state_t is (ST_IDLE, ST_CIPHER_BLOCK, ST_WAIT_OUT);

  signal r_state : state_t;

  signal r_rnd_ctr        : unsigned(3 downto 0);
  signal r_rnd_ctr_lim    : unsigned(3 downto 0);
  signal r_rnd_ctr_lim_m1 : unsigned(3 downto 0);

  signal r_aes_state : state_bytes_t;

  signal w_plaintext_ready  : std_logic;
  signal r_ciphertext_valid : std_logic;
  signal r_ciphertext       : std_logic_vector(127 downto 0);

  signal r_last_round : std_logic;

begin

  round_idx_o <= std_logic_vector(to_unsigned(1, round_idx_o'length))
                 when (r_state = ST_IDLE and w_plaintext_ready = '1' and plaintext_valid_i = '1') else
                 (others => '0') when (r_last_round = '1') else
                 std_logic_vector(r_rnd_ctr);

  w_plaintext_ready <= '1' when (r_state = ST_IDLE) else
                       '0';
  plaintext_ready_o <= w_plaintext_ready;

  ciphertext_valid_o <= r_ciphertext_valid;
  ciphertext_o       <= r_ciphertext;

  p_cipher_block : process (clk) is

    variable v_aes_state : state_bytes_t;

  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_state            <= ST_IDLE;
        r_ciphertext_valid <= '0';
        r_ciphertext       <= (others => '0');
        r_aes_state        <= (others => (others => '0'));
        r_rnd_ctr          <= (others => '0');
        r_last_round       <= '0';
      else
        -- Clear output valid upon downstream consumption (may be re-asserted below on same cycle)
        if ((r_ciphertext_valid = '1') and (ciphertext_ready_i = '1')) then
          r_ciphertext_valid <= '0';
        end if;

        case r_state is
          when ST_IDLE =>
            if (plaintext_valid_i = '1' and w_plaintext_ready = '1') then
              r_state      <= ST_CIPHER_BLOCK;
              r_last_round <= '0';

              v_aes_state := slv_to_stb(plaintext_i);
              v_aes_state := aes_add_round_key(v_aes_state, slv_to_stb(round_key_i));
              r_aes_state <= v_aes_state;
              r_rnd_ctr   <= to_unsigned(2, r_rnd_ctr'length(1));

              case key_size_i is
                when C_KT_AES128 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES128, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES128 - 1, r_rnd_ctr_lim'length(1));
                when C_KT_AES192 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES192, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES192 - 1, r_rnd_ctr_lim'length(1));
                when C_KT_AES256 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES256, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES256 - 1, r_rnd_ctr_lim'length(1));
                when others =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES256, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES256 - 1, r_rnd_ctr_lim'length(1));

                  -- synthesis translate_off
                  assert false
                    report "aes_cipher_block: Invalid key_size_i received during plaintext handshake!"
                    severity error;
                  -- synthesis translate_on

              end case;
            end if;
          when ST_CIPHER_BLOCK =>
            r_state <= ST_CIPHER_BLOCK;

            v_aes_state := r_aes_state;
            v_aes_state := aes_sub_bytes(v_aes_state, G_COMPACT_SBOX);
            v_aes_state := aes_shift_rows(v_aes_state);

            if (r_rnd_ctr /= r_rnd_ctr_lim) then
              v_aes_state := aes_mix_columns(v_aes_state);
            end if;

            v_aes_state := aes_add_round_key(v_aes_state, slv_to_stb(round_key_i));

            if (r_rnd_ctr = r_rnd_ctr_lim_m1) then
              r_last_round <= '1';
            end if;

            if (r_rnd_ctr = r_rnd_ctr_lim) then
              r_rnd_ctr <= (others => '0');

              -- Lookahead output capture: publish directly if output reg is free or draining now
              if ((r_ciphertext_valid = '0') or (ciphertext_ready_i = '1')) then
                r_ciphertext       <= stb_to_slv(v_aes_state);
                r_ciphertext_valid <= '1';
                r_last_round       <= '0';
                r_state            <= ST_IDLE;
              else
                r_aes_state <= v_aes_state;
                r_state     <= ST_WAIT_OUT;
              end if;
            else
              r_aes_state <= v_aes_state;
              r_rnd_ctr   <= r_rnd_ctr + 1;
            end if;
          -- Output register is still stalled with the previous block; hold new result in r_aes_state
          when ST_WAIT_OUT =>
            if ((r_ciphertext_valid = '0') or (ciphertext_ready_i = '1')) then
              r_ciphertext       <= stb_to_slv(r_aes_state);
              r_ciphertext_valid <= '1';
              r_last_round       <= '0';
              r_state            <= ST_IDLE;
            end if;
          when others =>
            r_state <= ST_IDLE;
        end case;
      end if;
    end if;
  end process p_cipher_block;
end architecture rtl;
