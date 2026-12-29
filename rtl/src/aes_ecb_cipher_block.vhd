--! @file aes_ecb_cipher_block.vhd
--! @brief Standalone AES-ECB single-block encryptor combining key expansion and cipher block.
--! @details Accepts a base key (reused across subsequent plaintext blocks until
--!          a new key is loaded, with key loading taking priority over plaintext)
--!          and encrypts 128-bit big-endian blocks in ECB mode.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;
use work.aes_funcs.all;

--! @brief AES-128/192/256 ECB single-block encryption wrapper.
entity aes_ecb_cipher_block is
  generic (
    G_ENABLE_AES192 : boolean := false --!< Enable AES-192 key expansion support.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Key Input Interface (Prioritized Over Plaintext)
    --! @{
    key_i       : in    std_logic_vector(255 downto 0); --!< Base key (big-endian, MSB-aligned for 128/192-bit keys).
    key_size_i  : in    std_logic_vector(1 downto 0);   --!< Key size: "00"=128, "01"=192, "10"=256, "11"=err.
    key_valid_i : in    std_logic;                      --!< Key load request handshake.
    key_ready_o : out   std_logic;                      --!< High when ready to accept a new key.
    key_done_o  : out   std_logic;                      --!< Asserted when key expansion finishes or errors.
    key_error_o : out   std_logic;                      --!< Asserted for invalid key_size_i or disabled AES-192.
    --! @}

    --! @name Plaintext Input Stream
    --! @{
    plaintext_i       : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian plaintext block.
    plaintext_valid_i : in    std_logic;                      --!< Plaintext valid handshake.
    plaintext_ready_o : out   std_logic;                      --!< Plaintext ready handshake.
    --! @}

    --! @name Ciphertext Output Stream
    --! @{
    ciphertext_o       : out   std_logic_vector(127 downto 0); --!< 128-bit big-endian ciphertext block.
    ciphertext_valid_o : out   std_logic;                      --!< Ciphertext valid handshake.
    ciphertext_ready_i : in    std_logic                       --!< Downstream ready handshake.
  --! @}
  );
end entity aes_ecb_cipher_block;

architecture rtl of aes_ecb_cipher_block is

  type state_t is (ST_IDLE, ST_EXPAND_KEY, ST_CIPHER_BLOCK, ST_WAIT_OUT);

  signal r_state : state_t;

  signal r_rnd_ctr        : unsigned(3 downto 0);
  signal r_rnd_ctr_lim    : unsigned(3 downto 0);
  signal r_rnd_ctr_lim_m1 : unsigned(3 downto 0);

  signal r_aes_state : state_bytes_t;

  signal r_plaintext_ready  : std_logic;
  signal r_ciphertext_valid : std_logic;

  signal w_key_expanded : std_logic;
  signal w_round_key    : std_logic_vector(127 downto 0);
  signal w_round_idx    : std_logic_vector(3 downto 0);
  signal w_key_size     : std_logic_vector(1 downto 0);   -- "00": 128, "01": 192, "10": 256, "11": key error

  signal sub_key_ready : std_logic;

begin

  ent_key_expansion : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192 => G_ENABLE_AES192
    )
    port map (
      clk       => clk,
      rst       => rst,
      zeroize_i => '0',
      -- Upstream Interface (Receiving the Base Key)
      key_i       => key_i,
      key_type_i  => key_size_i,
      key_ready_o => sub_key_ready,
      key_valid_i => key_valid_i,
      key_error_o => key_error_o,
      -- Downstream Interface (Reading the Round Keys)
      round_idx_i  => w_round_idx,
      round_key_o  => w_round_key,
      key_type_o   => w_key_size,
      round_keys_o => open,
      done_o       => w_key_expanded
    );

  w_round_idx <= (others => '0') when (r_state = ST_IDLE) else
                 std_logic_vector(r_rnd_ctr);

  key_done_o  <= w_key_expanded;
  key_ready_o <= '1' when (sub_key_ready = '1') and ((r_state = ST_IDLE) or (r_state = ST_EXPAND_KEY)) else
                 '0';

  plaintext_ready_o  <= r_plaintext_ready;
  ciphertext_valid_o <= r_ciphertext_valid;
  ciphertext_o       <= stb_to_slv(r_aes_state);

  p_cipher_block : process (clk) is

    variable v_aes_state : state_bytes_t;

  begin

    if rising_edge(clk) then
      if (rst = '1') then
        r_state <= ST_IDLE;

        r_ciphertext_valid <= '0';
        r_plaintext_ready  <= '0';

        r_rnd_ctr <= (others => '0');
      else
        r_plaintext_ready <= '0';

        case r_state is
          when ST_IDLE =>
            r_ciphertext_valid <= '0';

            if (key_valid_i = '1') then
              r_state <= ST_EXPAND_KEY;
            elsif (plaintext_valid_i = '1') then
              r_state <= ST_CIPHER_BLOCK;

              v_aes_state       := slv_to_stb(plaintext_i);
              v_aes_state       := aes_add_round_key(v_aes_state, slv_to_stb(w_round_key));
              r_aes_state       <= v_aes_state;
              r_plaintext_ready <= '1';
              r_rnd_ctr         <= to_unsigned(1, r_rnd_ctr'length(1));

              case w_key_size is
                when C_KT_AES128 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES128 - 1, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES128 - 2, r_rnd_ctr_lim'length(1));
                when C_KT_AES192 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES192 - 1, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES192 - 2, r_rnd_ctr_lim'length(1));
                when C_KT_AES256 =>
                  r_rnd_ctr_lim    <= to_unsigned(C_NRK_AES256 - 1, r_rnd_ctr_lim'length(1));
                  r_rnd_ctr_lim_m1 <= to_unsigned(C_NRK_AES256 - 2, r_rnd_ctr_lim'length(1));
                when others =>
                  r_state <= ST_IDLE;
              end case;

            end if;
          when ST_EXPAND_KEY =>
            if (w_key_expanded = '1') then
              r_state <= ST_IDLE;
            end if;
          when ST_CIPHER_BLOCK =>
            r_state <= ST_CIPHER_BLOCK;

            v_aes_state := r_aes_state;
            v_aes_state := aes_sub_bytes(v_aes_state);
            v_aes_state := aes_shift_rows(v_aes_state);

            if (r_rnd_ctr /= r_rnd_ctr_lim) then
              v_aes_state := aes_mix_columns(v_aes_state);
            end if;

            v_aes_state := aes_add_round_key(v_aes_state, slv_to_stb(w_round_key));
            r_aes_state <= v_aes_state;

            if (r_rnd_ctr = r_rnd_ctr_lim) then
              r_rnd_ctr          <= (others => '0');
              r_ciphertext_valid <= '1';
              r_state            <= ST_WAIT_OUT;
            else
              r_rnd_ctr <= r_rnd_ctr + 1;
            end if;
          when ST_WAIT_OUT =>
            if (ciphertext_ready_i = '1') then
              r_ciphertext_valid <= '0';
              r_plaintext_ready  <= '1';
              r_state            <= ST_IDLE;
            end if;
          when others =>
            r_state <= ST_IDLE;
        end case;

      end if;
    end if;

  end process p_cipher_block;

end architecture rtl;

architecture rtl2 of aes_ecb_cipher_block is

  signal key_exp_done_o : std_logic;
  signal w_round_key    : std_logic_vector(127 downto 0);
  signal w_round_idx    : std_logic_vector(3 downto 0);
  signal w_key_size     : std_logic_vector(1 downto 0);   -- "00": 128, "01": 192, "10": 256, "11": key error

  signal sub_key_ready_o : std_logic;

  signal sub_plaintext_ready_o : std_logic;
  -- signal sub_cipher_block_busy : std_logic;
  signal sub_plaintext_valid_i : std_logic;

  signal w_can_receive_key       : std_logic;
  signal w_can_receive_plaintext : std_logic;

begin

  ent_key_expansion : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192 => G_ENABLE_AES192
    )
    port map (
      clk       => clk,
      rst       => rst,
      zeroize_i => '0',
      -- Upstream Interface (Receiving the Base Key)
      key_i       => key_i,
      key_type_i  => key_size_i,
      key_ready_o => sub_key_ready_o,
      key_valid_i => key_valid_i,
      key_error_o => key_error_o,
      done_o      => key_exp_done_o,
      -- Downstream Interface (Reading the Round Keys)
      round_idx_i  => w_round_idx,
      round_key_o  => w_round_key,
      key_type_o   => w_key_size,
      round_keys_o => open
    );

  aes_cipher_block_inst : entity work.aes_cipher_block(rtl)
    port map (
      clk                => clk,
      rst                => rst,
      round_idx_o        => w_round_idx,
      round_key_i        => w_round_key,
      plaintext_i        => plaintext_i,
      plaintext_valid_i  => sub_plaintext_valid_i,
      plaintext_ready_o  => sub_plaintext_ready_o,
      key_size_i         => w_key_size,
      ciphertext_o       => ciphertext_o,
      ciphertext_valid_o => ciphertext_valid_o,
      ciphertext_ready_i => ciphertext_ready_i
    );

  key_done_o <= key_exp_done_o;

  w_can_receive_key <= sub_plaintext_ready_o;
  key_ready_o       <= sub_key_ready_o and w_can_receive_key;

  w_can_receive_plaintext <= key_exp_done_o and (not key_valid_i);
  plaintext_ready_o       <= sub_plaintext_ready_o and w_can_receive_plaintext;
  sub_plaintext_valid_i   <= plaintext_valid_i and w_can_receive_plaintext;

end architecture rtl2;
