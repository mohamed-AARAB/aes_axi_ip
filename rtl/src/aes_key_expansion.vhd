--! @file aes_key_expansion.vhd
--! @brief Iterative AES-128/192/256 key schedule generator with synchronous RAM read.
--! @details Expands a 128-, 192-, or 256-bit base key at one 128-bit round key
--!          per cycle using a single shared 4-byte S-box, storing results in a
--!          16-entry power-of-2 round-key memory with a 1-cycle registered read
--!          port suited for FPGA LUTRAM/BRAM and ASIC register-file synthesis.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;
use work.aes_funcs.all;

--! @brief On-the-fly iterative AES key expansion and round-key storage module.
entity aes_key_expansion is
  generic (
    G_ENABLE_AES192   : boolean := false; --!< Enable AES-192 key-schedule hardware (saves area when false).
    G_EXPORT_ALL_KEYS : boolean := false; --!< Export all 15 round keys in parallel on round_keys_o.
    G_COMPACT_SBOX    : boolean := false; --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
    G_ENABLE_ZEROIZE  : boolean := false  --!< Enable 1-cycle synchronous wipe of all round keys on zeroize_i.
  );
  port (
    clk       : in    std_logic; --!< System clock.
    rst       : in    std_logic; --!< Active-high synchronous reset.
    zeroize_i : in    std_logic; --!< 1-cycle synchronous wipe of round keys (active when G_ENABLE_ZEROIZE=true).

    --! @name Base Key Input Interface
    --! @{
    key_i       : in    std_logic_vector(255 downto 0); --!< Base key (big-endian, MSB-aligned for 128/192-bit keys).
    key_type_i  : in    std_logic_vector(1 downto 0);   --!< Key size: "00"=128, "01"=192, "10"=256, "11"=invalid.
    key_ready_o : out   std_logic;                      --!< High when module is idle and can accept a new base key.
    key_valid_i : in    std_logic;                      --!< Asserted to latch key_i and start key expansion.
    key_error_o : out   std_logic;                      --!< Asserted on unsupported/invalid key_type_i.
    done_o      : out   std_logic;                      --!< Level-high flag when key expansion finishes or errors.
    --! @}

    --! @name Synchronous Round-Key Read Interface (1-Cycle Read Latency)
    --! @{
    round_idx_i : in    std_logic_vector(3 downto 0);   --!< Round key address (0..10 / 0..12 / 0..14).
    round_key_o : out   std_logic_vector(127 downto 0); --!< Registered 128-bit big-endian round key output.
    key_type_o  : out   std_logic_vector(1 downto 0);   --!< Active latched key size corresponding to stored round keys.
    --! @}

    --! @name Parallel Round-Key Bank Interface (Active When G_EXPORT_ALL_KEYS = true)
    --! @{
    round_keys_o : out   round_keys_arr_t --!< All 15 round keys exposed simultaneously for pipelined AES cores.
  --! @}
  );
end entity aes_key_expansion;

architecture rtl of aes_key_expansion is

  -- Power-of-2 depth (16) matches 4-bit round_idx_i for clean LUTRAM/SRAM inference and safe indexing
  type rk_ram_t is array(0 to 15) of round_key_t;

  signal ram_round_keys : rk_ram_t;
  signal r_round_idx    : unsigned(3 downto 0);
  signal r_phase192     : unsigned(1 downto 0);
  signal r_max_round    : unsigned(3 downto 0);
  signal r_key_type     : std_logic_vector(1 downto 0);
  signal r_rcon         : std_logic_vector(7 downto 0);

  signal r_key_error : std_logic;

  signal r_busy : std_logic;
  signal r_done : std_logic;

begin

  key_ready_o <= not r_busy;
  key_error_o <= r_key_error;
  key_type_o  <= r_key_type;
  done_o      <= r_done;

  -- Export parallel round-key register bank only when requested (keeps single-port RAM inference otherwise)
  gen_export_keys : if G_EXPORT_ALL_KEYS generate
    g_rk : for i in 0 to C_MAX_N_ROUND_KEYS - 1 generate
      round_keys_o(i) <= ram_round_keys(i);
    end generate g_rk;
  else generate
    round_keys_o <= (others => (others => (others => '0')));
  end generate gen_export_keys;

  p_ram_read : process (clk) is
  begin
    if rising_edge(clk) then
      if ((rst = '1') or (G_ENABLE_ZEROIZE and (zeroize_i = '1'))) then
        round_key_o <= (others => '0');
      else
        -- sync RAM read
        round_key_o <= rk_to_slv(ram_round_keys(to_integer(unsigned(round_idx_i))));
      end if;
    end if;
  end process p_ram_read;

  p_expansion : process (clk) is
    variable v_key_state      : key_words_t;
    variable v_next_round_key : round_key_t;
    variable v_key_type       : key_type_t;
    variable v_key_words      : key_words_t;
    variable v_key_valid_type : boolean;
  begin

    if rising_edge(clk) then
      if ((rst = '1') or (G_ENABLE_ZEROIZE and (zeroize_i = '1'))) then
        r_busy      <= '0';
        r_done      <= '0';
        r_key_error <= '0';
        r_key_type  <= C_KT_AES128;
        r_round_idx <= (others => '0');
        r_max_round <= (others => '0');
        r_phase192  <= (others => '0');
        r_rcon      <= x"01";
        if (G_ENABLE_ZEROIZE and (zeroize_i = '1')) then
          ram_round_keys <= (others => (others => (others => '0')));
          v_key_state    := (others => (others => '0'));
        end if;
      elsif (key_valid_i = '1' and r_busy = '0') then
        v_key_words      := slv_to_kw(key_i);
        v_key_valid_type := true;

        case key_type_i is
          when C_KT_AES128 =>
            v_key_type          := kt_aes128;
            v_key_state(4 to 7) := v_key_words(0 to 3);
            r_max_round         <= to_unsigned(10, r_max_round'length(1));
          when C_KT_AES192 =>
            v_key_type := kt_aes192;
            if (G_ENABLE_AES192) then
              v_key_state(2 to 7) := v_key_words(0 to 5);
              r_max_round         <= to_unsigned(12, r_max_round'length(1));
            else
              v_key_valid_type := false;
            end if;
          when C_KT_AES256 =>
            v_key_type          := kt_aes256;
            v_key_state(0 to 7) := v_key_words(0 to 7);
            r_max_round         <= to_unsigned(14, r_max_round'length(1));
          when others =>
            v_key_valid_type := false;
        end case;

        if (v_key_valid_type) then
          r_busy      <= '1';
          r_done      <= '0';
          r_key_error <= '0';
          r_key_type  <= key_type_i;
          r_round_idx <= to_unsigned(1, r_round_idx'length(1));
          r_phase192  <= "00";
          r_rcon      <= x"01";

          -- First 4 words (RK0) are common across all AES key sizes
          ram_round_keys(0) <= (v_key_words(0), v_key_words(1), v_key_words(2), v_key_words(3));
        else
          -- Preserve previously stored round keys on invalid key_type_i
          r_busy      <= '0';
          r_done      <= '1';
          r_key_error <= '1';
        end if;
      elsif (r_busy = '1') then
        if (r_key_type = C_KT_AES256 and r_round_idx = to_unsigned(1, r_round_idx'length(1))) then
          ram_round_keys(1) <= (v_key_state(4), v_key_state(5), v_key_state(6), v_key_state(7));
          r_round_idx       <= to_unsigned(2, r_round_idx'length(1));
        else
          -- Compute next round key
          aes_next_round_key (
                              enable_aes192      => G_ENABLE_AES192,
                              key_type_i         => v_key_type,
                              is_round_odd_i     => r_round_idx(0),
                              phase192_i         => r_phase192,
                              key_state_v_io     => v_key_state,
                              rcon_r_io          => r_rcon,
                              next_round_key_v_o => v_next_round_key,
                              compact_sbox       => G_COMPACT_SBOX
                            );
          -- write resulting round key to RAM
          ram_round_keys(to_integer(r_round_idx)) <= v_next_round_key;
          -- update the phase192 counter
          if (G_ENABLE_AES192) then
            if (r_phase192 = "10") then
              r_phase192 <= "00";
            else
              r_phase192 <= r_phase192 + 1;
            end if;
          end if;

          -- check completion & update the round index
          if (r_round_idx = r_max_round) then
            r_busy      <= '0';
            r_done      <= '1';
            r_round_idx <= (others => '0');
          else
            r_round_idx <= r_round_idx + 1;
          end if;
        end if;
      end if;
    end if;
  end process p_expansion;

end architecture rtl;
