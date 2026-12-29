--! @file ghash.vhd
--! @brief NIST SP 800-38D GHASH streaming authenticator engine.
--! @details Computes GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
--!          over 128-bit big-endian AAD and ciphertext beats matching the exact
--!          framing and byte-enable convention of aes_gctr. Disabled byte lanes
--!          (in_keep_i(b) = '0') are strictly zero-masked prior to XORing into
--!          the running GHASH state. Empty 0-byte beats (in_keep_i = x"0000")
--!          contribute zero data blocks and zero bit length; on in_last_i = '1',
--!          the engine automatically appends the 128-bit length block and emits
--!          the resulting 128-bit digest on out_ghash_*.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Streaming 128-bit NIST SP 800-38D GHASH engine with AXI-Stream digest output.
entity ghash is
  generic (
    G_BITS_PER_CYCLE : positive := 16 --!< GF(2^128) multiplier radix (bits/cycle, must divide 128).
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Hash Subkey Interface (H = AES_K(0^128))
    --! @{
    h_i       : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian hash subkey H.
    h_valid_i : in    std_logic;                      --!< High when h_i is valid (latched on first beat).
    --! @}

    --! @name AAD & Ciphertext Input Stream (128-bit Big-Endian)
    --! @{
    in_data_i   : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian AAD or CT beat (byte 0 MSB).
    in_keep_i   : in    std_logic_vector(15 downto 0);  --!< Byte enables (bit 15 = byte 0 at bits 127..120).
    in_valid_i  : in    std_logic;                      --!< Input stream valid handshake.
    in_ready_o  : out   std_logic;                      --!< Input stream ready handshake.
    in_last_i   : in    std_logic;                      --!< End-of-packet marker (triggers final length block).
    in_is_aad_i : in    std_logic;                      --!< High for AAD (len(A)), low for CT (len(C)).
    --! @}

    --! @name GHASH Digest Output Stream (1 Beat Per Packet)
    --! @{
    out_ghash_data_o  : out   std_logic_vector(127 downto 0); --!< 128-bit big-endian GHASH digest S.
    out_ghash_valid_o : out   std_logic;                      --!< Output digest valid handshake.
    out_ghash_ready_i : in    std_logic                       --!< Downstream ready handshake.
  --! @}
  );
end entity ghash;

architecture rtl of ghash is

  --! @brief Count number of asserted byte-enable bits in a 16-bit TKEEP vector.
  --! @param keep 16-bit byte-enable mask.
  --! @return Number of valid bytes (0..16).
  function popcount16 (
    keep : std_logic_vector(15 downto 0)
  ) return unsigned is
    variable v_cnt : unsigned(4 downto 0) := (others => '0');
  begin
    for i in 0 to 15 loop
      if (keep(i) = '1') then
        v_cnt := v_cnt + 1;
      end if;
    end loop;
    return v_cnt;
  end function popcount16;

  --! @brief Combinational 128-bit GF(2^128) multiplier (NIST SP 800-38D Algorithm 1).
  --! @details Pure carry-free XOR tree used in single-cycle 1-block/cycle mode.
  function gf128_mul_comb (
    x : std_logic_vector(127 downto 0);
    y : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    constant C_R : std_logic_vector(127 downto 0) := x"e1000000000000000000000000000000";
    variable v_z : std_logic_vector(127 downto 0) := (others => '0');
    variable v_v : std_logic_vector(127 downto 0) := y;
  begin
    for i in 0 to 127 loop
      if (x(127 - i) = '1') then
        v_z := v_z xor v_v;
      end if;
      if (v_v(0) = '0') then
        v_v := '0' & v_v(127 downto 1);
      else
        v_v := ('0' & v_v(127 downto 1)) xor C_R;
      end if;
    end loop;
    return v_z;
  end function gf128_mul_comb;

  signal w_masked_data : std_logic_vector(127 downto 0);
  signal w_is_null     : std_logic;

begin

  -- Strictly zero-mask disabled input byte lanes per NIST SP 800-38D zero padding
  g_mask : for i in 0 to 15 generate
    w_masked_data(8 * i + 7 downto 8 * i) <= in_data_i(8 * i + 7 downto 8 * i) when (in_keep_i(i) = '1') else
                                             x"00";
  end generate g_mask;

  w_is_null <= '1' when (in_keep_i = x"0000") else
               '0';

  ------------------------------------------------------------------------------
  -- Line-Rate Single-Cycle Architecture (G_BITS_PER_CYCLE = 128: 1 block/cycle)
  ------------------------------------------------------------------------------
  gen_single_cycle : if G_BITS_PER_CYCLE = 128 generate
    type state_t is (ST_IDLE, ST_LEN_BLOCK, ST_WAIT_OUT);

    signal r_state         : state_t;
    signal r_in_packet     : std_logic;
    signal r_h             : std_logic_vector(127 downto 0);
    signal r_y             : std_logic_vector(127 downto 0);
    signal r_aad_bits      : unsigned(63 downto 0);
    signal r_ct_bits       : unsigned(63 downto 0);
    signal r_out_ghash     : std_logic_vector(127 downto 0);
    signal r_pending_ghash : std_logic_vector(127 downto 0);
    signal r_out_valid     : std_logic;

    signal w_in_ready  : std_logic;
    signal w_active_h  : std_logic_vector(127 downto 0);
    signal w_len_block : std_logic_vector(127 downto 0);
  begin

    w_active_h  <= h_i when (r_in_packet = '0') else
                   r_h;
    w_len_block <= std_logic_vector(r_aad_bits) & std_logic_vector(r_ct_bits);

    -- Accepts 1 full 128-bit beat every clock cycle during packet body
    w_in_ready <= '1' when ((r_state = ST_IDLE) and ((h_valid_i = '1') or (r_in_packet = '1'))) else
                  '0';
    in_ready_o <= w_in_ready;

    out_ghash_data_o  <= r_out_ghash;
    out_ghash_valid_o <= r_out_valid;

    p_main : process (clk) is
      variable v_beat_bits : unsigned(7 downto 0);
      variable v_final_s   : std_logic_vector(127 downto 0);
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_state         <= ST_IDLE;
          r_in_packet     <= '0';
          r_h             <= (others => '0');
          r_y             <= (others => '0');
          r_aad_bits      <= (others => '0');
          r_ct_bits       <= (others => '0');
          r_out_ghash     <= (others => '0');
          r_pending_ghash <= (others => '0');
          r_out_valid     <= '0';
        else
          -- Clear output valid on downstream consumption (may be re-asserted below)
          if (r_out_valid = '1' and out_ghash_ready_i = '1') then
            r_out_valid <= '0';
          end if;

          case r_state is
            when ST_IDLE =>
              if (in_valid_i = '1' and w_in_ready = '1') then
                if (r_in_packet = '0') then
                  r_h <= h_i;
                end if;

                if (w_is_null = '0') then
                  r_y         <= gf128_mul_comb(r_y xor w_masked_data, w_active_h);
                  v_beat_bits := popcount16(in_keep_i) & "000";
                  if (in_is_aad_i = '1') then
                    r_aad_bits <= r_aad_bits + resize(v_beat_bits, 64);
                  else
                    r_ct_bits <= r_ct_bits + resize(v_beat_bits, 64);
                  end if;
                end if;

                r_in_packet <= '1';
                if (in_last_i = '1') then
                  r_state <= ST_LEN_BLOCK;
                end if;
              end if;
            when ST_LEN_BLOCK =>
              v_final_s := gf128_mul_comb(r_y xor w_len_block, r_h);

              -- Reset packet accumulators for the next packet
              r_y         <= (others => '0');
              r_aad_bits  <= (others => '0');
              r_ct_bits   <= (others => '0');
              r_in_packet <= '0';

              if (r_out_valid = '0' or out_ghash_ready_i = '1') then
                r_out_ghash <= v_final_s;
                r_out_valid <= '1';
                r_state     <= ST_IDLE;
              else
                r_pending_ghash <= v_final_s;
                r_state         <= ST_WAIT_OUT;
              end if;
            when ST_WAIT_OUT =>
              if (r_out_valid = '0' or out_ghash_ready_i = '1') then
                r_out_ghash <= r_pending_ghash;
                r_out_valid <= '1';
                r_state     <= ST_IDLE;
              end if;
            when others =>
              r_state <= ST_IDLE;
          end case;
        end if;
      end if;
    end process p_main;

  end generate gen_single_cycle;

  ------------------------------------------------------------------------------
  -- Iterative Architecture (G_BITS_PER_CYCLE < 128: area-optimized radix)
  ------------------------------------------------------------------------------
  gen_iterative : if G_BITS_PER_CYCLE < 128 generate
    type state_t is (ST_IDLE, ST_MUL_DATA, ST_LAUNCH_LEN, ST_MUL_LEN, ST_WAIT_OUT);

    signal r_state         : state_t;
    signal r_in_packet     : std_logic;
    signal r_last_seen     : std_logic;
    signal r_h             : std_logic_vector(127 downto 0);
    signal r_y             : std_logic_vector(127 downto 0);
    signal r_aad_bits      : unsigned(63 downto 0);
    signal r_ct_bits       : unsigned(63 downto 0);
    signal r_out_ghash     : std_logic_vector(127 downto 0);
    signal r_pending_ghash : std_logic_vector(127 downto 0);
    signal r_out_valid     : std_logic;

    -- GF(2^128) multiplier interconnect
    signal mul_a_i         : std_logic_vector(127 downto 0);
    signal mul_b_i         : std_logic_vector(127 downto 0);
    signal mul_in_valid_i  : std_logic;
    signal mul_in_ready_o  : std_logic;
    signal mul_res_o       : std_logic_vector(127 downto 0);
    signal mul_out_valid_o : std_logic;

    signal w_in_ready  : std_logic;
    signal w_active_h  : std_logic_vector(127 downto 0);
    signal w_len_block : std_logic_vector(127 downto 0);
  begin

    w_active_h  <= h_i when (r_in_packet = '0') else
                   r_h;
    w_len_block <= std_logic_vector(r_aad_bits) & std_logic_vector(r_ct_bits);

    -- Ready to accept input beats only in ST_IDLE when subkey H is valid (independent of in_valid_i)
    w_in_ready <= mul_in_ready_o when ((r_state = ST_IDLE) and ((h_valid_i = '1') or (r_in_packet = '1'))) else
                  '0';
    in_ready_o <= w_in_ready;

    -- Drive GF(2^128) multiplier from data beat in ST_IDLE or length block in ST_LAUNCH_LEN
    mul_a_i <= (r_y xor w_len_block) when (r_state = ST_LAUNCH_LEN) else
               (r_y xor w_masked_data);
    mul_b_i <= r_h when (r_state = ST_LAUNCH_LEN) else
               w_active_h;

    mul_in_valid_i <= '1' when (r_state = ST_LAUNCH_LEN) else
                      '1' when ((r_state = ST_IDLE) and (in_valid_i = '1') and
                                 (w_in_ready = '1') and (w_is_null = '0')) else
                      '0';

    u_gf128_mul : entity work.gf128_mul(rtl)
      generic map (
        G_BITS_PER_CYCLE => G_BITS_PER_CYCLE
      )
      port map (
        clk         => clk,
        rst         => rst,
        a_i         => mul_a_i,
        b_i         => mul_b_i,
        in_valid_i  => mul_in_valid_i,
        in_ready_o  => mul_in_ready_o,
        res_o       => mul_res_o,
        out_valid_o => mul_out_valid_o,
        out_ready_i => '1'
      );

    out_ghash_data_o  <= r_out_ghash;
    out_ghash_valid_o <= r_out_valid;

    p_main : process (clk) is
      variable v_beat_bits : unsigned(7 downto 0);
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_state         <= ST_IDLE;
          r_in_packet     <= '0';
          r_last_seen     <= '0';
          r_h             <= (others => '0');
          r_y             <= (others => '0');
          r_aad_bits      <= (others => '0');
          r_ct_bits       <= (others => '0');
          r_out_ghash     <= (others => '0');
          r_pending_ghash <= (others => '0');
          r_out_valid     <= '0';
        else
          -- Clear output valid on downstream consumption (may be re-asserted below)
          if (r_out_valid = '1' and out_ghash_ready_i = '1') then
            r_out_valid <= '0';
          end if;

          case r_state is
            when ST_IDLE =>
              if (in_valid_i = '1' and w_in_ready = '1') then
                -- Latch subkey H on the first beat of each packet
                if (r_in_packet = '0') then
                  r_h <= h_i;
                end if;

                if (w_is_null = '1') then
                  -- Empty beat: contributes 0 blocks and 0 bit length
                  if (in_last_i = '1') then
                    r_in_packet <= '1';
                    r_state     <= ST_LAUNCH_LEN;
                  else
                    r_in_packet <= '1';
                  end if;
                else
                  -- Accumulate 64-bit bit-length counters (bytes * 8)
                  v_beat_bits := popcount16(in_keep_i) & "000";
                  if (in_is_aad_i = '1') then
                    r_aad_bits <= r_aad_bits + resize(v_beat_bits, 64);
                  else
                    r_ct_bits <= r_ct_bits + resize(v_beat_bits, 64);
                  end if;

                  r_in_packet <= '1';
                  r_last_seen <= in_last_i;
                  r_state     <= ST_MUL_DATA;
                end if;
              end if;
            when ST_MUL_DATA =>
              if (mul_out_valid_o = '1') then
                r_y <= mul_res_o;
                if (r_last_seen = '1') then
                  r_state <= ST_LAUNCH_LEN;
                else
                  r_state <= ST_IDLE;
                end if;
              end if;
            when ST_LAUNCH_LEN =>
              if (mul_in_ready_o = '1') then
                r_state <= ST_MUL_LEN;
              end if;
            when ST_MUL_LEN =>
              if (mul_out_valid_o = '1') then
                -- Reset packet accumulators for the next packet
                r_y         <= (others => '0');
                r_aad_bits  <= (others => '0');
                r_ct_bits   <= (others => '0');
                r_in_packet <= '0';
                r_last_seen <= '0';

                -- Lookahead digest publication when output register is free or draining
                if (r_out_valid = '0' or out_ghash_ready_i = '1') then
                  r_out_ghash <= mul_res_o;
                  r_out_valid <= '1';
                  r_state     <= ST_IDLE;
                else
                  r_pending_ghash <= mul_res_o;
                  r_state         <= ST_WAIT_OUT;
                end if;
              end if;
            when ST_WAIT_OUT =>
              if (r_out_valid = '0' or out_ghash_ready_i = '1') then
                r_out_ghash <= r_pending_ghash;
                r_out_valid <= '1';
                r_state     <= ST_IDLE;
              end if;
            when others =>
              r_state <= ST_IDLE;
          end case;
        end if;
      end if;
    end process p_main;

  end generate gen_iterative;

end architecture rtl;
