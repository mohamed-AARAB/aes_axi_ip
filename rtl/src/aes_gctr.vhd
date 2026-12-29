--! @file aes_gctr.vhd
--! @brief NIST SP 800-38D AES-GCTR streaming encryption/decryption engine.
--! @details Consumes one 128-bit Initial Counter Block (ICB) per packet on
--!          in_icb_* and encrypts/decrypts payload beats by XORing them with
--!          AES_K(inc_32^i(ICB)). AAD beats (in_is_aad_i = '1') and empty
--!          terminal beats (in_keep_i = x"0000" and in_last_i = '1') bypass
--!          AES keystream generation cleanly without consuming counters or
--!          keystream blocks. Disabled output byte lanes (out_keep_o(b) = '0')
--!          are strictly zero-masked to prevent keystream leakage.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;

--! @brief Streaming 128-bit big-endian AES-GCTR core with AAD and empty-frame support.
--! @details Supports both compact iterative AES (G_PIPELINED = false, 11-15 cycles/block)
--!          and line-rate 15-stage pipelined AES (G_PIPELINED = true, 1 block/cycle).
entity aes_gctr is
  generic (
    G_PIPELINED     : boolean := false; --!< False=iterative AES; true=15-stage 1-block/cycle pipelined AES.
    G_ENABLE_AES192 : boolean := true;  --!< Enable AES-192 support inside pipelined cipher core.
    G_COMPACT_SBOX  : boolean := false  --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Round-Key Read Interface (Iterative RAM Port or Parallel Pipelined Bank)
    --! @{
    round_idx_o        : out   std_logic_vector(3 downto 0);   --!< Prefetched round-key index (iterative mode).
    round_key_i        : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian round key input (iterative mode).
    round_keys_i       : in    round_keys_arr_t;               --!< Parallel 15-key bank (pipelined mode).
    round_keys_valid_i : in    std_logic;                      --!< High when expanded round keys are valid.
    key_size_i         : in    std_logic_vector(1 downto 0);   --!< Key size: "00"=128, "01"=192, "10"=256, "11"=err.
    --! @}

    --! @name Per-Packet ICB Input Stream
    --! @details Exactly one ICB beat is consumed per packet (including AAD-only
    --!          and empty frames) and applied directly without inc_32 to the
    --!          first payload block.
    --! @{
    in_icb_data_i  : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian Initial Counter Block (ICB).
    in_icb_valid_i : in    std_logic;                      --!< ICB stream valid handshake.
    in_icb_ready_o : out   std_logic;                      --!< ICB stream ready handshake.
    --! @}

    --! @name Plaintext/Ciphertext Input Stream (128-bit Big-Endian)
    --! @{
    in_data_i   : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian data beat (byte 0 at bits 127..120).
    in_keep_i   : in    std_logic_vector(15 downto 0);  --!< Byte enables (bit 15 = byte 0 at bits 127..120).
    in_valid_i  : in    std_logic;                      --!< Input stream valid handshake.
    in_ready_o  : out   std_logic;                      --!< Input stream ready handshake.
    in_last_i   : in    std_logic;                      --!< End-of-packet marker.
    in_is_aad_i : in    std_logic;                      --!< High for Additional Authenticated Data (bypasses GCTR XOR).
    --! @}

    --! @name Ciphertext/Plaintext Output Stream (128-bit Big-Endian)
    --! @{
    out_data_o   : out   std_logic_vector(127 downto 0); --!< 128-bit big-endian output (disabled bytes zeroed).
    out_keep_o   : out   std_logic_vector(15 downto 0);  --!< Propagated byte enables (bit 15 = byte 0).
    out_valid_o  : out   std_logic;                      --!< Output stream valid handshake.
    out_ready_i  : in    std_logic;                      --!< Output stream ready handshake.
    out_last_o   : out   std_logic;                      --!< Propagated end-of-packet marker.
    out_is_aad_o : out   std_logic                       --!< Propagated AAD flag.
  --! @}
  );
end entity aes_gctr;

architecture rtl of aes_gctr is

  -- Input packet & ICB staging
  signal r_icb_loaded    : std_logic;
  signal r_icb_data      : std_logic_vector(127 downto 0);
  signal r_first_payload : std_logic;

  signal w_in_icb_ready  : std_logic;
  signal w_in_bypass     : std_logic;
  signal w_fork_in_valid : std_logic;
  signal w_fork_in_ready : std_logic;
  signal w_in_ready_o    : std_logic;

  signal in_st_fork_out_valid : std_logic_vector(1 downto 0);

  -- Counter (inc32) interconnect
  signal w_inc_ready           : std_logic;
  signal inc32_load_valid_i    : std_logic;
  signal inc32_inc_valid_i     : std_logic;
  signal inc32_ready_o         : std_logic;
  signal inc32_count_out_data  : std_logic_vector(127 downto 0);
  signal inc32_count_out_valid : std_logic;
  signal inc32_count_out_ready : std_logic;
  signal w_cb_plaintext_ready  : std_logic;

  -- AES cipher block interconnect
  signal cb_ciphertext_o       : std_logic_vector(127 downto 0);
  signal cb_ciphertext_valid_o : std_logic;
  signal cb_ciphertext_ready_i : std_logic;

  -- Bypass data FIFO (stores data + keep + last + is_aad + bypass)
  -- Depth 32 in pipelined mode covers the 15-stage AES pipeline + inc32 with zero stalls
  function select_fifo_depth (
    pipelined : boolean
  ) return positive is
  begin
    if (pipelined) then
      return 32;
    else
      return 4;
    end if;
  end function select_fifo_depth;

  constant C_FIFO_DEPTH      : positive := select_fifo_depth(G_PIPELINED);
  constant C_FIFO_DATA_WIDTH : integer  := 128 + 16 + 1 + 1 + 1;
  constant C_IDX_LAST        : integer  := 2;
  constant C_IDX_AAD         : integer  := 1;
  constant C_IDX_BYPASS      : integer  := 0;

  subtype range_data is std_logic_vector(C_FIFO_DATA_WIDTH - 1 downto C_FIFO_DATA_WIDTH - 128);
  subtype range_keep is std_logic_vector((C_FIFO_DATA_WIDTH - 128) - 1 downto (C_FIFO_DATA_WIDTH - 128) - 16);

  signal fifo_s_valid  : std_logic;
  signal fifo_s_ready  : std_logic;
  signal fifo_m_data   : std_logic_vector(C_FIFO_DATA_WIDTH - 1 downto 0);
  signal fifo_m_valid  : std_logic;
  signal fifo_m_ready  : std_logic;
  signal w_fifo_bypass : std_logic;

  -- Output joiner interconnect
  signal st_join_a_valid     : std_logic;
  signal st_join_a_ready     : std_logic;
  signal st_join_m_out_valid : std_logic;
  signal st_join_m_out_ready : std_logic;

  -- Output XOR & register stage
  signal w_key        : std_logic_vector(127 downto 0);
  signal w_data       : std_logic_vector(127 downto 0);
  signal r_xor        : std_logic_vector(127 downto 0);
  signal r_out_keep   : std_logic_vector(15 downto 0);
  signal r_out_valid  : std_logic;
  signal r_out_last   : std_logic;
  signal r_out_is_aad : std_logic;

begin

  -- Accept exactly one ICB per packet and hold it until in_last_i completes
  w_in_icb_ready <= not r_icb_loaded;
  in_icb_ready_o <= w_in_icb_ready;

  -- AAD beats and empty final beats (keep = 0, last = 1) bypass AES keystream generation
  w_in_bypass <= '1' when ((in_is_aad_i = '1') or (in_last_i = '1' and in_keep_i = x"0000")) else
                 '0';

  -- Gate input data stream until the packet's ICB has been captured
  w_fork_in_valid <= in_valid_i and r_icb_loaded;
  w_in_ready_o    <= w_fork_in_ready and r_icb_loaded;
  in_ready_o      <= w_in_ready_o;

  u_stream_fork : entity work.stream_fork(rtl)
    generic map (
      NUM_OUTPUTS => 2
    )
    port map (
      clk       => clk,
      rst       => rst,
      in_valid  => w_fork_in_valid,
      in_ready  => w_fork_in_ready,
      out_valid => in_st_fork_out_valid,
      out_ready => fifo_s_ready & w_inc_ready
    );

  -- Branch 0: inc32 counter (bypassed for AAD and empty-last beats)
  w_inc_ready        <= '1' when (w_in_bypass = '1') else
                        inc32_ready_o;
  inc32_load_valid_i <= in_st_fork_out_valid(0) and (not w_in_bypass) and r_first_payload;
  inc32_inc_valid_i  <= in_st_fork_out_valid(0) and (not w_in_bypass) and (not r_first_payload);

  -- Branch 1: data/metadata FIFO
  fifo_s_valid <= in_st_fork_out_valid(1);

  u_inc32 : entity work.inc32(rtl)
    port map (
      clk             => clk,
      rst             => rst,
      load_data_i     => r_icb_data,
      load_valid_i    => inc32_load_valid_i,
      inc_valid_i     => inc32_inc_valid_i,
      ready_o         => inc32_ready_o,
      count_out_data  => inc32_count_out_data,
      count_out_valid => inc32_count_out_valid,
      count_out_ready => inc32_count_out_ready
    );

  inc32_count_out_ready <= w_cb_plaintext_ready and round_keys_valid_i;

  gen_cipher_pipelined : if G_PIPELINED generate
    round_idx_o <= (others => '0');

    u_aes_cipher_block : entity work.aes_cipher_block_pipelined(rtl)
      generic map (
        G_ENABLE_AES192 => G_ENABLE_AES192,
        G_COMPACT_SBOX  => G_COMPACT_SBOX
      )
      port map (
        clk                => clk,
        rst                => rst,
        round_keys_i       => round_keys_i,
        key_size_i         => key_size_i,
        plaintext_i        => inc32_count_out_data,
        plaintext_valid_i  => inc32_count_out_valid and round_keys_valid_i,
        plaintext_ready_o  => w_cb_plaintext_ready,
        ciphertext_o       => cb_ciphertext_o,
        ciphertext_valid_o => cb_ciphertext_valid_o,
        ciphertext_ready_i => cb_ciphertext_ready_i
      );
  else generate
    u_aes_cipher_block : entity work.aes_cipher_block(rtl)
      generic map (
        G_COMPACT_SBOX => G_COMPACT_SBOX
      )
      port map (
        clk                => clk,
        rst                => rst,
        round_idx_o        => round_idx_o,
        round_key_i        => round_key_i,
        key_size_i         => key_size_i,
        plaintext_i        => inc32_count_out_data,
        plaintext_valid_i  => inc32_count_out_valid and round_keys_valid_i,
        plaintext_ready_o  => w_cb_plaintext_ready,
        ciphertext_o       => cb_ciphertext_o,
        ciphertext_valid_o => cb_ciphertext_valid_o,
        ciphertext_ready_i => cb_ciphertext_ready_i
      );
  end generate gen_cipher_pipelined;

  u_sync_fifo : entity work.sync_fifo(rtl)
    generic map (
      DATA_WIDTH => C_FIFO_DATA_WIDTH,
      DEPTH      => C_FIFO_DEPTH
    )
    port map (
      clk     => clk,
      rst     => rst,
      s_data  => in_data_i & in_keep_i & in_last_i & in_is_aad_i & w_in_bypass,
      s_valid => fifo_s_valid,
      s_ready => fifo_s_ready,
      m_data  => fifo_m_data,
      m_valid => fifo_m_valid,
      m_ready => fifo_m_ready
    );

  w_fifo_bypass <= fifo_m_data(C_IDX_BYPASS);

  -- Bypass beats advance without waiting for or consuming a keystream block
  st_join_a_valid       <= '1' when (w_fifo_bypass = '1') else
                           cb_ciphertext_valid_o;
  cb_ciphertext_ready_i <= st_join_a_ready and (not w_fifo_bypass);

  u_stream_join : entity work.stream_join(rtl)
    port map (
      s_a_valid   => st_join_a_valid,
      s_a_ready   => st_join_a_ready,
      s_b_valid   => fifo_m_valid,
      s_b_ready   => fifo_m_ready,
      m_out_valid => st_join_m_out_valid,
      m_out_ready => st_join_m_out_ready
    );

  -- Stream joiner can advance when output reg is empty or downstream is consuming now
  st_join_m_out_ready <= (not r_out_valid) or out_ready_i;

  w_key  <= (others => '0') when (w_fifo_bypass = '1') else
            cb_ciphertext_o;
  w_data <= fifo_m_data(range_data'range);

  -- Packet/ICB tracking and registered masked XOR output stage
  p_main : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_icb_loaded    <= '0';
        r_icb_data      <= (others => '0');
        r_first_payload <= '1';
        r_out_valid     <= '0';
        r_out_last      <= '0';
        r_out_is_aad    <= '0';
        r_out_keep      <= (others => '0');
        r_xor           <= (others => '0');
      else
        -- Latch one ICB per packet
        if (in_icb_valid_i = '1' and w_in_icb_ready = '1') then
          r_icb_data      <= in_icb_data_i;
          r_icb_loaded    <= '1';
          r_first_payload <= '1';
        end if;

        -- Update packet state upon input beat completion
        if (w_fork_in_valid = '1' and w_fork_in_ready = '1') then
          if (in_last_i = '1') then
            r_icb_loaded    <= '0';
            r_first_payload <= '1';
          elsif (w_in_bypass = '0') then
            r_first_payload <= '0';
          end if;
        end if;

        -- Output register stage with zero-masking on disabled byte lanes
        if (st_join_m_out_valid = '1' and st_join_m_out_ready = '1') then
          for i in 0 to 15 loop
            if (fifo_m_data(range_keep'range)(i + range_keep'low) = '1') then
              r_xor(i * 8 + 7 downto i * 8) <= w_key(i * 8 + 7 downto i * 8) xor w_data(i * 8 + 7 downto i * 8);
            else
              r_xor(i * 8 + 7 downto i * 8) <= x"00";
            end if;
          end loop;
          r_out_keep   <= fifo_m_data(range_keep'range);
          r_out_last   <= fifo_m_data(C_IDX_LAST);
          r_out_is_aad <= fifo_m_data(C_IDX_AAD);
          r_out_valid  <= '1';
        elsif (out_ready_i = '1') then
          r_out_valid <= '0';
        end if;
      end if;
    end if;
  end process p_main;

  out_data_o   <= r_xor;
  out_valid_o  <= r_out_valid;
  out_keep_o   <= r_out_keep;
  out_last_o   <= r_out_last;
  out_is_aad_o <= r_out_is_aad;

end architecture rtl;
