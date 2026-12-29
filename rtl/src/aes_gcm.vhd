--! @file aes_gcm.vhd
--! @brief Top-level configurable AXI4-Stream AES-GCM authenticated encryption IP.
--! @details Implements full NIST SP 800-38D AES-GCM (96-bit IV fast path) for
--!          AES-128, optional AES-192, and AES-256 over a configurable
--!          AXI4-Stream datapath (8, 16, 32, 64, 128, or 256 bits) using
--!          axis_width_converter gearboxes. Shares a single AES cipher core
--!          (via aes_gctr) to compute the hash subkey H = E_K(0^128) once per
--!          key, the per-packet tag mask E_K(J0) where J0 = IV || 0x00000001,
--!          and the payload keystream starting at ICB = IV || 0x00000002.
--!          Supports both authenticated encryption and authenticated decryption
--!          with constant-time 128-bit tag verification on an AXI4-Stream tag
--!          interface. Uses active-low synchronous reset (aresetn) at this top
--!          boundary and active-high synchronous reset internally.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;

--! @brief Full AXI4-Stream AES-GCM IP core with configurable width gearboxes.
entity aes_gcm is
  generic (
    G_ENABLE_AES192    : boolean  := false; --!< Enable AES-192 key expansion hardware.
    G_PIPELINED        : boolean  := false; --!< False=iterative AES; true=15-stage 1-block/cycle pipelined AES.
    G_AXIS_DATA_W      : positive := 128;   --!< External AXI4-Stream data width (8, 16, 32, 64, 128, or 256 bits).
    G_AXIS_BIG_ENDIAN  : boolean  := false; --!< False=standard AXI4-Stream little-endian; true=NIST big-endian.
    G_GHASH_RADIX      : positive := 16;    --!< GF(2^128) bits/cycle (divides 128; 128 for 1-block/cycle).
    G_VERIFY_TAG       : boolean  := true;  --!< When true, decrypt consumes s_axis_exp_tag and sets tag tuser(0).
    G_ID_EN            : boolean  := false; --!< Propagate AXI4-Stream TID across data and tag streams.
    G_ID_W             : positive := 1;     --!< TID width in bits.
    G_DEST_EN          : boolean  := false; --!< Propagate AXI4-Stream TDEST across data and tag streams.
    G_DEST_W           : positive := 1;     --!< TDEST width in bits.
    G_IN_REG_TYPE      : natural  := 2;     --!< Input gearbox axis_register mode (0=bypass, 1=simple, >=2=skid).
    G_OUT_REG_TYPE     : natural  := 2;     --!< Output gearbox axis_register mode (0=bypass, 1=simple, >=2=skid).
    G_IV_FIFO_DEPTH    : natural  := 0;     --!< Optional IV/exp-tag prefetch FIFO depth (0=bypass, >=2 power-of-2).
    G_COMPACT_SBOX     : boolean  := false; --!< Use Canright composite-field S-box instead of 256x8 ROM LUT.
    G_ENABLE_ZEROIZE   : boolean  := false; --!< Enable 1-cycle synchronous wipe of all keys/secrets on zeroize_i.
    G_ENABLE_TAG_TRUNC : boolean  := false; --!< Enable NIST SP 800-38D truncated tag lengths (tag_len_i).
    G_ENABLE_ARB_IV    : boolean  := false  --!< Enable arbitrary-length IV stream (s_axis_arb_iv_*) via GHASH.
  );
  port (
    aclk      : in    std_logic;                    --!< AXI clock.
    aresetn   : in    std_logic;                    --!< Active-low synchronous reset (top-level IP boundary).
    zeroize_i : in    std_logic;                    --!< 1-cycle secret wipe (active when G_ENABLE_ZEROIZE=true).
    tag_len_i : in    std_logic_vector(2 downto 0); --!< Tag length (G_ENABLE_TAG_TRUNC): 0=128..6=32b.

    --! @name Base Key Configuration Interface (Prioritized Over New Packets)
    --! @{
    key_i          : in    std_logic_vector(255 downto 0); --!< Base key (big-endian, MSB-aligned for 128/192-bit keys).
    key_size_i     : in    std_logic_vector(1 downto 0);   --!< Key size: "00"=128, "01"=192, "10"=256, "11"=invalid.
    key_valid_i    : in    std_logic;                      --!< Key load valid handshake.
    key_ready_o    : out   std_logic;                      --!< High when core is idle and ready to load a new key.
    key_expanded_o : out   std_logic;                      --!< High once key expansion and H = E_K(0^128) complete.
    key_error_o    : out   std_logic;                      --!< Asserted on invalid/disabled key_size_i (key preserved).
    --! @}

    --! @name Per-Packet 96-Bit IV & Mode AXI4-Stream Sink
    --! @{
    s_axis_iv_tdata  : in    std_logic_vector(95 downto 0); --!< 96-bit big-endian IV (J0=IV||1, ICB=IV||2).
    s_axis_iv_tuser  : in    std_logic_vector(0 downto 0);  --!< Operation mode: "0"=Encrypt, "1"=Decrypt.
    s_axis_iv_tvalid : in    std_logic;                     --!< IV stream valid handshake.
    s_axis_iv_tready : out   std_logic;                     --!< IV stream ready handshake.
    --! @}

    --! @name Optional Arbitrary-Length IV AXI4-Stream Sink (Active When G_ENABLE_ARB_IV=true)
    --! @{
    s_axis_arb_iv_tdata  : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian IV beat (byte 0 MSB).
    s_axis_arb_iv_tkeep  : in    std_logic_vector(15 downto 0);  --!< Byte enables (bit 15 = byte 0).
    s_axis_arb_iv_tvalid : in    std_logic;                      --!< Arbitrary IV valid handshake.
    s_axis_arb_iv_tready : out   std_logic;                      --!< Arbitrary IV ready handshake.
    s_axis_arb_iv_tlast  : in    std_logic;                      --!< End-of-IV marker.
    s_axis_arb_iv_tuser  : in    std_logic_vector(0 downto 0);   --!< Mode: "0"=Encrypt, "1"=Decrypt.
    --! @}

    --! @name Per-Decrypt-Packet Expected Tag AXI4-Stream Sink (Used When G_VERIFY_TAG=true & Decrypt)
    --! @{
    s_axis_exp_tag_tdata  : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian expected authentication tag.
    s_axis_exp_tag_tvalid : in    std_logic;                      --!< Expected tag valid handshake.
    s_axis_exp_tag_tready : out   std_logic;                      --!< Expected tag ready handshake.
    --! @}

    --! @name Plaintext/Ciphertext & AAD AXI4-Stream Sink
    --! @{
    s_axis_tdata  : in    std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Input payload or AAD data.
    s_axis_tkeep  : in    std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Input byte qualifiers.
    s_axis_tvalid : in    std_logic;                                        --!< Input stream valid handshake.
    s_axis_tready : out   std_logic;                                        --!< Input stream ready handshake.
    s_axis_tlast  : in    std_logic;                                        --!< End-of-packet marker.
    s_axis_tid    : in    std_logic_vector(G_ID_W - 1 downto 0);            --!< Input stream ID (constant per packet).
    s_axis_tdest  : in    std_logic_vector(G_DEST_W - 1 downto 0);          --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(0 downto 0);                     --!< Beat type: "1"=AAD, "0"=Payload.
    --! @}

    --! @name Ciphertext/Plaintext & AAD AXI4-Stream Source
    --! @{
    m_axis_tdata  : out   std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Output payload or AAD data.
    m_axis_tkeep  : out   std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Output byte qualifiers.
    m_axis_tvalid : out   std_logic;                                        --!< Output stream valid handshake.
    m_axis_tready : in    std_logic;                                        --!< Output stream ready handshake.
    m_axis_tlast  : out   std_logic;                                        --!< End-of-packet marker.
    m_axis_tid    : out   std_logic_vector(G_ID_W - 1 downto 0);            --!< Propagated packet stream ID.
    m_axis_tdest  : out   std_logic_vector(G_DEST_W - 1 downto 0);          --!< Propagated packet routing destination.
    m_axis_tuser  : out   std_logic_vector(0 downto 0);                     --!< Beat type: "1"=AAD, "0"=Payload.
    --! @}

    --! @name Authentication Tag AXI4-Stream Source (1 Beat Per Packet)
    --! @{
    m_axis_tag_tdata  : out   std_logic_vector(127 downto 0);          --!< 128-bit big-endian authentication tag.
    m_axis_tag_tvalid : out   std_logic;                               --!< Tag stream valid handshake.
    m_axis_tag_tready : in    std_logic;                               --!< Tag stream ready handshake.
    m_axis_tag_tlast  : out   std_logic;                               --!< Always '1' (1 beat per packet).
    m_axis_tag_tid    : out   std_logic_vector(G_ID_W - 1 downto 0);   --!< Packet stream ID associated with tag.
    m_axis_tag_tdest  : out   std_logic_vector(G_DEST_W - 1 downto 0); --!< Packet routing destination for tag.
    m_axis_tag_tuser  : out   std_logic_vector(0 downto 0)             --!< Tag match: "1"=ok, "0"=mismatch/encrypt.
  --! @}
  );
end entity aes_gcm;

architecture rtl of aes_gcm is

  constant C_ZERO_128 : std_logic_vector(127 downto 0) := (others => '0');

  type state_t is (
    ST_UNINIT, ST_KEY_EXP, ST_CALC_H, ST_READY, ST_CALC_J0_GHASH, ST_CALC_EJ0, ST_PROCESS_PKT
  );

  signal w_rst : std_logic;

  -- Top-level control registers
  signal r_state          : state_t;
  signal r_has_valid_key  : std_logic;
  signal r_h              : std_logic_vector(127 downto 0);
  signal r_h_valid        : std_logic;
  signal r_j0             : std_logic_vector(127 downto 0);
  signal r_decrypt        : std_logic;
  signal r_tag_len        : std_logic_vector(2 downto 0);
  signal r_arb_iv_done    : std_logic;
  signal r_ej0            : std_logic_vector(127 downto 0);
  signal r_aux_icb_sent   : std_logic;
  signal r_aux_data_sent  : std_logic;
  signal r_first_beat     : std_logic;
  signal r_data_in_done   : std_logic;
  signal r_data_out_done  : std_logic;
  signal r_exp_tag        : std_logic_vector(127 downto 0);
  signal r_exp_tag_loaded : std_logic;
  signal r_tag_emitted    : std_logic;
  signal r_tag_done       : std_logic;
  signal r_pkt_tid        : std_logic_vector(G_ID_W - 1 downto 0);
  signal r_pkt_tdest      : std_logic_vector(G_DEST_W - 1 downto 0);

  -- Tag output registers
  signal r_tag_data  : std_logic_vector(127 downto 0);
  signal r_tag_valid : std_logic;
  signal r_tag_match : std_logic;
  signal r_tag_tid   : std_logic_vector(G_ID_W - 1 downto 0);
  signal r_tag_tdest : std_logic_vector(G_DEST_W - 1 downto 0);

  -- Key expansion interconnect
  signal keyexp_done_o       : std_logic;
  signal keyexp_round_key_o  : std_logic_vector(127 downto 0);
  signal keyexp_round_keys_o : round_keys_arr_t;
  signal keyexp_round_idx_i  : std_logic_vector(3 downto 0);
  signal keyexp_key_size_o   : std_logic_vector(1 downto 0);
  signal keyexp_key_ready_o  : std_logic;
  signal keyexp_key_valid_i  : std_logic;
  signal keyexp_key_error_o  : std_logic;
  signal w_can_accept_key    : std_logic;
  signal w_key_ready         : std_logic;
  signal w_rk_valid          : std_logic;

  -- Input gearbox (G_AXIS_DATA_W -> 128b) wires
  signal w_s_le_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_s_le_tkeep  : std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0);
  signal w_m_le_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal w_m_le_tkeep  : std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0);
  signal in_128_tdata  : std_logic_vector(127 downto 0);
  signal in_128_tkeep  : std_logic_vector(15 downto 0);
  signal in_128_tvalid : std_logic;
  signal in_128_tready : std_logic;
  signal in_128_tlast  : std_logic;
  signal in_128_tid    : std_logic_vector(G_ID_W - 1 downto 0);
  signal in_128_tdest  : std_logic_vector(G_DEST_W - 1 downto 0);
  signal in_128_tuser  : std_logic_vector(0 downto 0);

  -- Big-endian 128-bit core input wires
  signal w_in_be_data   : std_logic_vector(127 downto 0);
  signal w_in_be_keep   : std_logic_vector(15 downto 0);
  signal w_in_be_is_aad : std_logic;

  -- Input stream fork (splits in_128 to aes_gctr + ghash during decrypt)
  signal w_pkt_in_en         : std_logic;
  signal w_in_fork_valid     : std_logic;
  signal w_in_fork_ready     : std_logic;
  signal w_in_fork_out_valid : std_logic_vector(1 downto 0);
  signal w_in_fork_out_ready : std_logic_vector(1 downto 0);

  -- AES-GCTR interconnect
  signal gctr_in_icb_data  : std_logic_vector(127 downto 0);
  signal gctr_in_icb_valid : std_logic;
  signal gctr_in_icb_ready : std_logic;
  signal gctr_in_data      : std_logic_vector(127 downto 0);
  signal gctr_in_keep      : std_logic_vector(15 downto 0);
  signal gctr_in_valid     : std_logic;
  signal gctr_in_ready     : std_logic;
  signal gctr_in_last      : std_logic;
  signal gctr_in_is_aad    : std_logic;
  signal gctr_out_data     : std_logic_vector(127 downto 0);
  signal gctr_out_keep     : std_logic_vector(15 downto 0);
  signal gctr_out_valid    : std_logic;
  signal gctr_out_ready    : std_logic;
  signal gctr_out_last     : std_logic;
  signal gctr_out_is_aad   : std_logic;

  -- Output stream fork (splits gctr_out to out_gearbox + ghash during encrypt)
  signal w_out_fork_valid     : std_logic;
  signal w_out_fork_ready     : std_logic;
  signal w_out_fork_out_valid : std_logic_vector(1 downto 0);
  signal w_out_fork_out_ready : std_logic_vector(1 downto 0);

  -- Output gearbox (128b -> G_AXIS_DATA_W) wires
  signal out_128_tdata  : std_logic_vector(127 downto 0);
  signal out_128_tkeep  : std_logic_vector(15 downto 0);
  signal out_128_tvalid : std_logic;
  signal out_128_tready : std_logic;
  signal out_128_tlast  : std_logic;
  signal out_128_tuser  : std_logic_vector(0 downto 0);

  -- GHASH interconnect
  signal ghash_in_data   : std_logic_vector(127 downto 0);
  signal ghash_in_keep   : std_logic_vector(15 downto 0);
  signal ghash_in_valid  : std_logic;
  signal ghash_in_ready  : std_logic;
  signal ghash_in_last   : std_logic;
  signal ghash_in_is_aad : std_logic;
  signal ghash_out_data  : std_logic_vector(127 downto 0);
  signal ghash_out_valid : std_logic;
  signal ghash_out_ready : std_logic;

  -- Optional IV & expected-tag prefetch queue wires
  signal w_iv_q_data       : std_logic_vector(95 downto 0);
  signal w_iv_q_user       : std_logic_vector(0 downto 0);
  signal w_iv_q_valid      : std_logic;
  signal w_exp_tag_q_data  : std_logic_vector(127 downto 0);
  signal w_exp_tag_q_valid : std_logic;

  -- Handshake helpers
  signal w_iv_ready      : std_logic;
  signal w_arb_iv_ready  : std_logic;
  signal w_icb           : std_logic_vector(127 downto 0);
  signal w_tag_mask      : std_logic_vector(127 downto 0);
  signal w_need_exp_tag  : std_logic;
  signal w_exp_tag_ready : std_logic;
  signal w_tag_can_emit  : std_logic;
  signal w_computed_tag  : std_logic_vector(127 downto 0);

  --! @brief Map NIST SP 800-38D 3-bit tag-length selector to 128-bit MSB bitmask.
  function tag_len_mask (
    sel : std_logic_vector(2 downto 0)
  ) return std_logic_vector is
  begin
    case sel is
      when "001" =>
        return x"ffffffffffffffffffffffffffffff00"; -- 120-bit
      when "010" =>
        return x"ffffffffffffffffffffffffffff0000"; -- 112-bit
      when "011" =>
        return x"ffffffffffffffffffffffffff000000"; -- 104-bit
      when "100" =>
        return x"ffffffffffffffffffffffff00000000"; -- 96-bit
      when "101" =>
        return x"ffffffffffffffff0000000000000000"; -- 64-bit
      when "110" =>
        return x"ffffffff000000000000000000000000"; -- 32-bit
      when others =>
        return x"ffffffffffffffffffffffffffffffff"; -- 128-bit
    end case;
  end function tag_len_mask;

  --! @brief Reverse byte lanes of any byte-aligned vector (little-endian <-> big-endian).
  function swap_bytes (
    data : std_logic_vector
  ) return std_logic_vector is
    constant C_BYTES : positive := data'length / 8;
    variable v_in    : std_logic_vector(data'length - 1 downto 0);
    variable v_res   : std_logic_vector(data'length - 1 downto 0);
  begin
    v_in := data;
    for b in 0 to C_BYTES - 1 loop
      v_res(data'length - 1 - 8 * b downto data'length - 8 - 8 * b) := v_in(8 * b + 7 downto 8 * b);
    end loop;
    return v_res;
  end function swap_bytes;

  --! @brief Reverse bits of any TKEEP vector (little-endian <-> big-endian).
  function swap_keep (
    keep : std_logic_vector
  ) return std_logic_vector is
    constant C_BITS : positive := keep'length;
    variable v_in   : std_logic_vector(C_BITS - 1 downto 0);
    variable v_res  : std_logic_vector(C_BITS - 1 downto 0);
  begin
    v_in := keep;
    for b in 0 to C_BITS - 1 loop
      v_res(C_BITS - 1 - b) := v_in(b);
    end loop;
    return v_res;
  end function swap_keep;

begin

  -- Convert top-level active-low reset (and optional zeroize_i) to internal active-high reset
  w_rst <= (not aresetn) or zeroize_i when G_ENABLE_ZEROIZE else
           not aresetn;

  ------------------------------------------------------------------------------
  -- Key Expansion
  ------------------------------------------------------------------------------
  u_key_expansion : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192   => G_ENABLE_AES192,
      G_EXPORT_ALL_KEYS => G_PIPELINED,
      G_COMPACT_SBOX    => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE  => G_ENABLE_ZEROIZE
    )
    port map (
      clk          => aclk,
      rst          => w_rst,
      zeroize_i    => zeroize_i,
      key_i        => key_i,
      key_type_i   => key_size_i,
      key_ready_o  => keyexp_key_ready_o,
      key_valid_i  => keyexp_key_valid_i,
      key_error_o  => keyexp_key_error_o,
      done_o       => keyexp_done_o,
      round_idx_i  => keyexp_round_idx_i,
      round_key_o  => keyexp_round_key_o,
      key_type_o   => keyexp_key_size_o,
      round_keys_o => keyexp_round_keys_o
    );

  w_can_accept_key   <= '1' when ((r_state = ST_UNINIT) or (r_state = ST_READY)) else
                        '0';
  w_key_ready        <= keyexp_key_ready_o and w_can_accept_key;
  key_ready_o        <= w_key_ready;
  keyexp_key_valid_i <= key_valid_i and w_can_accept_key;
  key_expanded_o     <= r_h_valid;
  key_error_o        <= keyexp_key_error_o;
  w_rk_valid         <= '1' when ((r_state = ST_CALC_H) or (r_h_valid = '1')) else
                        '0';

  ------------------------------------------------------------------------------
  -- Input AXI4-Stream Width Gearbox (G_AXIS_DATA_W -> 128b) + Endianness Adapter
  ------------------------------------------------------------------------------
  w_s_le_tdata <= swap_bytes(s_axis_tdata) when G_AXIS_BIG_ENDIAN else
                  s_axis_tdata;
  w_s_le_tkeep <= swap_keep(s_axis_tkeep) when G_AXIS_BIG_ENDIAN else
                  s_axis_tkeep;

  u_in_gearbox : entity work.axis_width_converter(rtl)
    generic map (
      S_DATA_W             => G_AXIS_DATA_W,
      M_DATA_W             => 128,
      KEEP_EN              => true,
      STRB_EN              => false,
      LAST_EN              => true,
      ID_EN                => G_ID_EN,
      ID_W                 => G_ID_W,
      DEST_EN              => G_DEST_EN,
      DEST_W               => G_DEST_W,
      USER_EN              => true,
      USER_W               => 1,
      FLUSH_ON_USER_CHANGE => true,
      SKIP_NULL_SLICES     => true,
      IN_REG_TYPE          => G_IN_REG_TYPE,
      OUT_REG_TYPE         => 0
    )
    port map (
      clk           => aclk,
      rst           => w_rst,
      s_axis_tdata  => w_s_le_tdata,
      s_axis_tkeep  => w_s_le_tkeep,
      s_axis_tstrb  => w_s_le_tkeep,
      s_axis_tvalid => s_axis_tvalid,
      s_axis_tready => s_axis_tready,
      s_axis_tlast  => s_axis_tlast,
      s_axis_tid    => s_axis_tid,
      s_axis_tdest  => s_axis_tdest,
      s_axis_tuser  => s_axis_tuser,
      m_axis_tdata  => in_128_tdata,
      m_axis_tkeep  => in_128_tkeep,
      m_axis_tstrb  => open,
      m_axis_tvalid => in_128_tvalid,
      m_axis_tready => in_128_tready,
      m_axis_tlast  => in_128_tlast,
      m_axis_tid    => in_128_tid,
      m_axis_tdest  => in_128_tdest,
      m_axis_tuser  => in_128_tuser
    );

  w_in_be_data   <= swap_bytes(in_128_tdata);
  w_in_be_keep   <= swap_keep(in_128_tkeep);
  w_in_be_is_aad <= in_128_tuser(0);

  ------------------------------------------------------------------------------
  -- Input Stream Fork (Branch 0 -> aes_gctr, Branch 1 -> ghash on decrypt)
  ------------------------------------------------------------------------------
  w_pkt_in_en     <= '1' when ((r_state = ST_PROCESS_PKT) and (r_data_in_done = '0')) else
                     '0';
  w_in_fork_valid <= in_128_tvalid and w_pkt_in_en;
  in_128_tready   <= w_in_fork_ready and w_pkt_in_en;

  w_in_fork_out_ready(0) <= gctr_in_ready;
  w_in_fork_out_ready(1) <= ghash_in_ready when (r_decrypt = '1') else
                            '1';

  u_in_fork : entity work.stream_fork(rtl)
    generic map (
      NUM_OUTPUTS => 2
    )
    port map (
      clk       => aclk,
      rst       => w_rst,
      in_valid  => w_in_fork_valid,
      in_ready  => w_in_fork_ready,
      out_valid => w_in_fork_out_valid,
      out_ready => w_in_fork_out_ready
    );

  ------------------------------------------------------------------------------
  -- Shared AES-GCTR Engine (Computes H, E_K(J0), and Payload Keystream XOR)
  ------------------------------------------------------------------------------
  -- ICB = inc_32(J0) per NIST SP 800-38D Section 7.1
  w_icb <= r_j0(127 downto 32) & std_logic_vector(unsigned(r_j0(31 downto 0)) + 1);

  gctr_in_icb_data <= C_ZERO_128 when (r_state = ST_CALC_H) else
                      r_j0 when (r_state = ST_CALC_EJ0) else
                      w_icb;

  gctr_in_icb_valid <= '1' when (((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0) or (r_state = ST_PROCESS_PKT))
                                  and (r_aux_icb_sent = '0')) else
                       '0';

  gctr_in_data   <= C_ZERO_128 when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    w_in_be_data;
  gctr_in_keep   <= x"ffff" when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    w_in_be_keep;
  gctr_in_last   <= '1' when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    in_128_tlast;
  gctr_in_is_aad <= '0' when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    w_in_be_is_aad;
  gctr_in_valid  <= (not r_aux_data_sent) when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    w_in_fork_out_valid(0) when (r_state = ST_PROCESS_PKT) else
                    '0';

  gctr_out_ready <= '1' when ((r_state = ST_CALC_H) or (r_state = ST_CALC_EJ0)) else
                    w_out_fork_ready when (r_state = ST_PROCESS_PKT) else
                    '0';

  u_aes_gctr : entity work.aes_gctr(rtl)
    generic map (
      G_PIPELINED     => G_PIPELINED,
      G_ENABLE_AES192 => G_ENABLE_AES192,
      G_COMPACT_SBOX  => G_COMPACT_SBOX
    )
    port map (
      clk                => aclk,
      rst                => w_rst,
      round_idx_o        => keyexp_round_idx_i,
      round_key_i        => keyexp_round_key_o,
      round_keys_i       => keyexp_round_keys_o,
      round_keys_valid_i => w_rk_valid,
      key_size_i         => keyexp_key_size_o,
      in_icb_data_i      => gctr_in_icb_data,
      in_icb_valid_i     => gctr_in_icb_valid,
      in_icb_ready_o     => gctr_in_icb_ready,
      in_data_i          => gctr_in_data,
      in_keep_i          => gctr_in_keep,
      in_valid_i         => gctr_in_valid,
      in_ready_o         => gctr_in_ready,
      in_last_i          => gctr_in_last,
      in_is_aad_i        => gctr_in_is_aad,
      out_data_o         => gctr_out_data,
      out_keep_o         => gctr_out_keep,
      out_valid_o        => gctr_out_valid,
      out_ready_i        => gctr_out_ready,
      out_last_o         => gctr_out_last,
      out_is_aad_o       => gctr_out_is_aad
    );

  ------------------------------------------------------------------------------
  -- Output Stream Fork (Branch 0 -> out_gearbox, Branch 1 -> ghash on encrypt)
  ------------------------------------------------------------------------------
  w_out_fork_valid <= gctr_out_valid when (r_state = ST_PROCESS_PKT) else
                      '0';

  w_out_fork_out_ready(0) <= out_128_tready;
  w_out_fork_out_ready(1) <= ghash_in_ready when (r_decrypt = '0') else
                             '1';

  u_out_fork : entity work.stream_fork(rtl)
    generic map (
      NUM_OUTPUTS => 2
    )
    port map (
      clk       => aclk,
      rst       => w_rst,
      in_valid  => w_out_fork_valid,
      in_ready  => w_out_fork_ready,
      out_valid => w_out_fork_out_valid,
      out_ready => w_out_fork_out_ready
    );

  ------------------------------------------------------------------------------
  -- Output Endianness Adapter + AXI4-Stream Width Gearbox (128b -> G_AXIS_DATA_W)
  ------------------------------------------------------------------------------
  out_128_tdata  <= swap_bytes(gctr_out_data);
  out_128_tkeep  <= swap_keep(gctr_out_keep);
  out_128_tvalid <= w_out_fork_out_valid(0);
  out_128_tlast  <= gctr_out_last;
  out_128_tuser  <= (0 => gctr_out_is_aad);

  u_out_gearbox : entity work.axis_width_converter(rtl)
    generic map (
      S_DATA_W             => 128,
      M_DATA_W             => G_AXIS_DATA_W,
      KEEP_EN              => true,
      STRB_EN              => false,
      LAST_EN              => true,
      ID_EN                => G_ID_EN,
      ID_W                 => G_ID_W,
      DEST_EN              => G_DEST_EN,
      DEST_W               => G_DEST_W,
      USER_EN              => true,
      USER_W               => 1,
      FLUSH_ON_USER_CHANGE => true,
      SKIP_NULL_SLICES     => true,
      IN_REG_TYPE          => 0,
      OUT_REG_TYPE         => G_OUT_REG_TYPE
    )
    port map (
      clk           => aclk,
      rst           => w_rst,
      s_axis_tdata  => out_128_tdata,
      s_axis_tkeep  => out_128_tkeep,
      s_axis_tstrb  => out_128_tkeep,
      s_axis_tvalid => out_128_tvalid,
      s_axis_tready => out_128_tready,
      s_axis_tlast  => out_128_tlast,
      s_axis_tid    => r_pkt_tid,
      s_axis_tdest  => r_pkt_tdest,
      s_axis_tuser  => out_128_tuser,
      m_axis_tdata  => w_m_le_tdata,
      m_axis_tkeep  => w_m_le_tkeep,
      m_axis_tstrb  => open,
      m_axis_tvalid => m_axis_tvalid,
      m_axis_tready => m_axis_tready,
      m_axis_tlast  => m_axis_tlast,
      m_axis_tid    => m_axis_tid,
      m_axis_tdest  => m_axis_tdest,
      m_axis_tuser  => m_axis_tuser
    );

  m_axis_tdata <= swap_bytes(w_m_le_tdata) when G_AXIS_BIG_ENDIAN else
                  w_m_le_tdata;
  m_axis_tkeep <= swap_keep(w_m_le_tkeep) when G_AXIS_BIG_ENDIAN else
                  w_m_le_tkeep;

  ------------------------------------------------------------------------------
  -- GHASH Engine (Authenticates Ciphertext, and Computes J0 When G_ENABLE_ARB_IV=true)
  ------------------------------------------------------------------------------
  w_arb_iv_ready       <= ghash_in_ready and (not r_arb_iv_done)
                          when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                          '0';
  s_axis_arb_iv_tready <= w_arb_iv_ready;

  ghash_in_data   <= s_axis_arb_iv_tdata when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                     w_in_be_data when (r_decrypt = '1') else
                     gctr_out_data;
  ghash_in_keep   <= s_axis_arb_iv_tkeep when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                     w_in_be_keep when (r_decrypt = '1') else
                     gctr_out_keep;
  ghash_in_last   <= s_axis_arb_iv_tlast when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                     in_128_tlast when (r_decrypt = '1') else
                     gctr_out_last;
  ghash_in_is_aad <= '0' when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                     w_in_be_is_aad when (r_decrypt = '1') else
                     gctr_out_is_aad;
  ghash_in_valid  <= (s_axis_arb_iv_tvalid and (not r_arb_iv_done)) when (G_ENABLE_ARB_IV and
                                                                           (r_state = ST_CALC_J0_GHASH)) else
                     w_in_fork_out_valid(1) when ((r_state = ST_PROCESS_PKT) and (r_decrypt = '1')) else
                     w_out_fork_out_valid(1) when ((r_state = ST_PROCESS_PKT) and (r_decrypt = '0')) else
                     '0';

  w_need_exp_tag  <= '1' when (G_VERIFY_TAG and (r_decrypt = '1')) else
                     '0';
  w_exp_tag_ready <= '1' when ((r_state = ST_PROCESS_PKT) and (w_need_exp_tag = '1') and
                                (r_exp_tag_loaded = '0')) else
                     '0';

  -- Tag can publish as soon as GHASH finishes and (if decrypt+verify) expected tag is latched
  w_tag_can_emit  <= '1' when ((r_state = ST_PROCESS_PKT) and (r_tag_emitted = '0') and (r_tag_valid = '0')
                                and ((w_need_exp_tag = '0') or (r_exp_tag_loaded = '1'))) else
                     '0';
  ghash_out_ready <= '1' when (G_ENABLE_ARB_IV and (r_state = ST_CALC_J0_GHASH)) else
                     w_tag_can_emit;

  w_tag_mask <= tag_len_mask(r_tag_len) when G_ENABLE_TAG_TRUNC else
                (others => '1');

  u_ghash : entity work.ghash(rtl)
    generic map (
      G_BITS_PER_CYCLE => G_GHASH_RADIX
    )
    port map (
      clk               => aclk,
      rst               => w_rst,
      h_i               => r_h,
      h_valid_i         => r_h_valid,
      in_data_i         => ghash_in_data,
      in_keep_i         => ghash_in_keep,
      in_valid_i        => ghash_in_valid,
      in_ready_o        => ghash_in_ready,
      in_last_i         => ghash_in_last,
      in_is_aad_i       => ghash_in_is_aad,
      out_ghash_data_o  => ghash_out_data,
      out_ghash_valid_o => ghash_out_valid,
      out_ghash_ready_i => ghash_out_ready
    );

  ------------------------------------------------------------------------------
  -- IV & Expected-Tag Optional Prefetch FIFOs (G_IV_FIFO_DEPTH = 0 -> Bypass)
  ------------------------------------------------------------------------------
  -- Key load takes priority over starting a new packet in ST_READY
  w_iv_ready <= '1' when ((r_state = ST_READY) and (key_valid_i = '0')) else
                '0';

  gen_iv_bypass : if (G_IV_FIFO_DEPTH < 2) generate
    w_iv_q_data           <= s_axis_iv_tdata;
    w_iv_q_user           <= s_axis_iv_tuser;
    w_iv_q_valid          <= s_axis_iv_tvalid;
    s_axis_iv_tready      <= w_iv_ready;
    w_exp_tag_q_data      <= s_axis_exp_tag_tdata;
    w_exp_tag_q_valid     <= s_axis_exp_tag_tvalid;
    s_axis_exp_tag_tready <= w_exp_tag_ready;
  end generate gen_iv_bypass;

  gen_iv_fifo : if (G_IV_FIFO_DEPTH >= 2) generate
    signal w_iv_fifo_in  : std_logic_vector(96 downto 0);
    signal w_iv_fifo_out : std_logic_vector(96 downto 0);
  begin
    w_iv_fifo_in <= s_axis_iv_tuser & s_axis_iv_tdata;
    w_iv_q_data  <= w_iv_fifo_out(95 downto 0);
    w_iv_q_user  <= w_iv_fifo_out(96 downto 96);

    u_iv_fifo : entity work.sync_fifo(rtl)
      generic map (
        DATA_WIDTH       => 97,
        DEPTH            => G_IV_FIFO_DEPTH,
        G_ENABLE_ZEROIZE => G_ENABLE_ZEROIZE
      )
      port map (
        clk     => aclk,
        rst     => w_rst,
        s_data  => w_iv_fifo_in,
        s_valid => s_axis_iv_tvalid,
        s_ready => s_axis_iv_tready,
        m_data  => w_iv_fifo_out,
        m_valid => w_iv_q_valid,
        m_ready => w_iv_ready
      );

    gen_exp_tag_fifo : if (G_VERIFY_TAG) generate
      u_exp_tag_fifo : entity work.sync_fifo(rtl)
        generic map (
          DATA_WIDTH       => 128,
          DEPTH            => G_IV_FIFO_DEPTH,
          G_ENABLE_ZEROIZE => G_ENABLE_ZEROIZE
        )
        port map (
          clk     => aclk,
          rst     => w_rst,
          s_data  => s_axis_exp_tag_tdata,
          s_valid => s_axis_exp_tag_tvalid,
          s_ready => s_axis_exp_tag_tready,
          m_data  => w_exp_tag_q_data,
          m_valid => w_exp_tag_q_valid,
          m_ready => w_exp_tag_ready
        );
    end generate gen_exp_tag_fifo;

    gen_exp_tag_nobuf : if (not G_VERIFY_TAG) generate
      w_exp_tag_q_data      <= (others => '0');
      w_exp_tag_q_valid     <= '0';
      s_axis_exp_tag_tready <= '0';
    end generate gen_exp_tag_nobuf;
  end generate gen_iv_fifo;

  w_computed_tag <= ghash_out_data xor r_ej0;

  m_axis_tag_tdata  <= r_tag_data;
  m_axis_tag_tvalid <= r_tag_valid;
  m_axis_tag_tlast  <= '1';
  m_axis_tag_tid    <= r_tag_tid when G_ID_EN else
                       (others => '0');
  m_axis_tag_tdest  <= r_tag_tdest when G_DEST_EN else
                       (others => '0');
  m_axis_tag_tuser  <= (0 => r_tag_match);

  ------------------------------------------------------------------------------
  -- Main Control FSM
  ------------------------------------------------------------------------------
  p_main_fsm : process (aclk) is
    variable v_tag_diff      : std_logic_vector(127 downto 0);
    variable v_data_out_done : std_logic;
    variable v_tag_done      : std_logic;
  begin
    if rising_edge(aclk) then
      if (w_rst = '1') then
        r_state          <= ST_UNINIT;
        r_has_valid_key  <= '0';
        r_h              <= (others => '0');
        r_h_valid        <= '0';
        r_j0             <= (others => '0');
        r_decrypt        <= '0';
        r_tag_len        <= (others => '0');
        r_arb_iv_done    <= '0';
        r_ej0            <= (others => '0');
        r_aux_icb_sent   <= '0';
        r_aux_data_sent  <= '0';
        r_first_beat     <= '1';
        r_data_in_done   <= '0';
        r_data_out_done  <= '0';
        r_exp_tag        <= (others => '0');
        r_exp_tag_loaded <= '0';
        r_tag_emitted    <= '0';
        r_tag_done       <= '0';
        r_pkt_tid        <= (others => '0');
        r_pkt_tdest      <= (others => '0');
        r_tag_data       <= (others => '0');
        r_tag_valid      <= '0';
        r_tag_match      <= '0';
        r_tag_tid        <= (others => '0');
        r_tag_tdest      <= (others => '0');
      else
        case r_state is
          when ST_UNINIT =>
            if ((key_valid_i = '1') and (w_key_ready = '1')) then
              r_h_valid <= '0';
              r_state   <= ST_KEY_EXP;
            end if;
          when ST_KEY_EXP =>
            if (keyexp_done_o = '1') then
              if (keyexp_key_error_o = '1') then
                -- Preserve previous valid key and hash subkey H if one already existed
                if (r_has_valid_key = '1') then
                  r_h_valid <= '1';
                  r_state   <= ST_READY;
                else
                  r_state <= ST_UNINIT;
                end if;
              else
                r_aux_icb_sent  <= '0';
                r_aux_data_sent <= '0';
                r_state         <= ST_CALC_H;
              end if;
            end if;
          when ST_CALC_H =>
            if ((gctr_in_icb_valid = '1') and (gctr_in_icb_ready = '1')) then
              r_aux_icb_sent <= '1';
            end if;
            if ((gctr_in_valid = '1') and (gctr_in_ready = '1')) then
              r_aux_data_sent <= '1';
            end if;
            if (gctr_out_valid = '1') then
              r_h             <= gctr_out_data;
              r_h_valid       <= '1';
              r_has_valid_key <= '1';
              r_state         <= ST_READY;
            end if;
          when ST_READY =>
            if ((key_valid_i = '1') and (w_key_ready = '1')) then
              r_h_valid <= '0';
              r_state   <= ST_KEY_EXP;
            elsif ((w_iv_q_valid = '1') and (w_iv_ready = '1')) then
              r_j0            <= w_iv_q_data & x"00000001";
              r_decrypt       <= w_iv_q_user(0);
              r_tag_len       <= tag_len_i;
              r_aux_icb_sent  <= '0';
              r_aux_data_sent <= '0';
              r_state         <= ST_CALC_EJ0;
            elsif (G_ENABLE_ARB_IV and (key_valid_i = '0') and (s_axis_arb_iv_tvalid = '1')) then
              r_decrypt     <= s_axis_arb_iv_tuser(0);
              r_tag_len     <= tag_len_i;
              r_arb_iv_done <= '0';
              r_state       <= ST_CALC_J0_GHASH;
            end if;
          when ST_CALC_J0_GHASH =>
            if (G_ENABLE_ARB_IV) then
              if ((s_axis_arb_iv_tvalid = '1') and (w_arb_iv_ready = '1') and (s_axis_arb_iv_tlast = '1')) then
                r_arb_iv_done <= '1';
              end if;
              if (ghash_out_valid = '1') then
                r_j0            <= ghash_out_data;
                r_arb_iv_done   <= '0';
                r_aux_icb_sent  <= '0';
                r_aux_data_sent <= '0';
                r_state         <= ST_CALC_EJ0;
              end if;
            else
              r_state <= ST_READY;
            end if;
          when ST_CALC_EJ0 =>
            if ((gctr_in_icb_valid = '1') and (gctr_in_icb_ready = '1')) then
              r_aux_icb_sent <= '1';
            end if;
            if ((gctr_in_valid = '1') and (gctr_in_ready = '1')) then
              r_aux_data_sent <= '1';
            end if;
            if (gctr_out_valid = '1') then
              r_ej0            <= gctr_out_data;
              r_aux_icb_sent   <= '0';
              r_first_beat     <= '1';
              r_data_in_done   <= '0';
              r_data_out_done  <= '0';
              r_exp_tag_loaded <= '0';
              r_tag_emitted    <= '0';
              r_tag_done       <= '0';
              r_state          <= ST_PROCESS_PKT;
            end if;
          when ST_PROCESS_PKT =>
            v_data_out_done := r_data_out_done;
            v_tag_done      := r_tag_done;

            -- Feed packet ICB = IV || 0x00000002 once into aes_gctr
            if ((gctr_in_icb_valid = '1') and (gctr_in_icb_ready = '1')) then
              r_aux_icb_sent <= '1';
            end if;

            -- Track input packet TID/TDEST and terminal input beat
            if ((in_128_tvalid = '1') and (in_128_tready = '1')) then
              if (r_first_beat = '1') then
                r_pkt_tid    <= in_128_tid;
                r_pkt_tdest  <= in_128_tdest;
                r_first_beat <= '0';
              end if;
              if (in_128_tlast = '1') then
                r_data_in_done <= '1';
              end if;
            end if;

            -- Track terminal output beat accepted by output gearbox
            if ((out_128_tvalid = '1') and (out_128_tready = '1') and (out_128_tlast = '1')) then
              r_data_out_done <= '1';
              v_data_out_done := '1';
            end if;

            -- Eagerly latch expected tag for decrypt verification (supports early or late arrival)
            if ((w_exp_tag_q_valid = '1') and (w_exp_tag_ready = '1')) then
              r_exp_tag        <= w_exp_tag_q_data;
              r_exp_tag_loaded <= '1';
            end if;

            -- Publish computed tag (with optional NIST truncation & constant-time match check)
            if ((ghash_out_valid = '1') and (w_tag_can_emit = '1')) then
              r_tag_data    <= w_computed_tag and w_tag_mask;
              r_tag_tid     <= r_pkt_tid;
              r_tag_tdest   <= r_pkt_tdest;
              r_tag_valid   <= '1';
              r_tag_emitted <= '1';

              if (w_need_exp_tag = '1') then
                v_tag_diff := (w_computed_tag xor r_exp_tag) and w_tag_mask;
                if (v_tag_diff = C_ZERO_128) then
                  r_tag_match <= '1';
                else
                  r_tag_match <= '0';
                end if;
              else
                r_tag_match <= '0';
              end if;
            end if;

            -- Clear tag valid on downstream tag handshake
            if ((r_tag_valid = '1') and (m_axis_tag_tready = '1')) then
              r_tag_valid <= '0';
              r_tag_done  <= '1';
              v_tag_done  := '1';
            end if;

            -- Return to ST_READY once both payload stream and tag have completed
            if ((v_data_out_done = '1') and (v_tag_done = '1')) then
              r_state <= ST_READY;
            end if;
          when others =>
            r_state <= ST_UNINIT;
        end case;
      end if;
    end if;
  end process p_main_fsm;

end architecture rtl;
