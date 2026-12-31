--! @file aes_gcm_macsec_rx.vhd
--! @brief Wire-speed 64-bit AXI4-Stream IEEE 802.1AE MACsec Ingress (RX) engine.
--! @details Wraps work.aes_gcm(rtl) to parse incoming 64-bit little-endian
--!          Ethernet/MACsec frames at 10GbE line rate (156.25 MHz). Supports:
--!          - EtherType 0x88E5 SecTAG detection with non-MACsec bypass or drop.
--!          - Explicit 16-byte SecTAG (TCI.SC='1') and 8-byte implicit-SCI
--!            SecTAG (TCI.SC='0').
--!          - Confidentiality mode (TCI.E='1') and Integrity-Only GMAC mode
--!            (TCI.E='0') with zero mid-segment partial beats into GHASH.
--!          - 32-byte wire-speed delay line to strip the trailing 16-byte ICV
--!            (including IEEE 802.1AE Short Length SL post-ICV pad trimming)
--!            and feed it to aes_gcm constant-time hardware verification.
--!          - Sliding anti-replay PN window updated strictly on valid ICV.
--!          - 24-byte egress SecTAG stripper and 64-bit re-packer emitting
--!            packed Ethernet frames with end-of-frame bad-frame status on
--!            m_axis_tuser(0).
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Wire-speed 64-bit AXI4-Stream IEEE 802.1AE MACsec RX engine.
entity aes_gcm_macsec_rx is
  generic (
    G_PIPELINED      : boolean  := true;  --!< True=15-stage 1-block/cycle AES; false=iterative AES.
    G_GHASH_RADIX    : positive := 128;   --!< GF(2^128) bits/cycle (128 for wire-speed 1-block/cycle).
    G_ENABLE_AES192  : boolean  := false; --!< Enable AES-192 key expansion hardware.
    G_COMPACT_SBOX   : boolean  := false; --!< Use Canright composite-field S-box instead of ROM LUT.
    G_ENABLE_ZEROIZE : boolean  := false  --!< Enable 1-cycle synchronous wipe of keys/secrets on zeroize_i.
  );
  port (
    aclk      : in    std_logic; --!< 64-bit AXI4-Stream clock (e.g., 156.25 MHz for 10GbE).
    aresetn   : in    std_logic; --!< Active-low synchronous reset.
    zeroize_i : in    std_logic; --!< 1-cycle secret wipe (active when G_ENABLE_ZEROIZE=true).

    --! @name RX Key Configuration Interface
    --! @{
    key_i          : in    std_logic_vector(255 downto 0); --!< Base key (MSB-aligned).
    key_size_i     : in    std_logic_vector(1 downto 0);   --!< Key size: "00"=128, "01"=192, "10"=256.
    key_valid_i    : in    std_logic;                      --!< Key load valid handshake.
    key_ready_o    : out   std_logic;                      --!< High when ready to load a new key.
    key_expanded_o : out   std_logic;                      --!< High once key expansion and H complete.
    key_error_o    : out   std_logic;                      --!< Asserted on invalid/disabled key_size_i.
    --! @}

    --! @name RX Security Association & Anti-Replay Configuration
    --! @{
    sci_i               : in    std_logic_vector(63 downto 0); --!< Fallback implicit SCI when TCI.SC='0'.
    replay_protect_en_i : in    std_logic;                     --!< Enable anti-replay PN window check.
    replay_window_i     : in    std_logic_vector(31 downto 0); --!< Sliding window size (0=strict monotonic).
    lowest_pn_init_i    : in    std_logic_vector(31 downto 0); --!< Synchronous load value for next_pn.
    lowest_pn_load_i    : in    std_logic;                     --!< 1-cycle synchronous load strobe.
    next_pn_o           : out   std_logic_vector(31 downto 0); --!< Highest authenticated PN + 1.
    drop_unprotected_i  : in    std_logic;                     --!< '1'=drop non-MACsec frames, '0'=bypass.
    --! @}

    --! @name Incoming Ethernet / MACsec AXI4-Stream Sink (64-Bit LE)
    --! @{
    s_axis_tdata  : in    std_logic_vector(63 downto 0); --!< Incoming wire data (byte 0 in bits 7:0).
    s_axis_tkeep  : in    std_logic_vector(7 downto 0);  --!< Incoming byte enables.
    s_axis_tvalid : in    std_logic;                     --!< Incoming stream valid.
    s_axis_tready : out   std_logic;                     --!< Incoming stream ready.
    s_axis_tlast  : in    std_logic;                     --!< Incoming end-of-frame marker.
    --! @}

    --! @name Decrypted Plaintext Ethernet AXI4-Stream Source (64-Bit LE)
    --! @{
    m_axis_tdata  : out   std_logic_vector(63 downto 0); --!< Decrypted Ethernet data.
    m_axis_tkeep  : out   std_logic_vector(7 downto 0);  --!< Decrypted byte enables.
    m_axis_tvalid : out   std_logic;                     --!< Output stream valid.
    m_axis_tready : in    std_logic;                     --!< Output stream ready.
    m_axis_tlast  : out   std_logic;                     --!< Output end-of-frame marker.
    m_axis_tuser  : out   std_logic_vector(0 downto 0);  --!< Bad-frame flag on tlast ("0"=OK, "1"=ERR).
    --! @}

    --! @name Per-Frame Status Outputs
    --! @{
    rx_icv_ok_o      : out   std_logic;                     --!< 1-cycle pulse on authenticated RX frame.
    rx_icv_fail_o    : out   std_logic;                     --!< 1-cycle pulse on ICV/format failure.
    rx_replay_err_o  : out   std_logic;                     --!< 1-cycle pulse on anti-replay violation.
    rx_bypass_done_o : out   std_logic;                     --!< 1-cycle pulse on bypassed non-MACsec frame.
    rx_pn_o          : out   std_logic_vector(31 downto 0); --!< Extracted PN of completed MACsec frame.
    rx_an_o          : out   std_logic_vector(1 downto 0);  --!< Extracted AN of completed MACsec frame.
    rx_sci_o         : out   std_logic_vector(63 downto 0)  --!< Extracted/implicit SCI of completed frame.
  --! @}
  );
end entity aes_gcm_macsec_rx;

architecture rtl of aes_gcm_macsec_rx is

  constant C_MACSEC_ETH0 : std_logic_vector(7 downto 0) := x"88";
  constant C_MACSEC_ETH1 : std_logic_vector(7 downto 0) := x"e5";

  type t_in_state is (
    ST_IN_IDLE,
    ST_IN_COLLECT_HDR,
    ST_IN_DROP,
    ST_IN_BYPASS_BUF,
    ST_IN_BYPASS_PASS,
    ST_IN_COLLECT_SECTAG,
    ST_IN_SEND_IV,
    ST_IN_STREAM_GCM,
    ST_IN_SEND_ICV,
    ST_IN_DRAIN_PAD,
    ST_IN_WAIT_EGRESS
  );

  type t_eg_state is (
    ST_EG_IDLE,
    ST_EG_STREAM,
    ST_EG_FLUSH
  );

  --! Count valid bytes in an 8-bit TKEEP vector.
  function popcount8 (
    keep : std_logic_vector(7 downto 0)
  ) return natural is
    variable v_cnt : natural range 0 to 8 := 0;
  begin
    for i in 0 to 7 loop
      if (keep(i) = '1') then
        v_cnt := v_cnt + 1;
      end if;
    end loop;
    return v_cnt;
  end function popcount8;

  --! Build contiguous LSB-first 8-bit TKEEP mask for n valid bytes (0..8).
  function make_keep8 (
    n : natural
  ) return std_logic_vector is
    variable v_keep : std_logic_vector(7 downto 0) := (others => '0');
  begin
    for i in 0 to 7 loop
      if (i < n) then
        v_keep(i) := '1';
      end if;
    end loop;
    return v_keep;
  end function make_keep8;

  --! Byte-swap a 128-bit vector between LE wire order and big-endian AES-GCM order.
  function bswap128 (
    d : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(127 downto 0);
  begin
    for i in 0 to 15 loop
      v_res(8 * (15 - i) + 7 downto 8 * (15 - i)) := d(8 * i + 7 downto 8 * i);
    end loop;
    return v_res;
  end function bswap128;

  --! Append n bytes (0..8) from data into a 32-byte shift buffer at byte offset.
  function insert_bytes32 (
    buf    : std_logic_vector(255 downto 0);
    offset : natural;
    data   : std_logic_vector(63 downto 0);
    n      : natural
  ) return std_logic_vector is
    variable v_res : std_logic_vector(255 downto 0) := buf;
  begin
    for i in 0 to 7 loop
      if (i < n and (offset + i) < 32) then
        v_res(8 * (offset + i) + 7 downto 8 * (offset + i)) := data(8 * i + 7 downto 8 * i);
      end if;
    end loop;
    return v_res;
  end function insert_bytes32;

  --! Shift a 32-byte buffer right by n bytes (0..8), zero-filling upper bytes.
  function shift_right_bytes32 (
    buf : std_logic_vector(255 downto 0);
    n   : natural
  ) return std_logic_vector is
    variable v_res : std_logic_vector(255 downto 0) := (others => '0');
  begin
    for i in 0 to 31 loop
      if (i + n < 32) then
        v_res(8 * i + 7 downto 8 * i) := buf(8 * (i + n) + 7 downto 8 * (i + n));
      end if;
    end loop;
    return v_res;
  end function shift_right_bytes32;

  --! Shift a 24-byte buffer right by 8 bytes, zero-filling upper 8 bytes.
  function shift_right_8bytes24 (
    buf : std_logic_vector(191 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(191 downto 0) := (others => '0');
  begin
    v_res(127 downto 0) := buf(191 downto 64);
    return v_res;
  end function shift_right_8bytes24;

  signal w_rst : std_logic;

  -- Ingress FSM and 32-byte lookahead buffer
  signal r_in_state         : t_in_state;
  signal r_in_buf           : std_logic_vector(255 downto 0);
  signal r_in_cnt           : natural range 0 to 32;
  signal r_in_eof           : std_logic;
  signal r_frame_sc         : std_logic;
  signal r_frame_e          : std_logic;
  signal r_frame_an         : std_logic_vector(1 downto 0);
  signal r_frame_hdr_len    : natural range 20 to 28;
  signal r_hdr_rem          : natural range 0 to 28;
  signal r_use_sl           : std_logic;
  signal r_non_icv_rem      : natural range 0 to 127;
  signal r_frame_pn         : std_logic_vector(31 downto 0);
  signal r_frame_sci        : std_logic_vector(63 downto 0);
  signal r_frame_replay_err : std_logic;
  signal r_malformed_fail   : std_logic;

  -- Anti-replay tracker (updated only on valid ICV)
  signal r_next_pn : unsigned(31 downto 0);

  -- Egress FSM and 24-byte SecTAG stripper / re-packer
  signal r_eg_state     : t_eg_state;
  signal r_out_buf      : std_logic_vector(191 downto 0);
  signal r_out_cnt      : natural range 0 to 24;
  signal r_eg_byte_pos  : unsigned(15 downto 0);
  signal r_eg_tag_valid : std_logic;
  signal r_eg_tag_match : std_logic;

  -- Status pulses and latched metadata
  signal r_icv_ok      : std_logic;
  signal r_icv_fail    : std_logic;
  signal r_replay_err  : std_logic;
  signal r_bypass_done : std_logic;
  signal r_out_pn      : std_logic_vector(31 downto 0);
  signal r_out_an      : std_logic_vector(1 downto 0);
  signal r_out_sci     : std_logic_vector(63 downto 0);

  -- aes_gcm interconnect wires
  signal gcm_iv_tdata       : std_logic_vector(95 downto 0);
  signal gcm_iv_tvalid      : std_logic;
  signal gcm_iv_tready      : std_logic;
  signal gcm_exp_tag_tdata  : std_logic_vector(127 downto 0);
  signal gcm_exp_tag_tvalid : std_logic;
  signal gcm_exp_tag_tready : std_logic;
  signal gcm_s_tdata        : std_logic_vector(63 downto 0);
  signal gcm_s_tkeep        : std_logic_vector(7 downto 0);
  signal gcm_s_tvalid       : std_logic;
  signal gcm_s_tready       : std_logic;
  signal gcm_s_tlast        : std_logic;
  signal gcm_s_tuser        : std_logic_vector(0 downto 0);
  signal gcm_m_tdata        : std_logic_vector(63 downto 0);
  signal gcm_m_tkeep        : std_logic_vector(7 downto 0);
  signal gcm_m_tvalid       : std_logic;
  signal gcm_m_tready       : std_logic;
  signal gcm_m_tlast        : std_logic;
  signal gcm_tag_tvalid     : std_logic;
  signal gcm_tag_tready     : std_logic;
  signal gcm_tag_tuser      : std_logic_vector(0 downto 0);

  -- Combinational control wires
  signal w_s_tready        : std_logic;
  signal w_eg_start        : std_logic;
  signal w_eg_done         : std_logic;
  signal w_gcm_emit_n      : natural range 0 to 8;
  signal w_gcm_emit_valid  : std_logic;
  signal w_gcm_emit_last   : std_logic;
  signal w_gcm_emit_is_aad : std_logic;
  signal w_eg_m_tdata      : std_logic_vector(63 downto 0);
  signal w_eg_m_tkeep      : std_logic_vector(7 downto 0);
  signal w_eg_m_tvalid     : std_logic;
  signal w_eg_m_tlast      : std_logic;
  signal w_eg_m_tuser      : std_logic_vector(0 downto 0);
  signal w_byp_m_tdata     : std_logic_vector(63 downto 0);
  signal w_byp_m_tkeep     : std_logic_vector(7 downto 0);
  signal w_byp_m_tvalid    : std_logic;
  signal w_byp_m_tlast     : std_logic;
  signal w_bypass_active   : std_logic;

begin

  w_rst <= (not aresetn) or zeroize_i when G_ENABLE_ZEROIZE else
           not aresetn;

  next_pn_o        <= std_logic_vector(r_next_pn);
  rx_icv_ok_o      <= r_icv_ok;
  rx_icv_fail_o    <= r_icv_fail or r_malformed_fail;
  rx_replay_err_o  <= r_replay_err;
  rx_bypass_done_o <= r_bypass_done;
  rx_pn_o          <= r_out_pn;
  rx_an_o          <= r_out_an;
  rx_sci_o         <= r_out_sci;

  ------------------------------------------------------------------------------
  -- AES-GCM Core Instance (64-Bit Little-Endian, Decrypt + Tag Verification)
  ------------------------------------------------------------------------------
  u_aes_gcm : entity work.aes_gcm(rtl)
    generic map (
      G_ENABLE_AES192    => G_ENABLE_AES192,
      G_PIPELINED        => G_PIPELINED,
      G_AXIS_DATA_W      => 64,
      G_AXIS_BIG_ENDIAN  => false,
      G_GHASH_RADIX      => G_GHASH_RADIX,
      G_VERIFY_TAG       => true,
      G_ID_EN            => false,
      G_ID_W             => 1,
      G_DEST_EN          => false,
      G_DEST_W           => 1,
      G_IN_REG_TYPE      => 2,
      G_OUT_REG_TYPE     => 2,
      G_IV_FIFO_DEPTH    => 0,
      G_COMPACT_SBOX     => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE   => G_ENABLE_ZEROIZE,
      G_ENABLE_TAG_TRUNC => false,
      G_ENABLE_ARB_IV    => false
    )
    port map (
      aclk                  => aclk,
      aresetn               => aresetn,
      zeroize_i             => zeroize_i,
      tag_len_i             => (others => '0'),
      key_i                 => key_i,
      key_size_i            => key_size_i,
      key_valid_i           => key_valid_i,
      key_ready_o           => key_ready_o,
      key_expanded_o        => key_expanded_o,
      key_error_o           => key_error_o,
      s_axis_iv_tdata       => gcm_iv_tdata,
      s_axis_iv_tuser       => "1",
      s_axis_iv_tvalid      => gcm_iv_tvalid,
      s_axis_iv_tready      => gcm_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => "0",
      s_axis_exp_tag_tdata  => gcm_exp_tag_tdata,
      s_axis_exp_tag_tvalid => gcm_exp_tag_tvalid,
      s_axis_exp_tag_tready => gcm_exp_tag_tready,
      s_axis_tdata          => gcm_s_tdata,
      s_axis_tkeep          => gcm_s_tkeep,
      s_axis_tvalid         => gcm_s_tvalid,
      s_axis_tready         => gcm_s_tready,
      s_axis_tlast          => gcm_s_tlast,
      s_axis_tid            => (others => '0'),
      s_axis_tdest          => (others => '0'),
      s_axis_tuser          => gcm_s_tuser,
      m_axis_tdata          => gcm_m_tdata,
      m_axis_tkeep          => gcm_m_tkeep,
      m_axis_tvalid         => gcm_m_tvalid,
      m_axis_tready         => gcm_m_tready,
      m_axis_tlast          => gcm_m_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tuser          => open,
      m_axis_tag_tdata      => open,
      m_axis_tag_tvalid     => gcm_tag_tvalid,
      m_axis_tag_tready     => gcm_tag_tready,
      m_axis_tag_tlast      => open,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open,
      m_axis_tag_tuser      => gcm_tag_tuser
    );

  ------------------------------------------------------------------------------
  -- Combinational Ingress Handshake & AES-GCM Stream Emission Logic
  ------------------------------------------------------------------------------
  p_gcm_emit_comb : process (all) is
    variable v_non_icv : natural range 0 to 32;
    variable v_avail   : natural range 0 to 32;
  begin
    w_gcm_emit_n      <= 0;
    w_gcm_emit_valid  <= '0';
    w_gcm_emit_last   <= '0';
    w_gcm_emit_is_aad <= '1';

    if (r_in_state = ST_IN_STREAM_GCM) then
      if (r_in_cnt > 16) then
        v_non_icv := r_in_cnt - 16;
      else
        v_non_icv := 0;
      end if;

      if (r_frame_e = '1' and r_hdr_rem > 0) then
        -- Confidentiality mode AAD header phase (28B or 20B -> 8B beats + final 4B beat)
        w_gcm_emit_is_aad <= '1';
        if (r_hdr_rem >= 8) then
          if (r_in_eof = '1' or v_non_icv >= 8) then
            w_gcm_emit_n     <= 8;
            w_gcm_emit_valid <= '1';
          end if;
        else
          -- Final 4-byte AAD beat
          if (r_in_eof = '1' or v_non_icv >= 4) then
            w_gcm_emit_n     <= 4;
            w_gcm_emit_valid <= '1';
            if ((r_use_sl = '1' and r_non_icv_rem = 4) or
                (r_use_sl = '0' and r_in_eof = '1' and v_non_icv = 4)) then
              w_gcm_emit_last <= '1';
            end if;
          end if;
        end if;
      else
        -- Either Confidentiality Payload phase (r_frame_e='1', r_hdr_rem=0)
        -- or Integrity-Only full-frame AAD phase (r_frame_e='0')
        if (r_frame_e = '1') then
          w_gcm_emit_is_aad <= '0';
        else
          w_gcm_emit_is_aad <= '1';
        end if;

        if (r_use_sl = '1') then
          -- Exact non-ICV length known from Short Length SL
          if (r_non_icv_rem >= 8) then
            v_avail := 8;
          else
            v_avail := r_non_icv_rem;
          end if;

          if (v_avail > 0 and r_in_cnt >= v_avail) then
            w_gcm_emit_n     <= v_avail;
            w_gcm_emit_valid <= '1';
            if (r_non_icv_rem <= 8) then
              w_gcm_emit_last <= '1';
            end if;
          end if;
        else
          -- Standard SL=0: ICV is strictly the trailing 16 bytes of the frame
          if (r_in_eof = '0') then
            if (v_non_icv >= 8) then
              w_gcm_emit_n     <= 8;
              w_gcm_emit_valid <= '1';
              w_gcm_emit_last  <= '0';
            end if;
          else
            if (v_non_icv > 8) then
              w_gcm_emit_n     <= 8;
              w_gcm_emit_valid <= '1';
              w_gcm_emit_last  <= '0';
            elsif (v_non_icv > 0) then
              w_gcm_emit_n     <= v_non_icv;
              w_gcm_emit_valid <= '1';
              w_gcm_emit_last  <= '1';
            end if;
          end if;
        end if;
      end if;
    end if;
  end process p_gcm_emit_comb;

  gcm_iv_tdata       <= r_frame_sci & r_frame_pn;
  gcm_iv_tvalid      <= '1' when (r_in_state = ST_IN_SEND_IV) else
                        '0';
  gcm_exp_tag_tdata  <= bswap128(r_in_buf(127 downto 0));
  gcm_exp_tag_tvalid <= '1' when (r_in_state = ST_IN_SEND_ICV and r_in_cnt >= 16) else
                        '0';

  gcm_s_tdata  <= r_in_buf(63 downto 0);
  gcm_s_tkeep  <= make_keep8(w_gcm_emit_n);
  gcm_s_tvalid <= w_gcm_emit_valid;
  gcm_s_tlast  <= w_gcm_emit_last;
  gcm_s_tuser  <= (0 => w_gcm_emit_is_aad);

  w_eg_start <= '1' when (r_in_state = ST_IN_SEND_IV and gcm_iv_tready = '1') else
                '0';

  -- Non-MACsec bypass output signals
  w_bypass_active <= '1' when (r_in_state = ST_IN_BYPASS_BUF or r_in_state = ST_IN_BYPASS_PASS) else
                     '0';

  w_byp_m_tdata  <= r_in_buf(63 downto 0) when (r_in_state = ST_IN_BYPASS_BUF) else
                    s_axis_tdata;
  w_byp_m_tkeep  <= make_keep8(8) when (r_in_state = ST_IN_BYPASS_BUF and r_in_cnt > 8) else
                    make_keep8(r_in_cnt) when (r_in_state = ST_IN_BYPASS_BUF) else
                    s_axis_tkeep;
  w_byp_m_tvalid <= '1' when (r_in_state = ST_IN_BYPASS_BUF and r_in_cnt > 0) else
                    s_axis_tvalid when (r_in_state = ST_IN_BYPASS_PASS) else
                    '0';
  w_byp_m_tlast  <= '1' when (r_in_state = ST_IN_BYPASS_BUF and r_in_cnt <= 8 and r_in_eof = '1') else
                    s_axis_tlast when (r_in_state = ST_IN_BYPASS_PASS) else
                    '0';

  -- Upstream s_axis_tready (registered-state only except transparent bypass pass-through)
  p_s_tready_comb : process (all) is
  begin
    w_s_tready <= '0';
    case r_in_state is
      when ST_IN_IDLE =>
        if (r_eg_state = ST_EG_IDLE) then
          w_s_tready <= '1';
        end if;
      when ST_IN_COLLECT_HDR =>
        if (r_in_eof = '0' and r_in_cnt < 16) then
          w_s_tready <= '1';
        end if;
      when ST_IN_DROP =>
        w_s_tready <= '1';
      when ST_IN_BYPASS_PASS =>
        w_s_tready <= m_axis_tready;
      when ST_IN_COLLECT_SECTAG =>
        if (r_in_eof = '0' and r_in_cnt < r_frame_hdr_len) then
          w_s_tready <= '1';
        end if;
      when ST_IN_STREAM_GCM =>
        if (r_in_eof = '0' and r_in_cnt <= 24) then
          w_s_tready <= '1';
        end if;
      when ST_IN_SEND_ICV =>
        if (r_in_eof = '0' and r_in_cnt < 16) then
          w_s_tready <= '1';
        end if;
      when ST_IN_DRAIN_PAD =>
        w_s_tready <= '1';
      when others =>
        w_s_tready <= '0';
    end case;
  end process p_s_tready_comb;

  s_axis_tready <= w_s_tready;

  ------------------------------------------------------------------------------
  -- Ingress Sequential FSM & 32-Byte Lookahead Buffer
  ------------------------------------------------------------------------------
  p_ingress_fsm : process (aclk) is
    variable v_buf       : std_logic_vector(255 downto 0);
    variable v_cnt       : natural range 0 to 32;
    variable v_eof       : std_logic;
    variable v_in_n      : natural range 0 to 8;
    variable v_tci_an    : std_logic_vector(7 downto 0);
    variable v_sl        : std_logic_vector(5 downto 0);
    variable v_hdr_len   : natural range 20 to 28;
    variable v_pn        : std_logic_vector(31 downto 0);
    variable v_sci       : std_logic_vector(63 downto 0);
    variable v_lowest_pn : unsigned(31 downto 0);
    variable v_win       : unsigned(31 downto 0);
  begin
    if rising_edge(aclk) then
      if (w_rst = '1') then
        r_in_state         <= ST_IN_IDLE;
        r_in_buf           <= (others => '0');
        r_in_cnt           <= 0;
        r_in_eof           <= '0';
        r_frame_sc         <= '1';
        r_frame_e          <= '1';
        r_frame_an         <= (others => '0');
        r_frame_hdr_len    <= 28;
        r_hdr_rem          <= 0;
        r_use_sl           <= '0';
        r_non_icv_rem      <= 0;
        r_frame_pn         <= (others => '0');
        r_frame_sci        <= (others => '0');
        r_frame_replay_err <= '0';
        r_malformed_fail   <= '0';
        r_bypass_done      <= '0';
      else
        r_malformed_fail <= '0';
        r_bypass_done    <= '0';

        case r_in_state is
          when ST_IN_IDLE =>
            if (s_axis_tvalid = '1' and w_s_tready = '1') then
              v_in_n     := popcount8(s_axis_tkeep);
              r_in_buf   <= insert_bytes32((others => '0'), 0, s_axis_tdata, v_in_n);
              r_in_cnt   <= v_in_n;
              r_in_eof   <= s_axis_tlast;
              r_in_state <= ST_IN_COLLECT_HDR;
            end if;
          when ST_IN_COLLECT_HDR =>
            v_buf := r_in_buf;
            v_cnt := r_in_cnt;
            v_eof := r_in_eof;

            if (s_axis_tvalid = '1' and w_s_tready = '1') then
              v_in_n := popcount8(s_axis_tkeep);
              v_buf  := insert_bytes32(v_buf, v_cnt, s_axis_tdata, v_in_n);
              v_cnt  := v_cnt + v_in_n;
              v_eof  := s_axis_tlast;
            end if;

            r_in_buf <= v_buf;
            r_in_cnt <= v_cnt;
            r_in_eof <= v_eof;

            if (v_cnt >= 16 or v_eof = '1') then
              if (v_cnt >= 16 and
                  v_buf(103 downto 96) = C_MACSEC_ETH0 and
                  v_buf(111 downto 104) = C_MACSEC_ETH1) then
                -- MACsec EtherType 0x88E5 detected
                v_tci_an := v_buf(119 downto 112);
                v_sl     := v_buf(125 downto 120);
                if (v_tci_an(5) = '1') then
                  v_hdr_len := 28;
                else
                  v_hdr_len := 20;
                end if;
                r_frame_sc      <= v_tci_an(5);
                r_frame_e       <= v_tci_an(3);
                r_frame_an      <= v_tci_an(1 downto 0);
                r_frame_hdr_len <= v_hdr_len;
                r_hdr_rem       <= v_hdr_len;
                if (unsigned(v_sl) /= 0) then
                  r_use_sl      <= '1';
                  r_non_icv_rem <= v_hdr_len + to_integer(unsigned(v_sl));
                else
                  r_use_sl      <= '0';
                  r_non_icv_rem <= 0;
                end if;
                r_in_state <= ST_IN_COLLECT_SECTAG;
              else
                -- Non-MACsec frame: drop or bypass
                if (drop_unprotected_i = '1') then
                  if (v_eof = '1') then
                    r_in_cnt   <= 0;
                    r_in_eof   <= '0';
                    r_in_state <= ST_IN_IDLE;
                  else
                    r_in_state <= ST_IN_DROP;
                  end if;
                else
                  r_in_state <= ST_IN_BYPASS_BUF;
                end if;
              end if;
            end if;
          when ST_IN_DROP =>
            if (s_axis_tvalid = '1' and w_s_tready = '1' and s_axis_tlast = '1') then
              r_in_cnt   <= 0;
              r_in_eof   <= '0';
              r_in_state <= ST_IN_IDLE;
            end if;
          when ST_IN_BYPASS_BUF =>
            if (w_byp_m_tvalid = '1' and m_axis_tready = '1') then
              if (r_in_cnt > 8) then
                r_in_buf <= shift_right_bytes32(r_in_buf, 8);
                r_in_cnt <= r_in_cnt - 8;
              else
                r_in_buf <= (others => '0');
                r_in_cnt <= 0;
                if (r_in_eof = '1') then
                  r_in_eof      <= '0';
                  r_bypass_done <= '1';
                  r_in_state    <= ST_IN_IDLE;
                else
                  r_in_state <= ST_IN_BYPASS_PASS;
                end if;
              end if;
            end if;
          when ST_IN_BYPASS_PASS =>
            if (s_axis_tvalid = '1' and m_axis_tready = '1' and s_axis_tlast = '1') then
              r_in_eof      <= '0';
              r_bypass_done <= '1';
              r_in_state    <= ST_IN_IDLE;
            end if;
          when ST_IN_COLLECT_SECTAG =>
            v_buf := r_in_buf;
            v_cnt := r_in_cnt;
            v_eof := r_in_eof;

            if (s_axis_tvalid = '1' and w_s_tready = '1') then
              v_in_n := popcount8(s_axis_tkeep);
              v_buf  := insert_bytes32(v_buf, v_cnt, s_axis_tdata, v_in_n);
              v_cnt  := v_cnt + v_in_n;
              v_eof  := s_axis_tlast;
            end if;

            r_in_buf <= v_buf;
            r_in_cnt <= v_cnt;
            r_in_eof <= v_eof;

            if (v_cnt >= r_frame_hdr_len or v_eof = '1') then
              if (v_eof = '1' and v_cnt < r_frame_hdr_len + 16) then
                -- Truncated/malformed MACsec frame (shorter than header + 16B ICV)
                r_malformed_fail <= '1';
                r_in_cnt         <= 0;
                r_in_eof         <= '0';
                r_in_state       <= ST_IN_IDLE;
              else
                -- Extract big-endian PN (bytes 16..19)
                v_pn := v_buf(135 downto 128) & v_buf(143 downto 136) &
                        v_buf(151 downto 144) & v_buf(159 downto 152);
                -- Extract big-endian SCI (bytes 20..27 if SC='1', else implicit sci_i)
                if (r_frame_sc = '1') then
                  v_sci := v_buf(167 downto 160) & v_buf(175 downto 168) &
                           v_buf(183 downto 176) & v_buf(191 downto 184) &
                           v_buf(199 downto 192) & v_buf(207 downto 200) &
                           v_buf(215 downto 208) & v_buf(223 downto 216);
                else
                  v_sci := sci_i;
                end if;

                -- Anti-replay sliding window check
                v_win := unsigned(replay_window_i);
                if (v_win >= r_next_pn) then
                  v_lowest_pn := to_unsigned(1, 32);
                elsif (r_next_pn - v_win < to_unsigned(1, 32)) then
                  v_lowest_pn := to_unsigned(1, 32);
                else
                  v_lowest_pn := r_next_pn - v_win;
                end if;

                if (replay_protect_en_i = '1' and
                    (unsigned(v_pn) = 0 or unsigned(v_pn) < v_lowest_pn)) then
                  r_frame_replay_err <= '1';
                else
                  r_frame_replay_err <= '0';
                end if;

                r_frame_pn  <= v_pn;
                r_frame_sci <= v_sci;
                r_in_state  <= ST_IN_SEND_IV;
              end if;
            end if;
          when ST_IN_SEND_IV =>
            if (gcm_iv_tready = '1') then
              r_in_state <= ST_IN_STREAM_GCM;
            end if;
          when ST_IN_STREAM_GCM =>
            v_buf := r_in_buf;
            v_cnt := r_in_cnt;
            v_eof := r_in_eof;

            -- Step 1: Shift out emitted bytes to aes_gcm
            if (w_gcm_emit_valid = '1' and gcm_s_tready = '1') then
              v_buf := shift_right_bytes32(v_buf, w_gcm_emit_n);
              v_cnt := v_cnt - w_gcm_emit_n;
              if (r_frame_e = '1' and r_hdr_rem > 0) then
                r_hdr_rem <= r_hdr_rem - w_gcm_emit_n;
              end if;
              if (r_use_sl = '1') then
                r_non_icv_rem <= r_non_icv_rem - w_gcm_emit_n;
              end if;
              if (w_gcm_emit_last = '1') then
                r_in_state <= ST_IN_SEND_ICV;
              end if;
            end if;

            -- Step 2: Absorb incoming s_axis beat if ready
            if (s_axis_tvalid = '1' and w_s_tready = '1') then
              v_in_n := popcount8(s_axis_tkeep);
              v_buf  := insert_bytes32(v_buf, v_cnt, s_axis_tdata, v_in_n);
              v_cnt  := v_cnt + v_in_n;
              v_eof  := s_axis_tlast;
            end if;

            r_in_buf <= v_buf;
            r_in_cnt <= v_cnt;
            r_in_eof <= v_eof;
          when ST_IN_SEND_ICV =>
            v_buf := r_in_buf;
            v_cnt := r_in_cnt;
            v_eof := r_in_eof;

            if (s_axis_tvalid = '1' and w_s_tready = '1') then
              v_in_n := popcount8(s_axis_tkeep);
              v_buf  := insert_bytes32(v_buf, v_cnt, s_axis_tdata, v_in_n);
              v_cnt  := v_cnt + v_in_n;
              v_eof  := s_axis_tlast;
            end if;

            r_in_buf <= v_buf;
            r_in_cnt <= v_cnt;
            r_in_eof <= v_eof;

            if (gcm_exp_tag_tvalid = '1' and gcm_exp_tag_tready = '1') then
              if (v_eof = '0') then
                r_in_state <= ST_IN_DRAIN_PAD;
              else
                r_in_state <= ST_IN_WAIT_EGRESS;
              end if;
            end if;
          when ST_IN_DRAIN_PAD =>
            if (s_axis_tvalid = '1' and w_s_tready = '1' and s_axis_tlast = '1') then
              r_in_eof   <= '1';
              r_in_state <= ST_IN_WAIT_EGRESS;
            end if;
          when ST_IN_WAIT_EGRESS =>
            if (w_eg_done = '1') then
              r_in_buf   <= (others => '0');
              r_in_cnt   <= 0;
              r_in_eof   <= '0';
              r_in_state <= ST_IN_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process p_ingress_fsm;

  ------------------------------------------------------------------------------
  -- Egress SecTAG Stripper, 24-Byte Packer & Auth/Replay Gate
  ------------------------------------------------------------------------------
  gcm_m_tready   <= '1' when (r_eg_state = ST_EG_STREAM and r_out_cnt <= 16) else
                    '0';
  gcm_tag_tready <= '1' when ((r_eg_state = ST_EG_STREAM or r_eg_state = ST_EG_FLUSH) and
                               r_eg_tag_valid = '0') else
                    '0';

  p_egress_comb : process (all) is
    variable v_bad : std_logic;
  begin
    w_eg_m_tdata  <= r_out_buf(63 downto 0);
    w_eg_m_tkeep  <= x"ff";
    w_eg_m_tvalid <= '0';
    w_eg_m_tlast  <= '0';
    w_eg_m_tuser  <= "0";

    if (r_eg_state = ST_EG_STREAM) then
      -- Only emit full 8B non-final beats while strictly > 8 bytes buffered
      if (r_out_cnt > 8) then
        w_eg_m_tvalid <= '1';
        w_eg_m_tkeep  <= x"ff";
        w_eg_m_tlast  <= '0';
      end if;
    elsif (r_eg_state = ST_EG_FLUSH) then
      if (r_out_cnt > 8) then
        w_eg_m_tvalid <= '1';
        w_eg_m_tkeep  <= x"ff";
        w_eg_m_tlast  <= '0';
      elsif (r_out_cnt > 0 and r_eg_tag_valid = '1') then
        v_bad         := (not r_eg_tag_match) or r_frame_replay_err;
        w_eg_m_tvalid <= '1';
        w_eg_m_tkeep  <= make_keep8(r_out_cnt);
        w_eg_m_tlast  <= '1';
        w_eg_m_tuser  <= (0 => v_bad);
      end if;
    end if;
  end process p_egress_comb;

  w_eg_done <= '1' when (r_eg_state = ST_EG_FLUSH and r_out_cnt <= 8 and
                          r_eg_tag_valid = '1' and m_axis_tready = '1') else
               '0';

  -- Output AXI4-Stream mux between non-MACsec bypass and MACsec egress packer
  m_axis_tdata  <= w_byp_m_tdata when (w_bypass_active = '1') else
                   w_eg_m_tdata;
  m_axis_tkeep  <= w_byp_m_tkeep when (w_bypass_active = '1') else
                   w_eg_m_tkeep;
  m_axis_tvalid <= w_byp_m_tvalid when (w_bypass_active = '1') else
                   w_eg_m_tvalid;
  m_axis_tlast  <= w_byp_m_tlast when (w_bypass_active = '1') else
                   w_eg_m_tlast;
  m_axis_tuser  <= "0" when (w_bypass_active = '1') else
                   w_eg_m_tuser;

  p_egress_fsm : process (aclk) is
    variable v_obuf    : std_logic_vector(191 downto 0);
    variable v_ocnt    : natural range 0 to 24;
    variable v_m_n     : natural range 0 to 8;
    variable v_pos     : unsigned(15 downto 0);
    variable v_hdr_u16 : unsigned(15 downto 0);
  begin
    if rising_edge(aclk) then
      if (w_rst = '1') then
        r_eg_state     <= ST_EG_IDLE;
        r_out_buf      <= (others => '0');
        r_out_cnt      <= 0;
        r_eg_byte_pos  <= (others => '0');
        r_eg_tag_valid <= '0';
        r_eg_tag_match <= '0';
        r_icv_ok       <= '0';
        r_icv_fail     <= '0';
        r_replay_err   <= '0';
        r_out_pn       <= (others => '0');
        r_out_an       <= (others => '0');
        r_out_sci      <= (others => '0');
        r_next_pn      <= to_unsigned(1, 32);
      else
        r_icv_ok     <= '0';
        r_icv_fail   <= '0';
        r_replay_err <= '0';

        if (lowest_pn_load_i = '1') then
          r_next_pn <= unsigned(lowest_pn_init_i);
        end if;

        case r_eg_state is
          when ST_EG_IDLE =>
            if (w_eg_start = '1') then
              r_out_buf      <= (others => '0');
              r_out_cnt      <= 0;
              r_eg_byte_pos  <= (others => '0');
              r_eg_tag_valid <= '0';
              r_eg_tag_match <= '0';
              r_eg_state     <= ST_EG_STREAM;
            end if;
          when ST_EG_STREAM =>
            v_obuf := r_out_buf;
            v_ocnt := r_out_cnt;

            if (gcm_tag_tvalid = '1' and gcm_tag_tready = '1') then
              r_eg_tag_valid <= '1';
              r_eg_tag_match <= gcm_tag_tuser(0);
            end if;

            -- Step 1: Shift out emitted 8-byte beat if handshaked
            if (w_eg_m_tvalid = '1' and m_axis_tready = '1') then
              v_obuf := shift_right_8bytes24(v_obuf);
              v_ocnt := v_ocnt - 8;
            end if;

            -- Step 2: Strip SecTAG bytes (12..hdr_len-1) and append kept bytes
            if (gcm_m_tvalid = '1' and gcm_m_tready = '1') then
              v_m_n     := popcount8(gcm_m_tkeep);
              v_pos     := r_eg_byte_pos;
              v_hdr_u16 := to_unsigned(r_frame_hdr_len, 16);
              for b in 0 to 7 loop
                if (b < v_m_n) then
                  if (v_pos < to_unsigned(12, 16) or v_pos >= v_hdr_u16) then
                    if (v_ocnt < 24) then
                      v_obuf(8 * v_ocnt + 7 downto 8 * v_ocnt) := gcm_m_tdata(8 * b + 7 downto 8 * b);
                      v_ocnt                                   := v_ocnt + 1;
                    end if;
                  end if;
                  v_pos := v_pos + 1;
                end if;
              end loop;
              r_eg_byte_pos <= v_pos;
              if (gcm_m_tlast = '1') then
                r_eg_state <= ST_EG_FLUSH;
              end if;
            end if;

            r_out_buf <= v_obuf;
            r_out_cnt <= v_ocnt;
          when ST_EG_FLUSH =>
            if (gcm_tag_tvalid = '1' and gcm_tag_tready = '1') then
              r_eg_tag_valid <= '1';
              r_eg_tag_match <= gcm_tag_tuser(0);
            end if;

            if (w_eg_m_tvalid = '1' and m_axis_tready = '1') then
              if (r_out_cnt > 8) then
                r_out_buf <= shift_right_8bytes24(r_out_buf);
                r_out_cnt <= r_out_cnt - 8;
              else
                -- Final beat handshaked: publish metadata, status pulse, update anti-replay
                r_out_buf <= (others => '0');
                r_out_cnt <= 0;
                r_out_pn  <= r_frame_pn;
                r_out_an  <= r_frame_an;
                r_out_sci <= r_frame_sci;
                if (r_eg_tag_match = '0') then
                  r_icv_fail <= '1';
                elsif (r_frame_replay_err = '1') then
                  r_replay_err <= '1';
                else
                  r_icv_ok <= '1';
                  if (unsigned(r_frame_pn) >= r_next_pn) then
                    if (unsigned(r_frame_pn) = x"ffffffff") then
                      r_next_pn <= x"ffffffff";
                    else
                      r_next_pn <= unsigned(r_frame_pn) + 1;
                    end if;
                  end if;
                end if;
                r_eg_state <= ST_EG_IDLE;
              end if;
            end if;
        end case;
      end if;
    end if;
  end process p_egress_fsm;

end architecture rtl;
