--! @file aes_gcm_macsec_tx.vhd
--! @brief IEEE 802.1AE MACsec 10GbE TX framer wrapping work.aes_gcm(rtl).
--! @details Performs 64-bit little-endian AXI4-Stream egress MACsec framing:
--!          EAPOL (0x888E) bypass, SecTAG insertion (8-byte or 16-byte with SCI),
--!          confidentiality (E=1) and integrity-only (E=0) modes, byte-stream
--!          re-packing across mid-frame 4-byte AAD boundaries, and 16-byte ICV
--!          appending with full AXI4-Stream backpressure support.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity aes_gcm_macsec_tx is
  generic (
    G_PIPELINED      : boolean  := true;  --!< Enable pipelined AES-GCM datapath
    G_GHASH_RADIX    : positive := 128;   --!< GHASH multiplier radix
    G_ENABLE_AES192  : boolean  := false; --!< Enable AES-192 key size support
    G_COMPACT_SBOX   : boolean  := false; --!< Use compact composite-field S-Box
    G_ENABLE_ZEROIZE : boolean  := false  --!< Enable 1-cycle synchronous zeroization
  );
  port (
    aclk             : in    std_logic;                      --!< System clock
    aresetn          : in    std_logic;                      --!< Active-low synchronous reset
    zeroize_i        : in    std_logic;                      --!< Synchronous zeroize pulse
    key_i            : in    std_logic_vector(255 downto 0); --!< AES key input (MSB-aligned)
    key_size_i       : in    std_logic_vector(1 downto 0);   --!< Key size selector
    key_valid_i      : in    std_logic;                      --!< Key load valid
    key_ready_o      : out   std_logic;                      --!< Key load ready
    key_expanded_o   : out   std_logic;                      --!< Key schedule expanded status
    key_error_o      : out   std_logic;                      --!< Key configuration error status
    sci_i            : in    std_logic_vector(63 downto 0);  --!< Secure Channel Identifier (BE)
    pn_init_i        : in    std_logic_vector(31 downto 0);  --!< Initial Packet Number load value
    pn_load_i        : in    std_logic;                      --!< Load pn_init_i and clear exhaustion
    pn_curr_o        : out   std_logic_vector(31 downto 0);  --!< Next Packet Number to be used
    pn_exhausted_o   : out   std_logic;                      --!< PN counter reached 0xFFFFFFFF
    an_i             : in    std_logic_vector(1 downto 0);   --!< Association Number (AN)
    tci_sc_i         : in    std_logic;                      --!< TCI.SC: include 8-byte SCI in SecTAG
    tci_e_i          : in    std_logic;                      --!< TCI.E/C: 1=confidentiality, 0=integrity-only
    tci_es_i         : in    std_logic;                      --!< TCI.ES: End Station bit
    tci_scb_i        : in    std_logic;                      --!< TCI.SCB: Single Copy Broadcast bit
    bypass_eapol_i   : in    std_logic;                      --!< Bypass EtherType 0x888E frames unencrypted
    short_len_i      : in    std_logic_vector(5 downto 0);   --!< SecTAG Short Length (SL) field
    s_axis_tdata     : in    std_logic_vector(63 downto 0);  --!< Ingress plaintext Ethernet data (LE)
    s_axis_tkeep     : in    std_logic_vector(7 downto 0);   --!< Ingress byte enables
    s_axis_tvalid    : in    std_logic;                      --!< Ingress valid
    s_axis_tready    : out   std_logic;                      --!< Ingress ready
    s_axis_tlast     : in    std_logic;                      --!< Ingress end-of-frame
    m_axis_tdata     : out   std_logic_vector(63 downto 0);  --!< Egress MACsec/bypass frame data (LE)
    m_axis_tkeep     : out   std_logic_vector(7 downto 0);   --!< Egress byte enables
    m_axis_tvalid    : out   std_logic;                      --!< Egress valid
    m_axis_tready    : in    std_logic;                      --!< Egress ready
    m_axis_tlast     : out   std_logic;                      --!< Egress end-of-frame
    m_axis_tuser     : out   std_logic_vector(0 downto 0);   --!< Egress status: "1"=MACsec, "0"=bypass
    tx_pkt_done_o    : out   std_logic;                      --!< 1-cycle pulse on MACsec frame egress done
    tx_bypass_done_o : out   std_logic                       --!< 1-cycle pulse on bypass frame egress done
  );
end entity aes_gcm_macsec_tx;

architecture rtl of aes_gcm_macsec_tx is

  constant C_EAPOL_ET_HI  : std_logic_vector(7 downto 0)  := x"88";
  constant C_EAPOL_ET_LO  : std_logic_vector(7 downto 0)  := x"8e";
  constant C_MACSEC_ET_HI : std_logic_vector(7 downto 0)  := x"88";
  constant C_MACSEC_ET_LO : std_logic_vector(7 downto 0)  := x"e5";
  constant C_PN_INIT_RST  : std_logic_vector(31 downto 0) := x"00000001";
  constant C_PN_MAX       : std_logic_vector(31 downto 0) := x"ffffffff";

  type t_in_state is (
    ST_IN_IDLE,
    ST_IN_BEAT1,
    ST_IN_BYPASS_B0,
    ST_IN_BYPASS_B1,
    ST_IN_BYPASS_STREAM,
    ST_IN_SEND_IV,
    ST_IN_AAD0,
    ST_IN_AAD1,
    ST_IN_AAD2,
    ST_IN_AAD3,
    ST_IN_PAY_STREAM,
    ST_IN_PAY_FLUSH,
    ST_IN_AAD_STREAM
  );

  type t_eg_state is (
    ST_EG_IDLE,
    ST_EG_STREAM,
    ST_EG_WAIT_TAG,
    ST_EG_ICV_LO,
    ST_EG_ICV_HI,
    ST_EG_FLUSH
  );

  --! Count active byte-enable bits in an 8-bit tkeep vector.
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

  --! Convert byte count (0..8) to contiguous LSB-first 8-bit tkeep mask.
  function cnt_to_tkeep (
    cnt : natural range 0 to 8
  ) return std_logic_vector is
  begin
    case cnt is
      when 0 =>
        return x"00";
      when 1 =>
        return x"01";
      when 2 =>
        return x"03";
      when 3 =>
        return x"07";
      when 4 =>
        return x"0f";
      when 5 =>
        return x"1f";
      when 6 =>
        return x"3f";
      when 7 =>
        return x"7f";
      when 8 =>
        return x"ff";
    end case;
  end function cnt_to_tkeep;

  --! Zero out inactive byte lanes in a 32-bit word.
  function mask_data32 (
    data : std_logic_vector(31 downto 0);
    keep : std_logic_vector(3 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(31 downto 0);
  begin
    v_res := (others => '0');
    for i in 0 to 3 loop
      if (keep(i) = '1') then
        v_res(8 * i + 7 downto 8 * i) := data(8 * i + 7 downto 8 * i);
      end if;
    end loop;
    return v_res;
  end function mask_data32;

  --! Zero out inactive byte lanes in a 64-bit word.
  function mask_data64 (
    data : std_logic_vector(63 downto 0);
    keep : std_logic_vector(7 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(63 downto 0);
  begin
    v_res := (others => '0');
    for i in 0 to 7 loop
      if (keep(i) = '1') then
        v_res(8 * i + 7 downto 8 * i) := data(8 * i + 7 downto 8 * i);
      end if;
    end loop;
    return v_res;
  end function mask_data64;

  --! Byte-swap a 128-bit big-endian tag into little-endian AXI4-Stream wire order.
  function byte_swap_128 (
    vec : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(127 downto 0);
  begin
    for i in 0 to 15 loop
      v_res(8 * i + 7 downto 8 * i) := vec(127 - 8 * i downto 120 - 8 * i);
    end loop;
    return v_res;
  end function byte_swap_128;

  --! Insert up to 8 bytes into 16-byte shift buffer at byte offset 0..8.
  function pack_insert_64 (
    buf    : std_logic_vector(127 downto 0);
    data   : std_logic_vector(63 downto 0);
    offset : natural range 0 to 8
  ) return std_logic_vector is
    variable v_res : std_logic_vector(127 downto 0);
  begin
    v_res := buf;
    case offset is
      when 0 =>
        v_res(63 downto 0) := data;
      when 1 =>
        v_res(71 downto 8) := data;
      when 2 =>
        v_res(79 downto 16) := data;
      when 3 =>
        v_res(87 downto 24) := data;
      when 4 =>
        v_res(95 downto 32) := data;
      when 5 =>
        v_res(103 downto 40) := data;
      when 6 =>
        v_res(111 downto 48) := data;
      when 7 =>
        v_res(119 downto 56) := data;
      when 8 =>
        v_res(127 downto 64) := data;
    end case;
    return v_res;
  end function pack_insert_64;

  -- Ingress FSM and per-frame snapshot registers
  signal r_in_state   : t_in_state                    := ST_IN_IDLE;
  signal r_beat0      : std_logic_vector(63 downto 0) := (others => '0');
  signal r_beat0_keep : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_beat0_last : std_logic                     := '0';
  signal r_beat1      : std_logic_vector(63 downto 0) := (others => '0');
  signal r_beat1_keep : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_beat1_last : std_logic                     := '0';
  signal r_sa_hi      : std_logic_vector(31 downto 0) := (others => '0');
  signal r_rem_data   : std_logic_vector(31 downto 0) := (others => '0');
  signal r_rem_keep   : std_logic_vector(3 downto 0)  := (others => '0');
  signal r_rem_last   : std_logic                     := '0';

  -- Per-frame SA snapshot and PN counter registers
  signal r_sci          : std_logic_vector(63 downto 0) := (others => '0');
  signal r_pn           : std_logic_vector(31 downto 0) := (others => '0');
  signal r_tci_an       : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_sl           : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_sc           : std_logic                     := '0';
  signal r_e            : std_logic                     := '0';
  signal r_pn_next      : std_logic_vector(31 downto 0) := C_PN_INIT_RST;
  signal r_pn_exhausted : std_logic                     := '0';

  -- Egress packer and ICV registers
  signal r_eg_state : t_eg_state                     := ST_EG_IDLE;
  signal r_pack_buf : std_logic_vector(127 downto 0) := (others => '0');
  signal r_pack_cnt : natural range 0 to 16          := 0;
  signal r_icv_le   : std_logic_vector(127 downto 0) := (others => '0');

  -- Registered 2-stage output skid buffer (zero combinational m_axis_tready path)
  signal r_out_valid  : std_logic                     := '0';
  signal r_out_data   : std_logic_vector(63 downto 0) := (others => '0');
  signal r_out_keep   : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_out_last   : std_logic                     := '0';
  signal r_out_user   : std_logic_vector(0 downto 0)  := (others => '0');
  signal r_skid_valid : std_logic                     := '0';
  signal r_skid_data  : std_logic_vector(63 downto 0) := (others => '0');
  signal r_skid_keep  : std_logic_vector(7 downto 0)  := (others => '0');
  signal r_skid_last  : std_logic                     := '0';
  signal r_skid_user  : std_logic_vector(0 downto 0)  := (others => '0');

  -- Status pulses
  signal r_tx_pkt_done    : std_logic := '0';
  signal r_tx_bypass_done : std_logic := '0';

  -- Wire-order helpers for SecTAG fields
  signal w_pn_le     : std_logic_vector(31 downto 0);
  signal w_sci_lo_le : std_logic_vector(31 downto 0);
  signal w_sci_hi_le : std_logic_vector(31 downto 0);

  -- Internal handshake wires
  signal w_eg_idle       : std_logic;
  signal w_out_ready     : std_logic;
  signal w_s_axis_tready : std_logic;

  -- AES-GCM core AXI4-Stream wires
  signal w_aes_iv_tdata   : std_logic_vector(95 downto 0);
  signal w_aes_iv_tvalid  : std_logic;
  signal w_aes_iv_tready  : std_logic;
  signal w_aes_s_tdata    : std_logic_vector(63 downto 0);
  signal w_aes_s_tkeep    : std_logic_vector(7 downto 0);
  signal w_aes_s_tvalid   : std_logic;
  signal w_aes_s_tready   : std_logic;
  signal w_aes_s_tlast    : std_logic;
  signal w_aes_s_tuser    : std_logic_vector(0 downto 0);
  signal w_aes_m_tdata    : std_logic_vector(63 downto 0);
  signal w_aes_m_tkeep    : std_logic_vector(7 downto 0);
  signal w_aes_m_tvalid   : std_logic;
  signal w_aes_m_tready   : std_logic;
  signal w_aes_m_tlast    : std_logic;
  signal w_aes_tag_tdata  : std_logic_vector(127 downto 0);
  signal w_aes_tag_tvalid : std_logic;
  signal w_aes_tag_tready : std_logic;

begin

  -- Wire-order byte swaps for big-endian PN and SCI fields
  w_pn_le     <= r_pn(7 downto 0) & r_pn(15 downto 8) &
                 r_pn(23 downto 16) & r_pn(31 downto 24);
  w_sci_lo_le <= r_sci(39 downto 32) & r_sci(47 downto 40) &
                 r_sci(55 downto 48) & r_sci(63 downto 56);
  w_sci_hi_le <= r_sci(7 downto 0) & r_sci(15 downto 8) &
                 r_sci(23 downto 16) & r_sci(31 downto 24);

  -- Registered status flags for clean timing and zero combinational loops
  w_eg_idle   <= '1' when (r_eg_state = ST_EG_IDLE and
                            r_out_valid = '0' and
                            r_skid_valid = '0') else
                 '0';
  w_out_ready <= not r_skid_valid;

  -- Output port assignments
  s_axis_tready    <= w_s_axis_tready;
  m_axis_tdata     <= r_out_data;
  m_axis_tkeep     <= r_out_keep;
  m_axis_tvalid    <= r_out_valid;
  m_axis_tlast     <= r_out_last;
  m_axis_tuser     <= r_out_user;
  pn_curr_o        <= r_pn_next;
  pn_exhausted_o   <= r_pn_exhausted;
  tx_pkt_done_o    <= r_tx_pkt_done;
  tx_bypass_done_o <= r_tx_bypass_done;

  --! AES-GCM core instance (64-bit LE AXI4-Stream, encrypt mode).
  u_aes_gcm : entity work.aes_gcm(rtl)
    generic map (
      G_ENABLE_AES192    => G_ENABLE_AES192,
      G_PIPELINED        => G_PIPELINED,
      G_AXIS_DATA_W      => 64,
      G_AXIS_BIG_ENDIAN  => false,
      G_GHASH_RADIX      => G_GHASH_RADIX,
      G_VERIFY_TAG       => false,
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
      s_axis_iv_tdata       => w_aes_iv_tdata,
      s_axis_iv_tuser       => "0",
      s_axis_iv_tvalid      => w_aes_iv_tvalid,
      s_axis_iv_tready      => w_aes_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => (others => '0'),
      s_axis_arb_iv_tready  => open,
      s_axis_exp_tag_tdata  => (others => '0'),
      s_axis_exp_tag_tvalid => '0',
      s_axis_exp_tag_tready => open,
      s_axis_tdata          => w_aes_s_tdata,
      s_axis_tkeep          => w_aes_s_tkeep,
      s_axis_tvalid         => w_aes_s_tvalid,
      s_axis_tready         => w_aes_s_tready,
      s_axis_tlast          => w_aes_s_tlast,
      s_axis_tuser          => w_aes_s_tuser,
      s_axis_tid            => (others => '0'),
      s_axis_tdest          => (others => '0'),
      m_axis_tdata          => w_aes_m_tdata,
      m_axis_tkeep          => w_aes_m_tkeep,
      m_axis_tvalid         => w_aes_m_tvalid,
      m_axis_tready         => w_aes_m_tready,
      m_axis_tlast          => w_aes_m_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tag_tdata      => w_aes_tag_tdata,
      m_axis_tag_tvalid     => w_aes_tag_tvalid,
      m_axis_tag_tready     => w_aes_tag_tready,
      m_axis_tag_tlast      => open,
      m_axis_tag_tuser      => open,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open
    );

  --! Combinational AXI4-Stream handshake and SecTAG datapath muxing.
  p_comb : process (all) is
  begin
    -- Default assignments (prevent latches)
    w_s_axis_tready  <= '0';
    w_aes_iv_tvalid  <= '0';
    w_aes_iv_tdata   <= r_sci & r_pn;
    w_aes_s_tvalid   <= '0';
    w_aes_s_tdata    <= (others => '0');
    w_aes_s_tkeep    <= (others => '0');
    w_aes_s_tlast    <= '0';
    w_aes_s_tuser    <= "0";
    w_aes_m_tready   <= '0';
    w_aes_tag_tready <= '0';

    case r_in_state is
      when ST_IN_IDLE =>
        w_s_axis_tready <= w_eg_idle;

      when ST_IN_BEAT1 =>
        w_s_axis_tready <= '1';

      when ST_IN_BYPASS_B0 | ST_IN_BYPASS_B1 =>
        w_s_axis_tready <= '0';

      when ST_IN_BYPASS_STREAM =>
        w_s_axis_tready <= w_out_ready;

      when ST_IN_SEND_IV =>
        w_aes_iv_tvalid <= '1';

      when ST_IN_AAD0 =>
        w_aes_s_tvalid <= '1';
        w_aes_s_tdata  <= r_beat0;
        w_aes_s_tkeep  <= x"ff";
        w_aes_s_tlast  <= '0';
        w_aes_s_tuser  <= "1";

      when ST_IN_AAD1 =>
        w_aes_s_tvalid <= '1';
        w_aes_s_tdata  <= r_sl & r_tci_an & C_MACSEC_ET_LO & C_MACSEC_ET_HI & r_sa_hi;
        w_aes_s_tkeep  <= x"ff";
        w_aes_s_tlast  <= '0';
        w_aes_s_tuser  <= "1";

      when ST_IN_AAD2 =>
        w_aes_s_tvalid <= '1';
        w_aes_s_tuser  <= "1";
        if (r_sc = '1') then
          w_aes_s_tdata <= w_sci_lo_le & w_pn_le;
          w_aes_s_tkeep <= x"ff";
          w_aes_s_tlast <= '0';
        elsif (r_e = '1') then
          w_aes_s_tdata <= x"00000000" & w_pn_le;
          w_aes_s_tkeep <= x"0f";
          if (r_rem_last = '1' and r_rem_keep = "0000") then
            w_aes_s_tlast <= '1';
          end if;
        else
          w_aes_s_tdata <= mask_data32(r_rem_data, r_rem_keep) & w_pn_le;
          w_aes_s_tkeep <= r_rem_keep & x"f";
          w_aes_s_tlast <= r_rem_last;
        end if;

      when ST_IN_AAD3 =>
        w_aes_s_tvalid <= '1';
        w_aes_s_tuser  <= "1";
        if (r_e = '1') then
          w_aes_s_tdata <= x"00000000" & w_sci_hi_le;
          w_aes_s_tkeep <= x"0f";
          if (r_rem_last = '1' and r_rem_keep = "0000") then
            w_aes_s_tlast <= '1';
          end if;
        else
          w_aes_s_tdata <= mask_data32(r_rem_data, r_rem_keep) & w_sci_hi_le;
          w_aes_s_tkeep <= r_rem_keep & x"f";
          w_aes_s_tlast <= r_rem_last;
        end if;

      when ST_IN_PAY_STREAM =>
        w_s_axis_tready <= w_aes_s_tready;
        w_aes_s_tvalid  <= s_axis_tvalid;
        w_aes_s_tdata   <= mask_data32(s_axis_tdata(31 downto 0), s_axis_tkeep(3 downto 0)) &
                           r_rem_data;
        w_aes_s_tkeep   <= s_axis_tkeep(3 downto 0) & r_rem_keep;
        w_aes_s_tuser   <= "0";
        if (s_axis_tlast = '1' and s_axis_tkeep(7 downto 4) = "0000") then
          w_aes_s_tlast <= '1';
        end if;

      when ST_IN_PAY_FLUSH =>
        w_aes_s_tvalid <= '1';
        w_aes_s_tdata  <= x"00000000" & mask_data32(r_rem_data, r_rem_keep);
        w_aes_s_tkeep  <= "0000" & r_rem_keep;
        w_aes_s_tlast  <= '1';
        w_aes_s_tuser  <= "0";

      when ST_IN_AAD_STREAM =>
        w_s_axis_tready <= w_aes_s_tready;
        w_aes_s_tvalid  <= s_axis_tvalid;
        w_aes_s_tdata   <= mask_data64(s_axis_tdata, s_axis_tkeep);
        w_aes_s_tkeep   <= s_axis_tkeep;
        w_aes_s_tlast   <= s_axis_tlast;
        w_aes_s_tuser   <= "1";
    end case;

    case r_eg_state is
      when ST_EG_STREAM =>
        if (r_pack_cnt <= 8 or w_out_ready = '1') then
          w_aes_m_tready <= '1';
        end if;

      when ST_EG_WAIT_TAG =>
        w_aes_tag_tready <= '1';

      when others =>
        null;
    end case;
  end process p_comb;

  --! Synchronous ingress FSM, PN counter, egress byte packer, ICV appender, and skid buffer.
  p_seq : process (aclk) is
    variable v_push_valid : std_logic;
    variable v_push_data  : std_logic_vector(63 downto 0);
    variable v_push_keep  : std_logic_vector(7 downto 0);
    variable v_push_last  : std_logic;
    variable v_push_user  : std_logic_vector(0 downto 0);
    variable v_buf        : std_logic_vector(127 downto 0);
    variable v_cnt        : natural range 0 to 16;
    variable v_k          : natural range 0 to 8;
    variable v_final_keep : std_logic_vector(7 downto 0);
    variable v_is_eapol   : boolean;
  begin
    if (rising_edge(aclk)) then
      if (aresetn = '0' or (G_ENABLE_ZEROIZE and (zeroize_i = '1'))) then
        r_in_state       <= ST_IN_IDLE;
        r_beat0          <= (others => '0');
        r_beat0_keep     <= (others => '0');
        r_beat0_last     <= '0';
        r_beat1          <= (others => '0');
        r_beat1_keep     <= (others => '0');
        r_beat1_last     <= '0';
        r_sa_hi          <= (others => '0');
        r_rem_data       <= (others => '0');
        r_rem_keep       <= (others => '0');
        r_rem_last       <= '0';
        r_sci            <= (others => '0');
        r_pn             <= (others => '0');
        r_tci_an         <= (others => '0');
        r_sl             <= (others => '0');
        r_sc             <= '0';
        r_e              <= '0';
        r_pn_next        <= C_PN_INIT_RST;
        r_pn_exhausted   <= '0';
        r_eg_state       <= ST_EG_IDLE;
        r_pack_buf       <= (others => '0');
        r_pack_cnt       <= 0;
        r_icv_le         <= (others => '0');
        r_out_valid      <= '0';
        r_out_data       <= (others => '0');
        r_out_keep       <= (others => '0');
        r_out_last       <= '0';
        r_out_user       <= (others => '0');
        r_skid_valid     <= '0';
        r_skid_data      <= (others => '0');
        r_skid_keep      <= (others => '0');
        r_skid_last      <= '0';
        r_skid_user      <= (others => '0');
        r_tx_pkt_done    <= '0';
        r_tx_bypass_done <= '0';
      else
        v_push_valid     := '0';
        v_push_data      := (others => '0');
        v_push_keep      := (others => '0');
        v_push_last      := '0';
        v_push_user      := (others => '0');
        v_buf            := r_pack_buf;
        v_cnt            := r_pack_cnt;
        r_tx_pkt_done    <= '0';
        r_tx_bypass_done <= '0';

        -- ---------------------------------------------------------------------
        -- 1. Ingress FSM: Beat 0/1 capture, EAPOL check, and SecTAG insertion
        -- ---------------------------------------------------------------------
        case r_in_state is
          when ST_IN_IDLE =>
            if (s_axis_tvalid = '1' and w_s_axis_tready = '1') then
              r_beat0      <= s_axis_tdata;
              r_beat0_keep <= s_axis_tkeep;
              r_beat0_last <= s_axis_tlast;
              if (s_axis_tlast = '1') then
                r_in_state <= ST_IN_BYPASS_B0;
              else
                r_in_state <= ST_IN_BEAT1;
              end if;
            end if;

          when ST_IN_BEAT1 =>
            if (s_axis_tvalid = '1') then
              v_is_eapol := (bypass_eapol_i = '1') and
                            (s_axis_tkeep(5 downto 4) = "11") and
                            (s_axis_tdata(39 downto 32) = C_EAPOL_ET_HI) and
                            (s_axis_tdata(47 downto 40) = C_EAPOL_ET_LO);
              if (v_is_eapol) then
                r_beat1      <= s_axis_tdata;
                r_beat1_keep <= s_axis_tkeep;
                r_beat1_last <= s_axis_tlast;
                r_in_state   <= ST_IN_BYPASS_B0;
              else
                -- Latch per-frame SA snapshot
                r_sci    <= sci_i;
                r_pn     <= r_pn_next;
                r_tci_an <= '0' & tci_es_i & tci_sc_i & tci_scb_i &
                            tci_e_i & tci_e_i & an_i;
                r_sl     <= "00" & short_len_i;
                r_sc     <= tci_sc_i;
                r_e      <= tci_e_i;

                -- Advance Packet Number counter
                if (r_pn_next = C_PN_MAX) then
                  r_pn_exhausted <= '1';
                else
                  r_pn_next <= std_logic_vector(unsigned(r_pn_next) + 1);
                end if;

                -- Split Beat 1 into SA[2..5] and remainder (OrigET + Payload[0..1])
                r_sa_hi    <= s_axis_tdata(31 downto 0);
                r_rem_data <= s_axis_tdata(63 downto 32);
                r_rem_keep <= s_axis_tkeep(7 downto 4);
                r_rem_last <= s_axis_tlast;

                -- Arm egress packer and issue IV handshake
                r_eg_state <= ST_EG_STREAM;
                v_buf      := (others => '0');
                v_cnt      := 0;
                r_in_state <= ST_IN_SEND_IV;
              end if;
            end if;

          when ST_IN_BYPASS_B0 =>
            if (w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := r_beat0;
              v_push_keep  := r_beat0_keep;
              v_push_last  := r_beat0_last;
              v_push_user  := "0";
              if (r_beat0_last = '1') then
                r_in_state <= ST_IN_IDLE;
              else
                r_in_state <= ST_IN_BYPASS_B1;
              end if;
            end if;

          when ST_IN_BYPASS_B1 =>
            if (w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := r_beat1;
              v_push_keep  := r_beat1_keep;
              v_push_last  := r_beat1_last;
              v_push_user  := "0";
              if (r_beat1_last = '1') then
                r_in_state <= ST_IN_IDLE;
              else
                r_in_state <= ST_IN_BYPASS_STREAM;
              end if;
            end if;

          when ST_IN_BYPASS_STREAM =>
            if (s_axis_tvalid = '1' and w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := s_axis_tdata;
              v_push_keep  := s_axis_tkeep;
              v_push_last  := s_axis_tlast;
              v_push_user  := "0";
              if (s_axis_tlast = '1') then
                r_in_state <= ST_IN_IDLE;
              end if;
            end if;

          when ST_IN_SEND_IV =>
            if (w_aes_iv_tready = '1') then
              r_in_state <= ST_IN_AAD0;
            end if;

          when ST_IN_AAD0 =>
            if (w_aes_s_tready = '1') then
              r_in_state <= ST_IN_AAD1;
            end if;

          when ST_IN_AAD1 =>
            if (w_aes_s_tready = '1') then
              r_in_state <= ST_IN_AAD2;
            end if;

          when ST_IN_AAD2 =>
            if (w_aes_s_tready = '1') then
              if (r_sc = '1') then
                r_in_state <= ST_IN_AAD3;
              elsif (r_e = '1') then
                if (r_rem_last = '1' and r_rem_keep = "0000") then
                  r_in_state <= ST_IN_IDLE;
                elsif (r_rem_last = '1') then
                  r_in_state <= ST_IN_PAY_FLUSH;
                else
                  r_in_state <= ST_IN_PAY_STREAM;
                end if;
              else
                if (r_rem_last = '1') then
                  r_in_state <= ST_IN_IDLE;
                else
                  r_in_state <= ST_IN_AAD_STREAM;
                end if;
              end if;
            end if;

          when ST_IN_AAD3 =>
            if (w_aes_s_tready = '1') then
              if (r_e = '1') then
                if (r_rem_last = '1' and r_rem_keep = "0000") then
                  r_in_state <= ST_IN_IDLE;
                elsif (r_rem_last = '1') then
                  r_in_state <= ST_IN_PAY_FLUSH;
                else
                  r_in_state <= ST_IN_PAY_STREAM;
                end if;
              else
                if (r_rem_last = '1') then
                  r_in_state <= ST_IN_IDLE;
                else
                  r_in_state <= ST_IN_AAD_STREAM;
                end if;
              end if;
            end if;

          when ST_IN_PAY_STREAM =>
            if (s_axis_tvalid = '1' and w_aes_s_tready = '1') then
              r_rem_data <= s_axis_tdata(63 downto 32);
              r_rem_keep <= s_axis_tkeep(7 downto 4);
              if (s_axis_tlast = '1') then
                if (s_axis_tkeep(7 downto 4) = "0000") then
                  r_in_state <= ST_IN_IDLE;
                else
                  r_in_state <= ST_IN_PAY_FLUSH;
                end if;
              end if;
            end if;

          when ST_IN_PAY_FLUSH =>
            if (w_aes_s_tready = '1') then
              r_in_state <= ST_IN_IDLE;
            end if;

          when ST_IN_AAD_STREAM =>
            if (s_axis_tvalid = '1' and w_aes_s_tready = '1') then
              if (s_axis_tlast = '1') then
                r_in_state <= ST_IN_IDLE;
              end if;
            end if;
        end case;

        -- Host PN load takes precedence to support SA rekeying
        if (pn_load_i = '1') then
          r_pn_next      <= pn_init_i;
          r_pn_exhausted <= '0';
        end if;

        -- ---------------------------------------------------------------------
        -- 2. Egress Byte-Stream Packer and 16-Byte ICV Appender
        -- ---------------------------------------------------------------------
        case r_eg_state is
          when ST_EG_IDLE =>
            null;

          when ST_EG_STREAM =>
            -- Emit 8 bytes when available and output skid buffer is ready
            if (v_cnt >= 8 and w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := v_buf(63 downto 0);
              v_push_keep  := x"ff";
              v_push_last  := '0';
              v_push_user  := "1";
              v_buf        := x"0000000000000000" & v_buf(127 downto 64);
              v_cnt        := v_cnt - 8;
            end if;

            -- Absorb incoming AES-GCM beat (simultaneous emit+absorb supported)
            if (w_aes_m_tvalid = '1' and w_aes_m_tready = '1') then
              v_k := popcount8(w_aes_m_tkeep);
              if (v_cnt <= 8) then
                v_buf := pack_insert_64(
                                        v_buf,
                                        mask_data64(w_aes_m_tdata, w_aes_m_tkeep),
                                        v_cnt
                                      );
                v_cnt := v_cnt + v_k;
              end if;
              if (w_aes_m_tlast = '1') then
                r_eg_state <= ST_EG_WAIT_TAG;
              end if;
            end if;

          when ST_EG_WAIT_TAG =>
            -- Continue draining full 8-byte beats while waiting for ICV tag
            if (v_cnt >= 8 and w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := v_buf(63 downto 0);
              v_push_keep  := x"ff";
              v_push_last  := '0';
              v_push_user  := "1";
              v_buf        := x"0000000000000000" & v_buf(127 downto 64);
              v_cnt        := v_cnt - 8;
            end if;

            if (w_aes_tag_tvalid = '1') then
              r_icv_le   <= byte_swap_128(w_aes_tag_tdata);
              r_eg_state <= ST_EG_ICV_LO;
            end if;

          when ST_EG_ICV_LO =>
            if (v_cnt >= 8 and w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := v_buf(63 downto 0);
              v_push_keep  := x"ff";
              v_push_last  := '0';
              v_push_user  := "1";
              v_buf        := x"0000000000000000" & v_buf(127 downto 64);
              v_cnt        := v_cnt - 8;
            end if;

            if (v_cnt <= 8) then
              v_buf      := pack_insert_64(v_buf, r_icv_le(63 downto 0), v_cnt);
              v_cnt      := v_cnt + 8;
              r_eg_state <= ST_EG_ICV_HI;
            end if;

          when ST_EG_ICV_HI =>
            if (v_cnt >= 8 and w_out_ready = '1') then
              v_push_valid := '1';
              v_push_data  := v_buf(63 downto 0);
              v_push_keep  := x"ff";
              v_push_last  := '0';
              v_push_user  := "1";
              v_buf        := x"0000000000000000" & v_buf(127 downto 64);
              v_cnt        := v_cnt - 8;
            end if;

            if (v_cnt <= 8) then
              v_buf      := pack_insert_64(v_buf, r_icv_le(127 downto 64), v_cnt);
              v_cnt      := v_cnt + 8;
              r_eg_state <= ST_EG_FLUSH;
            end if;

          when ST_EG_FLUSH =>
            if (w_out_ready = '1') then
              if (v_cnt > 8) then
                v_push_valid := '1';
                v_push_data  := v_buf(63 downto 0);
                v_push_keep  := x"ff";
                v_push_last  := '0';
                v_push_user  := "1";
                v_buf        := x"0000000000000000" & v_buf(127 downto 64);
                v_cnt        := v_cnt - 8;
              else
                v_final_keep := cnt_to_tkeep(v_cnt);
                v_push_valid := '1';
                v_push_data  := mask_data64(v_buf(63 downto 0), v_final_keep);
                v_push_keep  := v_final_keep;
                v_push_last  := '1';
                v_push_user  := "1";
                v_buf        := (others => '0');
                v_cnt        := 0;
                r_eg_state   <= ST_EG_IDLE;
              end if;
            end if;
        end case;

        r_pack_buf <= v_buf;
        r_pack_cnt <= v_cnt;

        -- ---------------------------------------------------------------------
        -- 3. Registered 2-Stage Output Skid Buffer and Done Pulse Generation
        -- ---------------------------------------------------------------------
        if (r_out_valid = '1' and m_axis_tready = '1' and r_out_last = '1') then
          if (r_out_user(0) = '1') then
            r_tx_pkt_done <= '1';
          else
            r_tx_bypass_done <= '1';
          end if;
        end if;

        if (r_out_valid = '0' or m_axis_tready = '1') then
          if (r_skid_valid = '1') then
            r_out_valid  <= '1';
            r_out_data   <= r_skid_data;
            r_out_keep   <= r_skid_keep;
            r_out_last   <= r_skid_last;
            r_out_user   <= r_skid_user;
            r_skid_valid <= '0';
          elsif (v_push_valid = '1') then
            r_out_valid <= '1';
            r_out_data  <= v_push_data;
            r_out_keep  <= v_push_keep;
            r_out_last  <= v_push_last;
            r_out_user  <= v_push_user;
          else
            r_out_valid <= '0';
          end if;
        elsif (r_skid_valid = '0' and v_push_valid = '1') then
          r_skid_valid <= '1';
          r_skid_data  <= v_push_data;
          r_skid_keep  <= v_push_keep;
          r_skid_last  <= v_push_last;
          r_skid_user  <= v_push_user;
        end if;
      end if;
    end if;
  end process p_seq;

end architecture rtl;
