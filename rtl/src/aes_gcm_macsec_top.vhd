--! @file aes_gcm_macsec_top.vhd
--! @brief Full-duplex IEEE 802.1AE MACsec 10GbE wire-speed top-level wrapper.
--! @details Instantiates independent wire-speed 64-bit AXI4-Stream MACsec TX
--!          (aes_gcm_macsec_tx) and RX (aes_gcm_macsec_rx) engines sharing a
--!          common clock and active-low synchronous reset. Each direction
--!          maintains its own AES-GCM key schedule, Secure Channel Identifier
--!          (SCI), Packet Number (PN) state, and SecTAG/anti-replay controls
--!          for simultaneous 10 Gbps TX + 10 Gbps RX operation at 156.25 MHz.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Full-duplex 64-bit AXI4-Stream IEEE 802.1AE MACsec top wrapper.
entity aes_gcm_macsec_top is
  generic (
    G_PIPELINED      : boolean  := true;  --!< True=15-stage 1-block/cycle AES; false=iterative AES.
    G_GHASH_RADIX    : positive := 128;   --!< GF(2^128) bits/cycle (128 for wire-speed 1-block/cycle).
    G_ENABLE_AES192  : boolean  := false; --!< Enable AES-192 key expansion hardware.
    G_COMPACT_SBOX   : boolean  := false; --!< Use Canright composite-field S-box instead of ROM LUT.
    G_ENABLE_ZEROIZE : boolean  := false  --!< Enable 1-cycle synchronous wipe of keys/secrets on zeroize_i.
  );
  port (
    aclk      : in    std_logic; --!< Shared 64-bit AXI4-Stream clock (e.g., 156.25 MHz for 10GbE).
    aresetn   : in    std_logic; --!< Active-low synchronous reset.
    zeroize_i : in    std_logic; --!< 1-cycle secret wipe (active when G_ENABLE_ZEROIZE=true).

    --! @name TX Key & Security Association Configuration
    --! @{
    tx_key_i          : in    std_logic_vector(255 downto 0); --!< TX base key (MSB-aligned).
    tx_key_size_i     : in    std_logic_vector(1 downto 0);   --!< TX key size: "00"=128, "01"=192, "10"=256.
    tx_key_valid_i    : in    std_logic;                      --!< TX key load valid handshake.
    tx_key_ready_o    : out   std_logic;                      --!< TX key load ready handshake.
    tx_key_expanded_o : out   std_logic;                      --!< TX key schedule and H ready.
    tx_key_error_o    : out   std_logic;                      --!< TX invalid key_size error.
    tx_sci_i          : in    std_logic_vector(63 downto 0);  --!< TX 64-bit big-endian SCI.
    tx_pn_init_i      : in    std_logic_vector(31 downto 0);  --!< TX initial PN load value.
    tx_pn_load_i      : in    std_logic;                      --!< TX synchronous PN load strobe.
    tx_pn_curr_o      : out   std_logic_vector(31 downto 0);  --!< TX next PN to be transmitted.
    tx_pn_exhausted_o : out   std_logic;                      --!< TX PN exhaustion flag (rekey required).
    tx_an_i           : in    std_logic_vector(1 downto 0);   --!< TX 2-bit Association Number.
    tx_tci_sc_i       : in    std_logic;                      --!< TX SecTAG SC bit ('1'=16B with SCI, '0'=8B).
    tx_tci_e_i        : in    std_logic;                      --!< TX SecTAG E bit ('1'=encrypt, '0'=integrity-only).
    tx_tci_es_i       : in    std_logic;                      --!< TX SecTAG ES (End Station) bit.
    tx_tci_scb_i      : in    std_logic;                      --!< TX SecTAG SCB (Single Copy Broadcast) bit.
    tx_bypass_eapol_i : in    std_logic;                      --!< TX bypass EAPOL (0x888E) frames unencrypted.
    tx_short_len_i    : in    std_logic_vector(5 downto 0);   --!< TX optional 6-bit Short Length (SL) field.
    --! @}

    --! @name TX Plaintext Ethernet AXI4-Stream Sink (64-Bit LE)
    --! @{
    s_axis_tx_tdata  : in    std_logic_vector(63 downto 0); --!< TX plaintext Ethernet data.
    s_axis_tx_tkeep  : in    std_logic_vector(7 downto 0);  --!< TX plaintext byte enables.
    s_axis_tx_tvalid : in    std_logic;                     --!< TX plaintext valid.
    s_axis_tx_tready : out   std_logic;                     --!< TX plaintext ready.
    s_axis_tx_tlast  : in    std_logic;                     --!< TX plaintext end-of-frame.
    --! @}

    --! @name TX Protected MACsec AXI4-Stream Source (64-Bit LE)
    --! @{
    m_axis_tx_tdata  : out   std_logic_vector(63 downto 0); --!< TX MACsec frame data.
    m_axis_tx_tkeep  : out   std_logic_vector(7 downto 0);  --!< TX MACsec byte enables.
    m_axis_tx_tvalid : out   std_logic;                     --!< TX MACsec valid.
    m_axis_tx_tready : in    std_logic;                     --!< TX MACsec ready.
    m_axis_tx_tlast  : out   std_logic;                     --!< TX MACsec end-of-frame.
    m_axis_tx_tuser  : out   std_logic_vector(0 downto 0);  --!< "1"=MACsec protected, "0"=bypassed.
    tx_pkt_done_o    : out   std_logic;                     --!< 1-cycle pulse on MACsec TX completion.
    tx_bypass_done_o : out   std_logic;                     --!< 1-cycle pulse on bypassed TX completion.
    --! @}

    --! @name RX Key, Security Association & Anti-Replay Configuration
    --! @{
    rx_key_i               : in    std_logic_vector(255 downto 0); --!< RX base key (MSB-aligned).
    rx_key_size_i          : in    std_logic_vector(1 downto 0);   --!< RX key size: "00"=128, "01"=192, "10"=256.
    rx_key_valid_i         : in    std_logic;                      --!< RX key load valid handshake.
    rx_key_ready_o         : out   std_logic;                      --!< RX key load ready handshake.
    rx_key_expanded_o      : out   std_logic;                      --!< RX key schedule and H ready.
    rx_key_error_o         : out   std_logic;                      --!< RX invalid key_size error.
    rx_sci_i               : in    std_logic_vector(63 downto 0);  --!< RX fallback implicit SCI when TCI.SC='0'.
    rx_replay_protect_en_i : in    std_logic;                      --!< Enable anti-replay PN window check.
    rx_replay_window_i     : in    std_logic_vector(31 downto 0);  --!< Anti-replay window size (0=strict monotonic).
    rx_lowest_pn_init_i    : in    std_logic_vector(31 downto 0);  --!< Initial RX next_pn load value.
    rx_lowest_pn_load_i    : in    std_logic;                      --!< Synchronous RX next_pn load strobe.
    rx_next_pn_o           : out   std_logic_vector(31 downto 0);  --!< Highest authenticated RX PN + 1.
    rx_drop_unprotected_i  : in    std_logic;                      --!< '1'=drop non-MACsec frames, '0'=bypass.
    --! @}

    --! @name RX Incoming MACsec / Ethernet AXI4-Stream Sink (64-Bit LE)
    --! @{
    s_axis_rx_tdata  : in    std_logic_vector(63 downto 0); --!< RX incoming Ethernet/MACsec data.
    s_axis_rx_tkeep  : in    std_logic_vector(7 downto 0);  --!< RX incoming byte enables.
    s_axis_rx_tvalid : in    std_logic;                     --!< RX incoming valid.
    s_axis_rx_tready : out   std_logic;                     --!< RX incoming ready.
    s_axis_rx_tlast  : in    std_logic;                     --!< RX incoming end-of-frame.
    --! @}

    --! @name RX Decrypted Plaintext Ethernet AXI4-Stream Source (64-Bit LE)
    --! @{
    m_axis_rx_tdata  : out   std_logic_vector(63 downto 0); --!< RX decrypted Ethernet data.
    m_axis_rx_tkeep  : out   std_logic_vector(7 downto 0);  --!< RX decrypted byte enables.
    m_axis_rx_tvalid : out   std_logic;                     --!< RX decrypted valid.
    m_axis_rx_tready : in    std_logic;                     --!< RX decrypted ready.
    m_axis_rx_tlast  : out   std_logic;                     --!< RX decrypted end-of-frame.
    m_axis_rx_tuser  : out   std_logic_vector(0 downto 0);  --!< Bad-frame flag on tlast ("0"=OK, "1"=ERR).
    rx_icv_ok_o      : out   std_logic;                     --!< 1-cycle pulse on authenticated RX frame.
    rx_icv_fail_o    : out   std_logic;                     --!< 1-cycle pulse on ICV verification failure.
    rx_replay_err_o  : out   std_logic;                     --!< 1-cycle pulse on anti-replay violation.
    rx_bypass_done_o : out   std_logic;                     --!< 1-cycle pulse on bypassed non-MACsec frame.
    rx_pn_o          : out   std_logic_vector(31 downto 0); --!< Extracted PN of completed RX MACsec frame.
    rx_an_o          : out   std_logic_vector(1 downto 0);  --!< Extracted AN of completed RX MACsec frame.
    rx_sci_o         : out   std_logic_vector(63 downto 0)  --!< Extracted/implicit SCI of completed RX frame.
  --! @}
  );
end entity aes_gcm_macsec_top;

architecture rtl of aes_gcm_macsec_top is

begin

  ------------------------------------------------------------------------------
  -- IEEE 802.1AE MACsec Egress (TX) Engine
  ------------------------------------------------------------------------------
  u_macsec_tx : entity work.aes_gcm_macsec_tx(rtl)
    generic map (
      G_PIPELINED      => G_PIPELINED,
      G_GHASH_RADIX    => G_GHASH_RADIX,
      G_ENABLE_AES192  => G_ENABLE_AES192,
      G_COMPACT_SBOX   => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE => G_ENABLE_ZEROIZE
    )
    port map (
      aclk             => aclk,
      aresetn          => aresetn,
      zeroize_i        => zeroize_i,
      key_i            => tx_key_i,
      key_size_i       => tx_key_size_i,
      key_valid_i      => tx_key_valid_i,
      key_ready_o      => tx_key_ready_o,
      key_expanded_o   => tx_key_expanded_o,
      key_error_o      => tx_key_error_o,
      sci_i            => tx_sci_i,
      pn_init_i        => tx_pn_init_i,
      pn_load_i        => tx_pn_load_i,
      pn_curr_o        => tx_pn_curr_o,
      pn_exhausted_o   => tx_pn_exhausted_o,
      an_i             => tx_an_i,
      tci_sc_i         => tx_tci_sc_i,
      tci_e_i          => tx_tci_e_i,
      tci_es_i         => tx_tci_es_i,
      tci_scb_i        => tx_tci_scb_i,
      bypass_eapol_i   => tx_bypass_eapol_i,
      short_len_i      => tx_short_len_i,
      s_axis_tdata     => s_axis_tx_tdata,
      s_axis_tkeep     => s_axis_tx_tkeep,
      s_axis_tvalid    => s_axis_tx_tvalid,
      s_axis_tready    => s_axis_tx_tready,
      s_axis_tlast     => s_axis_tx_tlast,
      m_axis_tdata     => m_axis_tx_tdata,
      m_axis_tkeep     => m_axis_tx_tkeep,
      m_axis_tvalid    => m_axis_tx_tvalid,
      m_axis_tready    => m_axis_tx_tready,
      m_axis_tlast     => m_axis_tx_tlast,
      m_axis_tuser     => m_axis_tx_tuser,
      tx_pkt_done_o    => tx_pkt_done_o,
      tx_bypass_done_o => tx_bypass_done_o
    );

  ------------------------------------------------------------------------------
  -- IEEE 802.1AE MACsec Ingress (RX) Engine
  ------------------------------------------------------------------------------
  u_macsec_rx : entity work.aes_gcm_macsec_rx(rtl)
    generic map (
      G_PIPELINED      => G_PIPELINED,
      G_GHASH_RADIX    => G_GHASH_RADIX,
      G_ENABLE_AES192  => G_ENABLE_AES192,
      G_COMPACT_SBOX   => G_COMPACT_SBOX,
      G_ENABLE_ZEROIZE => G_ENABLE_ZEROIZE
    )
    port map (
      aclk                => aclk,
      aresetn             => aresetn,
      zeroize_i           => zeroize_i,
      key_i               => rx_key_i,
      key_size_i          => rx_key_size_i,
      key_valid_i         => rx_key_valid_i,
      key_ready_o         => rx_key_ready_o,
      key_expanded_o      => rx_key_expanded_o,
      key_error_o         => rx_key_error_o,
      sci_i               => rx_sci_i,
      replay_protect_en_i => rx_replay_protect_en_i,
      replay_window_i     => rx_replay_window_i,
      lowest_pn_init_i    => rx_lowest_pn_init_i,
      lowest_pn_load_i    => rx_lowest_pn_load_i,
      next_pn_o           => rx_next_pn_o,
      drop_unprotected_i  => rx_drop_unprotected_i,
      s_axis_tdata        => s_axis_rx_tdata,
      s_axis_tkeep        => s_axis_rx_tkeep,
      s_axis_tvalid       => s_axis_rx_tvalid,
      s_axis_tready       => s_axis_rx_tready,
      s_axis_tlast        => s_axis_rx_tlast,
      m_axis_tdata        => m_axis_rx_tdata,
      m_axis_tkeep        => m_axis_rx_tkeep,
      m_axis_tvalid       => m_axis_rx_tvalid,
      m_axis_tready       => m_axis_rx_tready,
      m_axis_tlast        => m_axis_rx_tlast,
      m_axis_tuser        => m_axis_rx_tuser,
      rx_icv_ok_o         => rx_icv_ok_o,
      rx_icv_fail_o       => rx_icv_fail_o,
      rx_replay_err_o     => rx_replay_err_o,
      rx_bypass_done_o    => rx_bypass_done_o,
      rx_pn_o             => rx_pn_o,
      rx_an_o             => rx_an_o,
      rx_sci_o            => rx_sci_o
    );

end architecture rtl;
