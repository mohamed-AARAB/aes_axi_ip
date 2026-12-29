--! @file axis_width_converter.vhd
--! @brief Unified AXI4-Stream width gearbox with optional input/output register slices.
--! @details Automatically instantiates axis_upsizer (S_DATA_W < M_DATA_W),
--!          axis_downsizer (S_DATA_W > M_DATA_W), or a zero-logic wire bypass
--!          (S_DATA_W = M_DATA_W), flanked by optional axis_register slices
--!          for timing closure across IP boundaries.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Configurable AXI4-Stream width converter supporting upsize, downsize, and bypass.
entity axis_width_converter is
  generic (
    S_DATA_W             : positive := 32;    --!< Input TDATA width in bits (multiple of 8).
    M_DATA_W             : positive := 128;   --!< Output TDATA width in bits (multiple/divisor of S_DATA_W).
    KEEP_EN              : boolean  := true;  --!< Propagate TKEEP.
    STRB_EN              : boolean  := false; --!< Propagate TSTRB independently (mirrors TKEEP when false).
    LAST_EN              : boolean  := true;  --!< Propagate TLAST.
    ID_EN                : boolean  := false; --!< Propagate TID.
    ID_W                 : positive := 1;     --!< TID width in bits.
    DEST_EN              : boolean  := false; --!< Propagate TDEST.
    DEST_W               : positive := 1;     --!< TDEST width in bits.
    USER_EN              : boolean  := false; --!< Propagate TUSER.
    USER_W               : positive := 1;     --!< TUSER width in bits.
    FLUSH_ON_USER_CHANGE : boolean  := false; --!< Upsizer mode: flush partial word when s_axis_tuser changes.
    SKIP_NULL_SLICES     : boolean  := true;  --!< Downsizer mode: omit trailing all-zero TKEEP slices.
    IN_REG_TYPE          : natural  := 0;     --!< Input axis_register mode: 0=bypass, 1=simple, >=2=skid.
    OUT_REG_TYPE         : natural  := 0      --!< Output axis_register mode: 0=bypass, 1=simple, >=2=skid.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name AXI4-Stream Sink Interface (Input)
    --! @{
    s_axis_tdata  : in    std_logic_vector(S_DATA_W - 1 downto 0);     --!< Input payload data.
    s_axis_tkeep  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Input byte qualifiers.
    s_axis_tstrb  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Input byte strobes.
    s_axis_tvalid : in    std_logic;                                   --!< Input valid handshake.
    s_axis_tready : out   std_logic;                                   --!< Input ready handshake.
    s_axis_tlast  : in    std_logic;                                   --!< Input end-of-packet marker.
    s_axis_tid    : in    std_logic_vector(ID_W - 1 downto 0);         --!< Input stream ID.
    s_axis_tdest  : in    std_logic_vector(DEST_W - 1 downto 0);       --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(USER_W - 1 downto 0);       --!< Input user sideband.
    --! @}

    --! @name AXI4-Stream Source Interface (Output)
    --! @{
    m_axis_tdata  : out   std_logic_vector(M_DATA_W - 1 downto 0);     --!< Output payload data.
    m_axis_tkeep  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Output byte qualifiers.
    m_axis_tstrb  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Output byte strobes.
    m_axis_tvalid : out   std_logic;                                   --!< Output valid handshake.
    m_axis_tready : in    std_logic;                                   --!< Output ready handshake.
    m_axis_tlast  : out   std_logic;                                   --!< Output end-of-packet marker.
    m_axis_tid    : out   std_logic_vector(ID_W - 1 downto 0);         --!< Output stream ID.
    m_axis_tdest  : out   std_logic_vector(DEST_W - 1 downto 0);       --!< Output routing destination.
    m_axis_tuser  : out   std_logic_vector(USER_W - 1 downto 0)        --!< Output user sideband.
  --! @}
  );
end entity axis_width_converter;

architecture rtl of axis_width_converter is

  constant C_S_KEEP_W : positive := S_DATA_W / 8;
  constant C_M_KEEP_W : positive := M_DATA_W / 8;

  -- Post-input-register signals
  signal w_in_tdata  : std_logic_vector(S_DATA_W - 1 downto 0);
  signal w_in_tkeep  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_in_tstrb  : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_in_tvalid : std_logic;
  signal w_in_tready : std_logic;
  signal w_in_tlast  : std_logic;
  signal w_in_tid    : std_logic_vector(ID_W - 1 downto 0);
  signal w_in_tdest  : std_logic_vector(DEST_W - 1 downto 0);
  signal w_in_tuser  : std_logic_vector(USER_W - 1 downto 0);

  -- Pre-output-register signals
  signal w_out_tdata  : std_logic_vector(M_DATA_W - 1 downto 0);
  signal w_out_tkeep  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal w_out_tstrb  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal w_out_tvalid : std_logic;
  signal w_out_tready : std_logic;
  signal w_out_tlast  : std_logic;
  signal w_out_tid    : std_logic_vector(ID_W - 1 downto 0);
  signal w_out_tdest  : std_logic_vector(DEST_W - 1 downto 0);
  signal w_out_tuser  : std_logic_vector(USER_W - 1 downto 0);

begin

  -- synthesis translate_off
  assert (S_DATA_W mod 8 = 0) and (M_DATA_W mod 8 = 0)
    report "axis_width_converter: S_DATA_W and M_DATA_W must be multiples of 8"
    severity failure;

  assert (S_DATA_W = M_DATA_W) or (M_DATA_W mod S_DATA_W = 0) or (S_DATA_W mod M_DATA_W = 0)
    report "axis_width_converter: S_DATA_W and M_DATA_W must be integer multiples of each other"
    severity failure;
  -- synthesis translate_on

  ------------------------------------------------------------------------------
  -- Optional Input Register Slice
  ------------------------------------------------------------------------------
  u_in_reg : entity work.axis_register(rtl)
    generic map (
      REG_TYPE => IN_REG_TYPE,
      DATA_W   => S_DATA_W,
      KEEP_EN  => KEEP_EN,
      KEEP_W   => C_S_KEEP_W,
      STRB_EN  => STRB_EN,
      LAST_EN  => LAST_EN,
      ID_EN    => ID_EN,
      ID_W     => ID_W,
      DEST_EN  => DEST_EN,
      DEST_W   => DEST_W,
      USER_EN  => USER_EN,
      USER_W   => USER_W
    )
    port map (
      clk           => clk,
      rst           => rst,
      s_axis_tdata  => s_axis_tdata,
      s_axis_tkeep  => s_axis_tkeep,
      s_axis_tstrb  => s_axis_tstrb,
      s_axis_tvalid => s_axis_tvalid,
      s_axis_tready => s_axis_tready,
      s_axis_tlast  => s_axis_tlast,
      s_axis_tid    => s_axis_tid,
      s_axis_tdest  => s_axis_tdest,
      s_axis_tuser  => s_axis_tuser,
      m_axis_tdata  => w_in_tdata,
      m_axis_tkeep  => w_in_tkeep,
      m_axis_tstrb  => w_in_tstrb,
      m_axis_tvalid => w_in_tvalid,
      m_axis_tready => w_in_tready,
      m_axis_tlast  => w_in_tlast,
      m_axis_tid    => w_in_tid,
      m_axis_tdest  => w_in_tdest,
      m_axis_tuser  => w_in_tuser
    );

  ------------------------------------------------------------------------------
  -- Core Gearbox Selection (Upsize / Downsize / Bypass)
  ------------------------------------------------------------------------------
  gen_upsize : if S_DATA_W < M_DATA_W generate
    u_upsizer : entity work.axis_upsizer(rtl)
      generic map (
        S_DATA_W             => S_DATA_W,
        M_DATA_W             => M_DATA_W,
        KEEP_EN              => KEEP_EN,
        STRB_EN              => STRB_EN,
        LAST_EN              => LAST_EN,
        ID_EN                => ID_EN,
        ID_W                 => ID_W,
        DEST_EN              => DEST_EN,
        DEST_W               => DEST_W,
        USER_EN              => USER_EN,
        USER_W               => USER_W,
        FLUSH_ON_USER_CHANGE => FLUSH_ON_USER_CHANGE
      )
      port map (
        clk           => clk,
        rst           => rst,
        s_axis_tdata  => w_in_tdata,
        s_axis_tkeep  => w_in_tkeep,
        s_axis_tstrb  => w_in_tstrb,
        s_axis_tvalid => w_in_tvalid,
        s_axis_tready => w_in_tready,
        s_axis_tlast  => w_in_tlast,
        s_axis_tid    => w_in_tid,
        s_axis_tdest  => w_in_tdest,
        s_axis_tuser  => w_in_tuser,
        m_axis_tdata  => w_out_tdata,
        m_axis_tkeep  => w_out_tkeep,
        m_axis_tstrb  => w_out_tstrb,
        m_axis_tvalid => w_out_tvalid,
        m_axis_tready => w_out_tready,
        m_axis_tlast  => w_out_tlast,
        m_axis_tid    => w_out_tid,
        m_axis_tdest  => w_out_tdest,
        m_axis_tuser  => w_out_tuser
      );
  end generate gen_upsize;

  gen_downsize : if S_DATA_W > M_DATA_W generate
    u_downsizer : entity work.axis_downsizer(rtl)
      generic map (
        S_DATA_W         => S_DATA_W,
        M_DATA_W         => M_DATA_W,
        KEEP_EN          => KEEP_EN,
        STRB_EN          => STRB_EN,
        LAST_EN          => LAST_EN,
        ID_EN            => ID_EN,
        ID_W             => ID_W,
        DEST_EN          => DEST_EN,
        DEST_W           => DEST_W,
        USER_EN          => USER_EN,
        USER_W           => USER_W,
        SKIP_NULL_SLICES => SKIP_NULL_SLICES
      )
      port map (
        clk           => clk,
        rst           => rst,
        s_axis_tdata  => w_in_tdata,
        s_axis_tkeep  => w_in_tkeep,
        s_axis_tstrb  => w_in_tstrb,
        s_axis_tvalid => w_in_tvalid,
        s_axis_tready => w_in_tready,
        s_axis_tlast  => w_in_tlast,
        s_axis_tid    => w_in_tid,
        s_axis_tdest  => w_in_tdest,
        s_axis_tuser  => w_in_tuser,
        m_axis_tdata  => w_out_tdata,
        m_axis_tkeep  => w_out_tkeep,
        m_axis_tstrb  => w_out_tstrb,
        m_axis_tvalid => w_out_tvalid,
        m_axis_tready => w_out_tready,
        m_axis_tlast  => w_out_tlast,
        m_axis_tid    => w_out_tid,
        m_axis_tdest  => w_out_tdest,
        m_axis_tuser  => w_out_tuser
      );
  end generate gen_downsize;

  gen_bypass : if S_DATA_W = M_DATA_W generate
    w_out_tdata  <= w_in_tdata;
    w_out_tkeep  <= w_in_tkeep;
    w_out_tstrb  <= w_in_tstrb;
    w_out_tvalid <= w_in_tvalid;
    w_in_tready  <= w_out_tready;
    w_out_tlast  <= w_in_tlast;
    w_out_tid    <= w_in_tid;
    w_out_tdest  <= w_in_tdest;
    w_out_tuser  <= w_in_tuser;
  end generate gen_bypass;

  ------------------------------------------------------------------------------
  -- Optional Output Register Slice
  ------------------------------------------------------------------------------
  u_out_reg : entity work.axis_register(rtl)
    generic map (
      REG_TYPE => OUT_REG_TYPE,
      DATA_W   => M_DATA_W,
      KEEP_EN  => KEEP_EN or (S_DATA_W < M_DATA_W),
      KEEP_W   => C_M_KEEP_W,
      STRB_EN  => STRB_EN,
      LAST_EN  => LAST_EN,
      ID_EN    => ID_EN,
      ID_W     => ID_W,
      DEST_EN  => DEST_EN,
      DEST_W   => DEST_W,
      USER_EN  => USER_EN,
      USER_W   => USER_W
    )
    port map (
      clk           => clk,
      rst           => rst,
      s_axis_tdata  => w_out_tdata,
      s_axis_tkeep  => w_out_tkeep,
      s_axis_tstrb  => w_out_tstrb,
      s_axis_tvalid => w_out_tvalid,
      s_axis_tready => w_out_tready,
      s_axis_tlast  => w_out_tlast,
      s_axis_tid    => w_out_tid,
      s_axis_tdest  => w_out_tdest,
      s_axis_tuser  => w_out_tuser,
      m_axis_tdata  => m_axis_tdata,
      m_axis_tkeep  => m_axis_tkeep,
      m_axis_tstrb  => m_axis_tstrb,
      m_axis_tvalid => m_axis_tvalid,
      m_axis_tready => m_axis_tready,
      m_axis_tlast  => m_axis_tlast,
      m_axis_tid    => m_axis_tid,
      m_axis_tdest  => m_axis_tdest,
      m_axis_tuser  => m_axis_tuser
    );

end architecture rtl;
