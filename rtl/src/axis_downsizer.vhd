--! @file axis_downsizer.vhd
--! @brief Zero-bubble shift-register AXI4-Stream width downsizer.
--! @details Unpacks wide little-endian AXI4-Stream beats (S_DATA_W) into narrow
--!          beats (M_DATA_W = S_DATA_W / R, R >= 2) by shifting slices down to
--!          the LSB lane, eliminating any wide output multiplexer for high
--!          FPGA/ASIC Fmax. When SKIP_NULL_SLICES is enabled, trailing all-zero
--!          TKEEP slices are omitted and TLAST is placed on the last non-null
--!          slice (while preserving a single empty beat for 0-byte frames).
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Parameterized AXI4-Stream width downsizer (S_DATA_W > M_DATA_W).
entity axis_downsizer is
  generic (
    S_DATA_W         : positive := 128;   --!< Input TDATA width in bits (strict integer multiple > 1 of M_DATA_W).
    M_DATA_W         : positive := 32;    --!< Output TDATA width in bits (multiple of 8).
    KEEP_EN          : boolean  := true;  --!< Propagate TKEEP slices (forced all-'1' when false).
    STRB_EN          : boolean  := false; --!< Propagate TSTRB slices independently (mirrors m_axis_tkeep when false).
    LAST_EN          : boolean  := true;  --!< Propagate TLAST onto the final emitted slice of a wide beat.
    ID_EN            : boolean  := false; --!< Propagate TID across all emitted slices (forced all-'0' when false).
    ID_W             : positive := 1;     --!< TID width in bits.
    DEST_EN          : boolean  := false; --!< Propagate TDEST across all emitted slices (forced all-'0' when false).
    DEST_W           : positive := 1;     --!< TDEST width in bits.
    USER_EN          : boolean  := false; --!< Propagate TUSER across all emitted slices (forced all-'0' when false).
    USER_W           : positive := 1;     --!< TUSER width in bits.
    SKIP_NULL_SLICES : boolean  := true   --!< Skip trailing all-zero TKEEP slices (preserves 1 beat on empty frames).
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Wide AXI4-Stream Sink Interface (Input)
    --! @{
    s_axis_tdata  : in    std_logic_vector(S_DATA_W - 1 downto 0);     --!< Wide input payload data.
    s_axis_tkeep  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Wide input byte qualifiers.
    s_axis_tstrb  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Wide input byte strobes.
    s_axis_tvalid : in    std_logic;                                   --!< Input valid handshake.
    s_axis_tready : out   std_logic;                                   --!< Input ready handshake.
    s_axis_tlast  : in    std_logic;                                   --!< Input end-of-packet marker.
    s_axis_tid    : in    std_logic_vector(ID_W - 1 downto 0);         --!< Input stream ID.
    s_axis_tdest  : in    std_logic_vector(DEST_W - 1 downto 0);       --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(USER_W - 1 downto 0);       --!< Input user sideband.
    --! @}

    --! @name Narrow AXI4-Stream Source Interface (Output)
    --! @{
    m_axis_tdata  : out   std_logic_vector(M_DATA_W - 1 downto 0);     --!< Narrow output payload slice.
    m_axis_tkeep  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Narrow output byte qualifiers.
    m_axis_tstrb  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Narrow output byte strobes.
    m_axis_tvalid : out   std_logic;                                   --!< Output valid handshake.
    m_axis_tready : in    std_logic;                                   --!< Output ready handshake.
    m_axis_tlast  : out   std_logic;                                   --!< End-of-packet marker (final slice).
    m_axis_tid    : out   std_logic_vector(ID_W - 1 downto 0);         --!< Output stream ID.
    m_axis_tdest  : out   std_logic_vector(DEST_W - 1 downto 0);       --!< Output routing destination.
    m_axis_tuser  : out   std_logic_vector(USER_W - 1 downto 0)        --!< Output user sideband.
  --! @}
  );
end entity axis_downsizer;

architecture rtl of axis_downsizer is

  constant C_S_KEEP_W : positive := S_DATA_W / 8;
  constant C_M_KEEP_W : positive := M_DATA_W / 8;
  constant C_RATIO    : positive := S_DATA_W / M_DATA_W;

  constant C_ZERO_DATA_SLICE : std_logic_vector(M_DATA_W - 1 downto 0)   := (others => '0');
  constant C_ZERO_KEEP_SLICE : std_logic_vector(C_M_KEEP_W - 1 downto 0) := (others => '0');

  -- Shift-register datapath
  signal r_valid      : std_logic;
  signal r_tdata      : std_logic_vector(S_DATA_W - 1 downto 0);
  signal r_tkeep      : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal r_tstrb      : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal r_tlast      : std_logic;
  signal r_tid        : std_logic_vector(ID_W - 1 downto 0);
  signal r_tdest      : std_logic_vector(DEST_W - 1 downto 0);
  signal r_tuser      : std_logic_vector(USER_W - 1 downto 0);
  signal r_slices_rem : natural range 0 to C_RATIO - 1;

  -- Combinational control wires
  signal w_s_tkeep       : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_s_tstrb       : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_is_last_slice : std_logic;
  signal w_s_ready       : std_logic;
  signal w_m_tkeep       : std_logic_vector(C_M_KEEP_W - 1 downto 0);

begin

  -- synthesis translate_off
  assert (S_DATA_W mod 8 = 0) and (M_DATA_W mod 8 = 0)
    report "axis_downsizer: S_DATA_W and M_DATA_W must be multiples of 8"
    severity failure;

  assert (S_DATA_W > M_DATA_W) and (S_DATA_W mod M_DATA_W = 0)
    report "axis_downsizer: S_DATA_W must be a strict integer multiple (> 1) of M_DATA_W"
    severity failure;
  -- synthesis translate_on

  w_s_tkeep <= s_axis_tkeep when KEEP_EN else
               (others => '1');
  w_s_tstrb <= s_axis_tstrb when STRB_EN else
               w_s_tkeep;

  w_is_last_slice <= '1' when (r_slices_rem = 0) else
                     '0';

  -- Accept a new wide beat when empty or when draining the final slice (independent of s_axis_tvalid)
  w_s_ready     <= (not r_valid) or (m_axis_tready and w_is_last_slice);
  s_axis_tready <= w_s_ready;

  -- Output always drives the LSB slice directly (no output mux)
  w_m_tkeep <= r_tkeep(C_M_KEEP_W - 1 downto 0) when KEEP_EN else
               (others => '1');

  m_axis_tdata  <= r_tdata(M_DATA_W - 1 downto 0);
  m_axis_tkeep  <= w_m_tkeep;
  m_axis_tstrb  <= r_tstrb(C_M_KEEP_W - 1 downto 0) when STRB_EN else
                   w_m_tkeep;
  m_axis_tvalid <= r_valid;
  m_axis_tlast  <= (r_tlast and w_is_last_slice) when LAST_EN else
                   '1';
  m_axis_tid    <= r_tid when ID_EN else
                   (others => '0');
  m_axis_tdest  <= r_tdest when DEST_EN else
                   (others => '0');
  m_axis_tuser  <= r_tuser when USER_EN else
                   (others => '0');

  p_main : process (clk) is
    variable v_last_idx : natural range 0 to C_RATIO - 1;
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_valid      <= '0';
        r_tdata      <= (others => '0');
        r_tkeep      <= (others => '0');
        r_tstrb      <= (others => '0');
        r_tlast      <= '0';
        r_tid        <= (others => '0');
        r_tdest      <= (others => '0');
        r_tuser      <= (others => '0');
        r_slices_rem <= 0;
      else
        if (s_axis_tvalid = '1' and w_s_ready = '1') then
          -- Latch new wide beat
          r_valid <= '1';
          r_tdata <= s_axis_tdata;
          r_tkeep <= w_s_tkeep;
          r_tstrb <= w_s_tstrb;
          r_tlast <= s_axis_tlast;
          r_tid   <= s_axis_tid;
          r_tdest <= s_axis_tdest;
          r_tuser <= s_axis_tuser;

          -- Determine highest non-null slice index (defaults to 0 for empty frames)
          if (SKIP_NULL_SLICES and KEEP_EN) then
            v_last_idx := 0;
            for i in 0 to C_RATIO - 1 loop
              if (w_s_tkeep((i + 1) * C_M_KEEP_W - 1 downto i * C_M_KEEP_W) /= C_ZERO_KEEP_SLICE) then
                v_last_idx := i;
              end if;
            end loop;
          else
            v_last_idx := C_RATIO - 1;
          end if;

          r_slices_rem <= v_last_idx;
        elsif (r_valid = '1' and m_axis_tready = '1') then
          if (r_slices_rem = 0) then
            r_valid <= '0';
          else
            -- Shift next slice down into LSB position
            r_tdata      <= C_ZERO_DATA_SLICE & r_tdata(S_DATA_W - 1 downto M_DATA_W);
            r_tkeep      <= C_ZERO_KEEP_SLICE & r_tkeep(C_S_KEEP_W - 1 downto C_M_KEEP_W);
            r_tstrb      <= C_ZERO_KEEP_SLICE & r_tstrb(C_S_KEEP_W - 1 downto C_M_KEEP_W);
            r_slices_rem <= r_slices_rem - 1;
          end if;
        end if;
      end if;
    end if;
  end process p_main;

end architecture rtl;
