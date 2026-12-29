--! @file axis_upsizer.vhd
--! @brief Zero-bubble AXI4-Stream width upsizer with sideband-boundary flushing.
--! @details Packs narrow little-endian AXI4-Stream beats (S_DATA_W) into wider
--!          beats (M_DATA_W = R * S_DATA_W, R >= 2) using a two-stage
--!          accumulator + output-register architecture at 100% line rate.
--!          Unused upper lanes on partial/flushed beats are zeroed. When
--!          FLUSH_ON_USER_CHANGE is enabled, any change in s_axis_tuser while
--!          a partial word is accumulated flushes the accumulated word first
--!          (with m_axis_tlast = '0') so distinct segments (such as AES-GCM
--!          AAD and payload) are never mixed into the same wide beat.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Parameterized AXI4-Stream width upsizer (S_DATA_W < M_DATA_W).
entity axis_upsizer is
  generic (
    S_DATA_W             : positive := 32;    --!< Input TDATA width in bits (multiple of 8).
    M_DATA_W             : positive := 128;   --!< Output TDATA width in bits (strict integer multiple > 1 of S_DATA_W).
    KEEP_EN              : boolean  := true;  --!< Honor input s_axis_tkeep (assumed all-'1' per slice when false).
    STRB_EN              : boolean  := false; --!< Pack s_axis_tstrb independently (mirrors m_axis_tkeep when false).
    LAST_EN              : boolean  := true;  --!< Honor s_axis_tlast to flush partial words and mark packet end.
    ID_EN                : boolean  := false; --!< Propagate TID from slice 0 (forced all-'0' when false).
    ID_W                 : positive := 1;     --!< TID width in bits.
    DEST_EN              : boolean  := false; --!< Propagate TDEST from slice 0 (forced all-'0' when false).
    DEST_W               : positive := 1;     --!< TDEST width in bits.
    USER_EN              : boolean  := false; --!< Propagate TUSER (forced all-'0' when false).
    USER_W               : positive := 1;     --!< TUSER width in bits.
    FLUSH_ON_USER_CHANGE : boolean  := false  --!< Flush partial word on s_axis_tuser change.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Narrow AXI4-Stream Sink Interface (Input)
    --! @{
    s_axis_tdata  : in    std_logic_vector(S_DATA_W - 1 downto 0);     --!< Narrow input payload data.
    s_axis_tkeep  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Narrow input byte qualifiers.
    s_axis_tstrb  : in    std_logic_vector(S_DATA_W / 8 - 1 downto 0); --!< Narrow input byte strobes.
    s_axis_tvalid : in    std_logic;                                   --!< Input valid handshake.
    s_axis_tready : out   std_logic;                                   --!< Input ready handshake.
    s_axis_tlast  : in    std_logic;                                   --!< Input end-of-packet marker.
    s_axis_tid    : in    std_logic_vector(ID_W - 1 downto 0);         --!< Input stream ID.
    s_axis_tdest  : in    std_logic_vector(DEST_W - 1 downto 0);       --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(USER_W - 1 downto 0);       --!< Input user sideband (e.g., AAD flag).
    --! @}

    --! @name Wide AXI4-Stream Source Interface (Output)
    --! @{
    m_axis_tdata  : out   std_logic_vector(M_DATA_W - 1 downto 0);     --!< Packed wide output payload data.
    m_axis_tkeep  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Packed wide output byte qualifiers.
    m_axis_tstrb  : out   std_logic_vector(M_DATA_W / 8 - 1 downto 0); --!< Packed wide output byte strobes.
    m_axis_tvalid : out   std_logic;                                   --!< Output valid handshake.
    m_axis_tready : in    std_logic;                                   --!< Output ready handshake.
    m_axis_tlast  : out   std_logic;                                   --!< Output end-of-packet marker.
    m_axis_tid    : out   std_logic_vector(ID_W - 1 downto 0);         --!< Output stream ID.
    m_axis_tdest  : out   std_logic_vector(DEST_W - 1 downto 0);       --!< Output routing destination.
    m_axis_tuser  : out   std_logic_vector(USER_W - 1 downto 0)        --!< Output user sideband.
  --! @}
  );
end entity axis_upsizer;

architecture rtl of axis_upsizer is

  constant C_S_KEEP_W : positive := S_DATA_W / 8;
  constant C_M_KEEP_W : positive := M_DATA_W / 8;
  constant C_RATIO    : positive := M_DATA_W / S_DATA_W;

  -- Accumulator stage registers
  signal r_acc_tdata    : std_logic_vector(M_DATA_W - 1 downto 0);
  signal r_acc_tkeep    : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal r_acc_tstrb    : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal r_acc_tid      : std_logic_vector(ID_W - 1 downto 0);
  signal r_acc_tdest    : std_logic_vector(DEST_W - 1 downto 0);
  signal r_acc_tuser    : std_logic_vector(USER_W - 1 downto 0);
  signal r_acc_idx      : natural range 0 to C_RATIO - 1;
  signal r_acc_has_data : std_logic;

  -- Output stage registers
  signal r_m_tdata  : std_logic_vector(M_DATA_W - 1 downto 0);
  signal r_m_tkeep  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal r_m_tstrb  : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  signal r_m_tvalid : std_logic;
  signal r_m_tlast  : std_logic;
  signal r_m_tid    : std_logic_vector(ID_W - 1 downto 0);
  signal r_m_tdest  : std_logic_vector(DEST_W - 1 downto 0);
  signal r_m_tuser  : std_logic_vector(USER_W - 1 downto 0);

  -- Combinational control wires
  signal w_s_tkeep       : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_s_tstrb       : std_logic_vector(C_S_KEEP_W - 1 downto 0);
  signal w_s_tlast       : std_logic;
  signal w_out_can_load  : std_logic;
  signal w_user_mismatch : std_logic;
  signal w_will_emit     : std_logic;
  signal w_s_ready       : std_logic;

begin

  -- synthesis translate_off
  assert (S_DATA_W mod 8 = 0) and (M_DATA_W mod 8 = 0)
    report "axis_upsizer: S_DATA_W and M_DATA_W must be multiples of 8"
    severity failure;

  assert (M_DATA_W > S_DATA_W) and (M_DATA_W mod S_DATA_W = 0)
    report "axis_upsizer: M_DATA_W must be a strict integer multiple (> 1) of S_DATA_W"
    severity failure;
  -- synthesis translate_on

  w_s_tkeep <= s_axis_tkeep when KEEP_EN else
               (others => '1');
  w_s_tstrb <= s_axis_tstrb when STRB_EN else
               w_s_tkeep;
  w_s_tlast <= s_axis_tlast when LAST_EN else
               '0';

  w_out_can_load <= (not r_m_tvalid) or m_axis_tready;

  -- Detect sideband user boundary change while partial word is accumulated
  w_user_mismatch <= '1' when (FLUSH_ON_USER_CHANGE and USER_EN and (r_acc_has_data = '1') and
                                (s_axis_tuser /= r_acc_tuser)) else
                     '0';

  -- Accepting the current beat will immediately push a wide beat to output
  w_will_emit <= '1' when ((r_acc_idx = C_RATIO - 1) or (w_s_tlast = '1')) else
                 '0';

  -- Never accept the new beat while flushing a mismatched user boundary
  w_s_ready <= '0' when (w_user_mismatch = '1') else
               w_out_can_load when (w_will_emit = '1') else
               '1';

  s_axis_tready <= w_s_ready;

  m_axis_tdata  <= r_m_tdata;
  m_axis_tkeep  <= r_m_tkeep;
  m_axis_tstrb  <= r_m_tstrb when STRB_EN else
                   r_m_tkeep;
  m_axis_tvalid <= r_m_tvalid;
  m_axis_tlast  <= r_m_tlast when LAST_EN else
                   '1';
  m_axis_tid    <= r_m_tid when ID_EN else
                   (others => '0');
  m_axis_tdest  <= r_m_tdest when DEST_EN else
                   (others => '0');
  m_axis_tuser  <= r_m_tuser when USER_EN else
                   (others => '0');

  p_main : process (clk) is
    variable v_next_tdata : std_logic_vector(M_DATA_W - 1 downto 0);
    variable v_next_tkeep : std_logic_vector(C_M_KEEP_W - 1 downto 0);
    variable v_next_tstrb : std_logic_vector(C_M_KEEP_W - 1 downto 0);
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_acc_tdata    <= (others => '0');
        r_acc_tkeep    <= (others => '0');
        r_acc_tstrb    <= (others => '0');
        r_acc_tid      <= (others => '0');
        r_acc_tdest    <= (others => '0');
        r_acc_tuser    <= (others => '0');
        r_acc_idx      <= 0;
        r_acc_has_data <= '0';

        r_m_tdata  <= (others => '0');
        r_m_tkeep  <= (others => '0');
        r_m_tstrb  <= (others => '0');
        r_m_tvalid <= '0';
        r_m_tlast  <= '0';
        r_m_tid    <= (others => '0');
        r_m_tdest  <= (others => '0');
        r_m_tuser  <= (others => '0');
      else
        -- Clear output valid if downstream consumes current beat (may be re-asserted below)
        if (r_m_tvalid = '1' and m_axis_tready = '1') then
          r_m_tvalid <= '0';
        end if;

        if (w_user_mismatch = '1' and s_axis_tvalid = '1') then
          -- Flush accumulated partial word before accepting beat with new tuser
          if (w_out_can_load = '1') then
            r_m_tdata      <= r_acc_tdata;
            r_m_tkeep      <= r_acc_tkeep;
            r_m_tstrb      <= r_acc_tstrb;
            r_m_tlast      <= '0';
            r_m_tid        <= r_acc_tid;
            r_m_tdest      <= r_acc_tdest;
            r_m_tuser      <= r_acc_tuser;
            r_m_tvalid     <= '1';
            r_acc_idx      <= 0;
            r_acc_has_data <= '0';
          end if;
        elsif (s_axis_tvalid = '1' and w_s_ready = '1') then
          -- Start from zeroed word on slice 0 so unused upper lanes are always clean zeros
          if (r_acc_idx = 0) then
            v_next_tdata := (others => '0');
            v_next_tkeep := (others => '0');
            v_next_tstrb := (others => '0');
          else
            v_next_tdata := r_acc_tdata;
            v_next_tkeep := r_acc_tkeep;
            v_next_tstrb := r_acc_tstrb;
          end if;

          -- Place incoming narrow slice at current index (little-endian AXI4-Stream order)
          v_next_tdata((r_acc_idx + 1) * S_DATA_W - 1 downto r_acc_idx * S_DATA_W)     := s_axis_tdata;
          v_next_tkeep((r_acc_idx + 1) * C_S_KEEP_W - 1 downto r_acc_idx * C_S_KEEP_W) := w_s_tkeep;
          v_next_tstrb((r_acc_idx + 1) * C_S_KEEP_W - 1 downto r_acc_idx * C_S_KEEP_W) := w_s_tstrb;

          if (w_will_emit = '1') then
            r_m_tdata  <= v_next_tdata;
            r_m_tkeep  <= v_next_tkeep;
            r_m_tstrb  <= v_next_tstrb;
            r_m_tlast  <= w_s_tlast;
            r_m_tvalid <= '1';

            if (r_acc_idx = 0) then
              r_m_tid   <= s_axis_tid;
              r_m_tdest <= s_axis_tdest;
              r_m_tuser <= s_axis_tuser;
            else
              r_m_tid   <= r_acc_tid;
              r_m_tdest <= r_acc_tdest;
              r_m_tuser <= r_acc_tuser;
            end if;

            r_acc_idx      <= 0;
            r_acc_has_data <= '0';
          else
            r_acc_tdata    <= v_next_tdata;
            r_acc_tkeep    <= v_next_tkeep;
            r_acc_tstrb    <= v_next_tstrb;
            r_acc_idx      <= r_acc_idx + 1;
            r_acc_has_data <= '1';

            if (r_acc_idx = 0) then
              r_acc_tid   <= s_axis_tid;
              r_acc_tdest <= s_axis_tdest;
              r_acc_tuser <= s_axis_tuser;
            end if;
          end if;
        end if;
      end if;
    end if;
  end process p_main;

end architecture rtl;
