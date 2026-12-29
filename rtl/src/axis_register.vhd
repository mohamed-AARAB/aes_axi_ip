--! @file axis_register.vhd
--! @brief Parameterized AXI4-Stream pipeline register slice (bypass / simple / skid).
--! @details Breaks combinational timing paths on AXI4-Stream valid, ready, and
--!          data/sideband signals. REG_TYPE=0 is a zero-latency wire bypass,
--!          REG_TYPE=1 is a single-register bubble-inserting slice (50% max
--!          throughput), and REG_TYPE>=2 is a 2-deep skid buffer providing
--!          fully registered valid/ready/data paths at 100% throughput.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Configurable AXI4-Stream register slice supporting optional sidebands.
entity axis_register is
  generic (
    REG_TYPE : natural  := 2;     --!< Register mode: 0=bypass, 1=simple (bubble), >=2=skid buffer (full rate).
    DATA_W   : positive := 8;     --!< TDATA width in bits.
    KEEP_EN  : boolean  := true;  --!< Propagate TKEEP (forced all-'1' on output when false).
    KEEP_W   : positive := 1;     --!< TKEEP/TSTRB width in bits (typically DATA_W/8).
    STRB_EN  : boolean  := false; --!< Propagate TSTRB independently (mirrors TKEEP when false).
    LAST_EN  : boolean  := true;  --!< Propagate TLAST (forced '1' on output when false).
    ID_EN    : boolean  := false; --!< Propagate TID (forced all-'0' on output when false).
    ID_W     : positive := 1;     --!< TID width in bits.
    DEST_EN  : boolean  := false; --!< Propagate TDEST (forced all-'0' on output when false).
    DEST_W   : positive := 1;     --!< TDEST width in bits.
    USER_EN  : boolean  := false; --!< Propagate TUSER (forced all-'0' on output when false).
    USER_W   : positive := 1      --!< TUSER width in bits.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name AXI4-Stream Sink Interface (Input)
    --! @{
    s_axis_tdata  : in    std_logic_vector(DATA_W - 1 downto 0); --!< Input payload data.
    s_axis_tkeep  : in    std_logic_vector(KEEP_W - 1 downto 0); --!< Input byte qualifiers.
    s_axis_tstrb  : in    std_logic_vector(KEEP_W - 1 downto 0); --!< Input byte strobes.
    s_axis_tvalid : in    std_logic;                             --!< Input valid handshake.
    s_axis_tready : out   std_logic;                             --!< Input ready handshake.
    s_axis_tlast  : in    std_logic;                             --!< Input packet boundary marker.
    s_axis_tid    : in    std_logic_vector(ID_W - 1 downto 0);   --!< Input stream ID.
    s_axis_tdest  : in    std_logic_vector(DEST_W - 1 downto 0); --!< Input routing destination.
    s_axis_tuser  : in    std_logic_vector(USER_W - 1 downto 0); --!< Input user sideband.
    --! @}

    --! @name AXI4-Stream Source Interface (Output)
    --! @{
    m_axis_tdata  : out   std_logic_vector(DATA_W - 1 downto 0); --!< Output payload data.
    m_axis_tkeep  : out   std_logic_vector(KEEP_W - 1 downto 0); --!< Output byte qualifiers.
    m_axis_tstrb  : out   std_logic_vector(KEEP_W - 1 downto 0); --!< Output byte strobes.
    m_axis_tvalid : out   std_logic;                             --!< Output valid handshake.
    m_axis_tready : in    std_logic;                             --!< Output ready handshake.
    m_axis_tlast  : out   std_logic;                             --!< Output packet boundary marker.
    m_axis_tid    : out   std_logic_vector(ID_W - 1 downto 0);   --!< Output stream ID.
    m_axis_tdest  : out   std_logic_vector(DEST_W - 1 downto 0); --!< Output routing destination.
    m_axis_tuser  : out   std_logic_vector(USER_W - 1 downto 0)  --!< Output user sideband.
  --! @}
  );
end entity axis_register;

architecture rtl of axis_register is

begin

  ------------------------------------------------------------------------------
  -- REG_TYPE > 1: Skid buffer (no bubble cycles)
  ------------------------------------------------------------------------------
  gen_skid : if REG_TYPE > 1 generate

    -- Datapath registers
    signal r_s_axis_tready : std_logic := '0';

    signal r_m_axis_tdata  : std_logic_vector(DATA_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tkeep  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tstrb  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tvalid : std_logic                             := '0';
    signal r_m_axis_tlast  : std_logic                             := '0';
    signal r_m_axis_tid    : std_logic_vector(ID_W - 1 downto 0)   := (others => '0');
    signal r_m_axis_tdest  : std_logic_vector(DEST_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tuser  : std_logic_vector(USER_W - 1 downto 0) := (others => '0');

    signal r_temp_m_axis_tdata  : std_logic_vector(DATA_W - 1 downto 0) := (others => '0');
    signal r_temp_m_axis_tkeep  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_temp_m_axis_tstrb  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_temp_m_axis_tvalid : std_logic                             := '0';
    signal r_temp_m_axis_tlast  : std_logic                             := '0';
    signal r_temp_m_axis_tid    : std_logic_vector(ID_W - 1 downto 0)   := (others => '0');
    signal r_temp_m_axis_tdest  : std_logic_vector(DEST_W - 1 downto 0) := (others => '0');
    signal r_temp_m_axis_tuser  : std_logic_vector(USER_W - 1 downto 0) := (others => '0');

    -- Combinational control signals
    signal w_s_axis_tready_early     : std_logic;
    signal w_m_axis_tvalid_next      : std_logic;
    signal w_temp_m_axis_tvalid_next : std_logic;
    signal w_store_input_to_output   : std_logic;
    signal w_store_input_to_temp     : std_logic;
    signal w_store_temp_to_output    : std_logic;
    signal w_m_axis_tkeep            : std_logic_vector(KEEP_W - 1 downto 0);

  begin

    s_axis_tready <= r_s_axis_tready;

    w_m_axis_tkeep <= r_m_axis_tkeep when KEEP_EN else
                      (others => '1');

    m_axis_tdata  <= r_m_axis_tdata;
    m_axis_tkeep  <= w_m_axis_tkeep;
    m_axis_tstrb  <= r_m_axis_tstrb when STRB_EN else
                     w_m_axis_tkeep;
    m_axis_tvalid <= r_m_axis_tvalid;
    m_axis_tlast  <= r_m_axis_tlast when LAST_EN else
                     '1';
    m_axis_tid    <= r_m_axis_tid when ID_EN else
                     (others => '0');
    m_axis_tdest  <= r_m_axis_tdest when DEST_EN else
                     (others => '0');
    m_axis_tuser  <= r_m_axis_tuser when USER_EN else
                     (others => '0');

    -- Enable ready input next cycle if output is ready or temp reg will not be filled
    w_s_axis_tready_early <= m_axis_tready or
                             ((not r_temp_m_axis_tvalid) and ((not r_m_axis_tvalid) or (not s_axis_tvalid)));

    p_comb : process (r_s_axis_tready, r_m_axis_tvalid, r_temp_m_axis_tvalid, s_axis_tvalid, m_axis_tready) is
    begin
      w_m_axis_tvalid_next      <= r_m_axis_tvalid;
      w_temp_m_axis_tvalid_next <= r_temp_m_axis_tvalid;

      w_store_input_to_output <= '0';
      w_store_input_to_temp   <= '0';
      w_store_temp_to_output  <= '0';

      if (r_s_axis_tready = '1') then
        -- Input is ready
        if (m_axis_tready = '1' or r_m_axis_tvalid = '0') then
          -- Output is ready or currently not valid, transfer data to output
          w_m_axis_tvalid_next    <= s_axis_tvalid;
          w_store_input_to_output <= '1';
        else
          -- Output is not ready, store input in temp
          w_temp_m_axis_tvalid_next <= s_axis_tvalid;
          w_store_input_to_temp     <= '1';
        end if;
      elsif (m_axis_tready = '1') then
        -- Input is not ready, but output is ready
        w_m_axis_tvalid_next      <= r_temp_m_axis_tvalid;
        w_temp_m_axis_tvalid_next <= '0';
        w_store_temp_to_output    <= '1';
      end if;
    end process p_comb;

    p_main : process (clk) is
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_s_axis_tready      <= '0';
          r_m_axis_tvalid      <= '0';
          r_temp_m_axis_tvalid <= '0';
        else
          r_s_axis_tready      <= w_s_axis_tready_early;
          r_m_axis_tvalid      <= w_m_axis_tvalid_next;
          r_temp_m_axis_tvalid <= w_temp_m_axis_tvalid_next;
        end if;

        -- Datapath
        if (w_store_input_to_output = '1') then
          r_m_axis_tdata <= s_axis_tdata;
          r_m_axis_tkeep <= s_axis_tkeep;
          r_m_axis_tstrb <= s_axis_tstrb;
          r_m_axis_tlast <= s_axis_tlast;
          r_m_axis_tid   <= s_axis_tid;
          r_m_axis_tdest <= s_axis_tdest;
          r_m_axis_tuser <= s_axis_tuser;
        elsif (w_store_temp_to_output = '1') then
          r_m_axis_tdata <= r_temp_m_axis_tdata;
          r_m_axis_tkeep <= r_temp_m_axis_tkeep;
          r_m_axis_tstrb <= r_temp_m_axis_tstrb;
          r_m_axis_tlast <= r_temp_m_axis_tlast;
          r_m_axis_tid   <= r_temp_m_axis_tid;
          r_m_axis_tdest <= r_temp_m_axis_tdest;
          r_m_axis_tuser <= r_temp_m_axis_tuser;
        end if;

        if (w_store_input_to_temp = '1') then
          r_temp_m_axis_tdata <= s_axis_tdata;
          r_temp_m_axis_tkeep <= s_axis_tkeep;
          r_temp_m_axis_tstrb <= s_axis_tstrb;
          r_temp_m_axis_tlast <= s_axis_tlast;
          r_temp_m_axis_tid   <= s_axis_tid;
          r_temp_m_axis_tdest <= s_axis_tdest;
          r_temp_m_axis_tuser <= s_axis_tuser;
        end if;
      end if;
    end process p_main;

  end generate gen_skid;

  ------------------------------------------------------------------------------
  -- REG_TYPE = 1: Simple register (inserts bubble cycles)
  ------------------------------------------------------------------------------
  gen_simple : if REG_TYPE = 1 generate

    -- Datapath registers
    signal r_s_axis_tready : std_logic := '0';

    signal r_m_axis_tdata  : std_logic_vector(DATA_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tkeep  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tstrb  : std_logic_vector(KEEP_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tvalid : std_logic                             := '0';
    signal r_m_axis_tlast  : std_logic                             := '0';
    signal r_m_axis_tid    : std_logic_vector(ID_W - 1 downto 0)   := (others => '0');
    signal r_m_axis_tdest  : std_logic_vector(DEST_W - 1 downto 0) := (others => '0');
    signal r_m_axis_tuser  : std_logic_vector(USER_W - 1 downto 0) := (others => '0');

    -- Combinational control signals
    signal w_s_axis_tready_early   : std_logic;
    signal w_m_axis_tvalid_next    : std_logic;
    signal w_store_input_to_output : std_logic;
    signal w_m_axis_tkeep          : std_logic_vector(KEEP_W - 1 downto 0);

  begin

    s_axis_tready <= r_s_axis_tready;

    w_m_axis_tkeep <= r_m_axis_tkeep when KEEP_EN else
                      (others => '1');

    m_axis_tdata  <= r_m_axis_tdata;
    m_axis_tkeep  <= w_m_axis_tkeep;
    m_axis_tstrb  <= r_m_axis_tstrb when STRB_EN else
                     w_m_axis_tkeep;
    m_axis_tvalid <= r_m_axis_tvalid;
    m_axis_tlast  <= r_m_axis_tlast when LAST_EN else
                     '1';
    m_axis_tid    <= r_m_axis_tid when ID_EN else
                     (others => '0');
    m_axis_tdest  <= r_m_axis_tdest when DEST_EN else
                     (others => '0');
    m_axis_tuser  <= r_m_axis_tuser when USER_EN else
                     (others => '0');

    -- Enable ready input next cycle if output buffer will be empty
    w_s_axis_tready_early <= not w_m_axis_tvalid_next;

    p_comb : process (r_s_axis_tready, r_m_axis_tvalid, s_axis_tvalid, m_axis_tready) is
    begin
      w_m_axis_tvalid_next    <= r_m_axis_tvalid;
      w_store_input_to_output <= '0';

      if (r_s_axis_tready = '1') then
        w_m_axis_tvalid_next    <= s_axis_tvalid;
        w_store_input_to_output <= '1';
      elsif (m_axis_tready = '1') then
        w_m_axis_tvalid_next <= '0';
      end if;
    end process p_comb;

    p_main : process (clk) is
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_s_axis_tready <= '0';
          r_m_axis_tvalid <= '0';
        else
          r_s_axis_tready <= w_s_axis_tready_early;
          r_m_axis_tvalid <= w_m_axis_tvalid_next;
        end if;

        -- Datapath
        if (w_store_input_to_output = '1') then
          r_m_axis_tdata <= s_axis_tdata;
          r_m_axis_tkeep <= s_axis_tkeep;
          r_m_axis_tstrb <= s_axis_tstrb;
          r_m_axis_tlast <= s_axis_tlast;
          r_m_axis_tid   <= s_axis_tid;
          r_m_axis_tdest <= s_axis_tdest;
          r_m_axis_tuser <= s_axis_tuser;
        end if;
      end if;
    end process p_main;

  end generate gen_simple;

  ------------------------------------------------------------------------------
  -- REG_TYPE = 0: Bypass
  ------------------------------------------------------------------------------
  gen_bypass : if REG_TYPE = 0 generate

    signal w_m_axis_tkeep : std_logic_vector(KEEP_W - 1 downto 0);

  begin

    w_m_axis_tkeep <= s_axis_tkeep when KEEP_EN else
                      (others => '1');

    m_axis_tdata  <= s_axis_tdata;
    m_axis_tkeep  <= w_m_axis_tkeep;
    m_axis_tstrb  <= s_axis_tstrb when STRB_EN else
                     w_m_axis_tkeep;
    m_axis_tvalid <= s_axis_tvalid;
    m_axis_tlast  <= s_axis_tlast when LAST_EN else
                     '1';
    m_axis_tid    <= s_axis_tid when ID_EN else
                     (others => '0');
    m_axis_tdest  <= s_axis_tdest when DEST_EN else
                     (others => '0');
    m_axis_tuser  <= s_axis_tuser when USER_EN else
                     (others => '0');

    s_axis_tready <= m_axis_tready;

  end generate gen_bypass;

end architecture rtl;
