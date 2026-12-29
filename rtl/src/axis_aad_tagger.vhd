--! @file axis_aad_tagger.vhd
--! @brief AXI4-Stream AAD/Payload TUSER tagger shim for AXI DMA integration.
--! @details Sits between a standard AXI DMA MM2S stream (which has no per-beat
--!          TUSER sideband) and `aes_gcm_axi_top/s_axis`. Tags the first
--!          `AAD_LEN_BYTES` bytes of each incoming DMA frame with
--!          `m_axis_tuser = "1"` (AAD) and all remaining bytes with
--!          `m_axis_tuser = "0"` (Payload). When the AAD/Payload boundary falls
--!          inside a beat, splits the beat cleanly into two output beats: a
--!          masked AAD beat followed by a right-shifted, LSB-aligned Payload
--!          beat, with zero data loss and zero combinational `tvalid -> tready`
--!          paths.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief AXI4-Lite configurable AXI4-Stream AAD boundary tagger and splitter.
entity axis_aad_tagger is
  generic (
    G_AXIS_DATA_W : positive := 128; --!< AXI4-Stream data width in bits (32, 64, or 128).
    G_AXI_ADDR_W  : positive := 4    --!< AXI4-Lite slave address width in bits (>= 4).
  );
  port (
    aclk    : in    std_logic; --!< Shared AXI4-Lite and AXI4-Stream clock.
    aresetn : in    std_logic; --!< Active-low synchronous reset.

    --! @name AXI4-Lite Control & Status Slave Interface
    --! @{
    s_axi_awaddr  : in    std_logic_vector(G_AXI_ADDR_W - 1 downto 0); --!< Write address.
    s_axi_awprot  : in    std_logic_vector(2 downto 0);                --!< Write protection.
    s_axi_awvalid : in    std_logic;                                   --!< Write address valid.
    s_axi_awready : out   std_logic;                                   --!< Write address ready.
    s_axi_wdata   : in    std_logic_vector(31 downto 0);               --!< Write data.
    s_axi_wstrb   : in    std_logic_vector(3 downto 0);                --!< Write byte strobes.
    s_axi_wvalid  : in    std_logic;                                   --!< Write data valid.
    s_axi_wready  : out   std_logic;                                   --!< Write data ready.
    s_axi_bresp   : out   std_logic_vector(1 downto 0);                --!< Write response.
    s_axi_bvalid  : out   std_logic;                                   --!< Write response valid.
    s_axi_bready  : in    std_logic;                                   --!< Write response ready.
    s_axi_araddr  : in    std_logic_vector(G_AXI_ADDR_W - 1 downto 0); --!< Read address.
    s_axi_arprot  : in    std_logic_vector(2 downto 0);                --!< Read protection.
    s_axi_arvalid : in    std_logic;                                   --!< Read address valid.
    s_axi_arready : out   std_logic;                                   --!< Read address ready.
    s_axi_rdata   : out   std_logic_vector(31 downto 0);               --!< Read data.
    s_axi_rresp   : out   std_logic_vector(1 downto 0);                --!< Read response.
    s_axi_rvalid  : out   std_logic;                                   --!< Read data valid.
    s_axi_rready  : in    std_logic;                                   --!< Read data ready.
    --! @}

    --! @name AXI4-Stream Slave Interface (from AXI DMA MM2S)
    --! @{
    s_axis_tdata  : in    std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Input data (little-endian).
    s_axis_tkeep  : in    std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Input byte qualifiers.
    s_axis_tvalid : in    std_logic;                                        --!< Input valid handshake.
    s_axis_tready : out   std_logic;                                        --!< Input ready handshake.
    s_axis_tlast  : in    std_logic;                                        --!< Input end-of-frame marker.
    --! @}

    --! @name AXI4-Stream Master Interface (to aes_gcm_axi_top/s_axis)
    --! @{
    m_axis_tdata  : out   std_logic_vector(G_AXIS_DATA_W - 1 downto 0);     --!< Output data (little-endian).
    m_axis_tkeep  : out   std_logic_vector(G_AXIS_DATA_W / 8 - 1 downto 0); --!< Output byte qualifiers.
    m_axis_tvalid : out   std_logic;                                        --!< Output valid handshake.
    m_axis_tready : in    std_logic;                                        --!< Output ready handshake.
    m_axis_tlast  : out   std_logic;                                        --!< Output end-of-frame marker.
    m_axis_tuser  : out   std_logic_vector(0 downto 0)                      --!< Beat type: "1"=AAD, "0"=Payload.
  --! @}
  );
end entity axis_aad_tagger;

architecture rtl of axis_aad_tagger is

  constant C_KEEP_W : positive := G_AXIS_DATA_W / 8;

  type t_state is (ST_PASS, ST_SPLIT_REM);

  --! Count number of asserted byte-enable bits in `tkeep`.
  function count_ones (
    vec : std_logic_vector
  ) return natural is
    variable v_cnt : natural := 0;
  begin
    for i in vec'range loop
      if (vec(i) = '1') then
        v_cnt := v_cnt + 1;
      end if;
    end loop;
    return v_cnt;
  end function count_ones;

  --! Build a contiguous LSB-first bitmask with `n` lower bits set to '1'.
  function mask_low_bits (
    n : natural
  ) return std_logic_vector is
    variable v_mask : std_logic_vector(C_KEEP_W - 1 downto 0) := (others => '0');
  begin
    for i in 0 to C_KEEP_W - 1 loop
      if (i < n) then
        v_mask(i) := '1';
      end if;
    end loop;
    return v_mask;
  end function mask_low_bits;

  --! Shift data vector right by `n_bytes` bytes (zero-filling MSBs).
  function shift_right_bytes (
    data    : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    n_bytes : natural
  ) return std_logic_vector is
    variable v_res : std_logic_vector(G_AXIS_DATA_W - 1 downto 0) := (others => '0');
  begin
    for i in 0 to C_KEEP_W - 1 loop
      if (i + n_bytes < C_KEEP_W) then
        v_res(8 * i + 7 downto 8 * i) := data(8 * (i + n_bytes) + 7 downto 8 * (i + n_bytes));
      end if;
    end loop;
    return v_res;
  end function shift_right_bytes;

  -- AXI4-Lite slave registers
  signal r_aw_seen       : std_logic;
  signal r_aw_addr       : std_logic_vector(G_AXI_ADDR_W - 1 downto 0);
  signal r_w_seen        : std_logic;
  signal r_w_data        : std_logic_vector(31 downto 0);
  signal r_w_strb        : std_logic_vector(3 downto 0);
  signal r_bvalid        : std_logic;
  signal r_rvalid        : std_logic;
  signal r_rdata         : std_logic_vector(31 downto 0);
  signal r_aad_len_bytes : std_logic_vector(31 downto 0);
  signal r_frame_count   : unsigned(31 downto 0);

  -- AXI4-Stream tagger FSM and registered output stage
  signal r_state     : t_state;
  signal r_in_frame  : std_logic;
  signal r_aad_rem   : unsigned(31 downto 0);
  signal r_m_tvalid  : std_logic;
  signal r_m_tdata   : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal r_m_tkeep   : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal r_m_tlast   : std_logic;
  signal r_m_tuser   : std_logic_vector(0 downto 0);
  signal r_rem_tdata : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal r_rem_tkeep : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal r_rem_tlast : std_logic;

  signal w_aw_ready     : std_logic;
  signal w_w_ready      : std_logic;
  signal w_ar_ready     : std_logic;
  signal w_out_can_load : std_logic;
  signal w_s_tready     : std_logic;

begin

  -- synthesis translate_off
  assert (G_AXIS_DATA_W mod 8 = 0) and (G_AXIS_DATA_W <= 256)
    report "axis_aad_tagger: G_AXIS_DATA_W must be a multiple of 8 and <= 256"
    severity failure;
  assert G_AXI_ADDR_W >= 4
    report "axis_aad_tagger: G_AXI_ADDR_W must be >= 4"
    severity failure;
  -- synthesis translate_on

  -- AXI4-Lite handshakes (registered response channels, no combinational loops)
  w_aw_ready    <= (not r_aw_seen) and (not r_bvalid);
  w_w_ready     <= (not r_w_seen) and (not r_bvalid);
  w_ar_ready    <= not r_rvalid;
  s_axi_awready <= w_aw_ready;
  s_axi_wready  <= w_w_ready;
  s_axi_bresp   <= "00";
  s_axi_bvalid  <= r_bvalid;
  s_axi_arready <= w_ar_ready;
  s_axi_rdata   <= r_rdata;
  s_axi_rresp   <= "00";
  s_axi_rvalid  <= r_rvalid;

  -- AXI4-Stream handshakes (fully registered master outputs; tready independent of s_axis_tvalid)
  w_out_can_load <= (not r_m_tvalid) or m_axis_tready;
  w_s_tready     <= w_out_can_load when (r_state = ST_PASS) else
                    '0';
  s_axis_tready  <= w_s_tready;
  m_axis_tvalid  <= r_m_tvalid;
  m_axis_tdata   <= r_m_tdata;
  m_axis_tkeep   <= r_m_tkeep;
  m_axis_tlast   <= r_m_tlast;
  m_axis_tuser   <= r_m_tuser;

  --! AXI4-Lite register file (0x0: AAD_LEN_BYTES RW, 0x4: FRAME_COUNT RO).
  p_axi_lite : process (aclk) is
    variable v_aw_ready_now : boolean;
    variable v_w_ready_now  : boolean;
    variable v_wr_addr      : std_logic_vector(G_AXI_ADDR_W - 1 downto 0);
    variable v_wr_data      : std_logic_vector(31 downto 0);
    variable v_wr_strb      : std_logic_vector(3 downto 0);
  begin
    if (rising_edge(aclk)) then
      if (aresetn = '0') then
        r_aw_seen       <= '0';
        r_aw_addr       <= (others => '0');
        r_w_seen        <= '0';
        r_w_data        <= (others => '0');
        r_w_strb        <= (others => '0');
        r_bvalid        <= '0';
        r_rvalid        <= '0';
        r_rdata         <= (others => '0');
        r_aad_len_bytes <= (others => '0');
      else
        -- Write response completion
        if ((r_bvalid = '1') and (s_axi_bready = '1')) then
          r_bvalid <= '0';
        end if;

        -- Latch independent AW and W channels
        v_aw_ready_now := (r_aw_seen = '1') or ((s_axi_awvalid = '1') and (w_aw_ready = '1'));
        v_w_ready_now  := (r_w_seen = '1') or ((s_axi_wvalid = '1') and (w_w_ready = '1'));

        if ((s_axi_awvalid = '1') and (w_aw_ready = '1')) then
          r_aw_seen <= '1';
          r_aw_addr <= s_axi_awaddr;
        end if;

        if ((s_axi_wvalid = '1') and (w_w_ready = '1')) then
          r_w_seen <= '1';
          r_w_data <= s_axi_wdata;
          r_w_strb <= s_axi_wstrb;
        end if;

        -- Commit write once both AW and W have arrived
        if (v_aw_ready_now and v_w_ready_now and (r_bvalid = '0')) then
          if (r_aw_seen = '1') then
            v_wr_addr := r_aw_addr;
          else
            v_wr_addr := s_axi_awaddr;
          end if;

          if (r_w_seen = '1') then
            v_wr_data := r_w_data;
            v_wr_strb := r_w_strb;
          else
            v_wr_data := s_axi_wdata;
            v_wr_strb := s_axi_wstrb;
          end if;

          if (v_wr_addr(3 downto 2) = "00") then
            for b in 0 to 3 loop
              if (v_wr_strb(b) = '1') then
                r_aad_len_bytes(8 * b + 7 downto 8 * b) <= v_wr_data(8 * b + 7 downto 8 * b);
              end if;
            end loop;
          end if;

          r_aw_seen <= '0';
          r_w_seen  <= '0';
          r_bvalid  <= '1';
        end if;

        -- Read channel
        if ((r_rvalid = '1') and (s_axi_rready = '1')) then
          r_rvalid <= '0';
        elsif ((s_axi_arvalid = '1') and (w_ar_ready = '1')) then
          case s_axi_araddr(3 downto 2) is
            when "00" =>
              r_rdata <= r_aad_len_bytes;
            when "01" =>
              r_rdata <= std_logic_vector(r_frame_count);
            when others =>
              r_rdata <= (others => '0');
          end case;
          r_rvalid <= '1';
        end if;
      end if;
    end if;
  end process p_axi_lite;

  --! AXI4-Stream AAD/Payload tagger and mid-beat splitter FSM.
  p_axis_tagger : process (aclk) is
    variable v_aad_rem     : unsigned(31 downto 0);
    variable v_valid_bytes : natural range 0 to C_KEEP_W;
    variable v_split_bytes : natural range 0 to C_KEEP_W;
  begin
    if (rising_edge(aclk)) then
      if (aresetn = '0') then
        r_state       <= ST_PASS;
        r_in_frame    <= '0';
        r_aad_rem     <= (others => '0');
        r_m_tvalid    <= '0';
        r_m_tdata     <= (others => '0');
        r_m_tkeep     <= (others => '0');
        r_m_tlast     <= '0';
        r_m_tuser     <= (others => '0');
        r_rem_tdata   <= (others => '0');
        r_rem_tkeep   <= (others => '0');
        r_rem_tlast   <= '0';
        r_frame_count <= (others => '0');
      else
        -- Count completed output frames on m_axis_tlast handshake
        if ((r_m_tvalid = '1') and (m_axis_tready = '1') and (r_m_tlast = '1')) then
          r_frame_count <= r_frame_count + 1;
        end if;

        if (w_out_can_load = '1') then
          case r_state is
            when ST_PASS =>
              if (s_axis_tvalid = '1') then
                if (r_in_frame = '0') then
                  v_aad_rem := unsigned(r_aad_len_bytes);
                else
                  v_aad_rem := r_aad_rem;
                end if;

                v_valid_bytes := count_ones(s_axis_tkeep);

                if (v_aad_rem = 0) then
                  -- Case 1: Pure payload beat
                  r_m_tvalid <= '1';
                  r_m_tdata  <= s_axis_tdata;
                  r_m_tkeep  <= s_axis_tkeep;
                  r_m_tlast  <= s_axis_tlast;
                  r_m_tuser  <= "0";
                  r_aad_rem  <= (others => '0');
                  r_in_frame <= not s_axis_tlast;
                elsif (v_aad_rem >= to_unsigned(v_valid_bytes, 32)) then
                  -- Case 2: Pure AAD beat
                  r_m_tvalid <= '1';
                  r_m_tdata  <= s_axis_tdata;
                  r_m_tkeep  <= s_axis_tkeep;
                  r_m_tlast  <= s_axis_tlast;
                  r_m_tuser  <= "1";
                  if (s_axis_tlast = '1') then
                    r_aad_rem  <= (others => '0');
                    r_in_frame <= '0';
                  else
                    r_aad_rem  <= v_aad_rem - to_unsigned(v_valid_bytes, 32);
                    r_in_frame <= '1';
                  end if;
                else
                  -- Case 3: Mid-beat AAD/Payload split (0 < v_aad_rem < v_valid_bytes)
                  v_split_bytes := to_integer(v_aad_rem(4 downto 0));

                  -- First beat: masked AAD portion (zero out upper payload bytes)
                  r_m_tvalid <= '1';
                  for b in 0 to C_KEEP_W - 1 loop
                    if (b < v_split_bytes) then
                      r_m_tdata(8 * b + 7 downto 8 * b) <= s_axis_tdata(8 * b + 7 downto 8 * b);
                    else
                      r_m_tdata(8 * b + 7 downto 8 * b) <= (others => '0');
                    end if;
                  end loop;
                  r_m_tkeep <= s_axis_tkeep and mask_low_bits(v_split_bytes);
                  r_m_tlast <= '0';
                  r_m_tuser <= "1";

                  -- Latch second beat: right-shifted, LSB-aligned payload portion
                  r_rem_tdata <= shift_right_bytes(s_axis_tdata, v_split_bytes);
                  r_rem_tkeep <= std_logic_vector(shift_right(unsigned(s_axis_tkeep), v_split_bytes));
                  r_rem_tlast <= s_axis_tlast;

                  r_state    <= ST_SPLIT_REM;
                  r_aad_rem  <= (others => '0');
                  r_in_frame <= not s_axis_tlast;
                end if;
              else
                r_m_tvalid <= '0';
              end if;
            when ST_SPLIT_REM =>
              -- Emit latched payload remainder beat
              r_m_tvalid <= '1';
              r_m_tdata  <= r_rem_tdata;
              r_m_tkeep  <= r_rem_tkeep;
              r_m_tlast  <= r_rem_tlast;
              r_m_tuser  <= "0";
              r_state    <= ST_PASS;
          end case;
        end if;
      end if;
    end if;
  end process p_axis_tagger;

end architecture rtl;
