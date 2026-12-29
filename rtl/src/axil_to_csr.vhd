--! @file axil_to_csr.vhd
--! @brief 1-hop AXI4-Lite slave to RgGen Native CSR master adapter.
--! @details Independently latches AW, W, and AR channels into registered input
--!          buffers to handle AW-first, W-first, simultaneous AW+W, and
--!          concurrent read/write traffic without dropping channels or forming
--!          combinational valid-to-ready loops. Arbitrates reads and writes
--!          fairly with round-robin priority, forwards write byte strobes, and
--!          holds B/R responses until accepted by the AXI4-Lite master.
library ieee;
use ieee.std_logic_1164.all;

--! @brief AXI4-Lite slave to RgGen Native CSR master bridge.
entity axil_to_csr is
  generic (
    G_ADDR_W : positive := 8 --!< Address bus width in bits.
  );
  port (
    aclk    : in    std_logic; --!< Shared AXI4-Lite and CSR clock.
    aresetn : in    std_logic; --!< Active-low synchronous reset.

    --! @name AXI4-Lite Slave Interface
    --! @{
    s_axi_awaddr  : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< AXI4-Lite write address.
    s_axi_awprot  : in    std_logic_vector(2 downto 0);            --!< AXI4-Lite write protection.
    s_axi_awvalid : in    std_logic;                               --!< AXI4-Lite write address valid.
    s_axi_awready : out   std_logic;                               --!< AXI4-Lite write address ready.
    s_axi_wdata   : in    std_logic_vector(31 downto 0);           --!< AXI4-Lite write data.
    s_axi_wstrb   : in    std_logic_vector(3 downto 0);            --!< AXI4-Lite write byte strobes.
    s_axi_wvalid  : in    std_logic;                               --!< AXI4-Lite write data valid.
    s_axi_wready  : out   std_logic;                               --!< AXI4-Lite write data ready.
    s_axi_bresp   : out   std_logic_vector(1 downto 0);            --!< AXI4-Lite write response.
    s_axi_bvalid  : out   std_logic;                               --!< AXI4-Lite write response valid.
    s_axi_bready  : in    std_logic;                               --!< AXI4-Lite write response ready.
    s_axi_araddr  : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< AXI4-Lite read address.
    s_axi_arprot  : in    std_logic_vector(2 downto 0);            --!< AXI4-Lite read protection.
    s_axi_arvalid : in    std_logic;                               --!< AXI4-Lite read address valid.
    s_axi_arready : out   std_logic;                               --!< AXI4-Lite read address ready.
    s_axi_rdata   : out   std_logic_vector(31 downto 0);           --!< AXI4-Lite read data.
    s_axi_rresp   : out   std_logic_vector(1 downto 0);            --!< AXI4-Lite read response.
    s_axi_rvalid  : out   std_logic;                               --!< AXI4-Lite read data valid.
    s_axi_rready  : in    std_logic;                               --!< AXI4-Lite read data ready.
    --! @}

    --! @name RgGen Native CSR Master Interface
    --! @{
    csr_valid_o  : out   std_logic;                               --!< Native CSR request valid.
    csr_access_o : out   std_logic_vector(1 downto 0);            --!< Native CSR access ("10"=Read, "11"=Write).
    csr_addr_o   : out   std_logic_vector(G_ADDR_W - 1 downto 0); --!< Native CSR byte address.
    csr_wdata_o  : out   std_logic_vector(31 downto 0);           --!< Native CSR write data.
    csr_wstrb_o  : out   std_logic_vector(3 downto 0);            --!< Native CSR byte write strobes.
    csr_ready_i  : in    std_logic;                               --!< Native CSR 1-cycle completion ready pulse.
    csr_status_i : in    std_logic_vector(1 downto 0);            --!< Native CSR response status ("00"=OKAY).
    csr_rdata_i  : in    std_logic_vector(31 downto 0)            --!< Native CSR read data.
  --! @}
  );
end entity axil_to_csr;

architecture rtl of axil_to_csr is

  constant C_CSR_READ  : std_logic_vector(1 downto 0) := "10";
  constant C_CSR_WRITE : std_logic_vector(1 downto 0) := "11";

  type t_state is (ST_IDLE, ST_WAIT_WR, ST_WAIT_RD);

  -- Registered FSM and arbitration state
  signal r_state       : t_state;
  signal r_last_was_wr : std_logic;

  -- Independent AXI4-Lite input channel buffers
  signal r_aw_valid : std_logic;
  signal r_aw_addr  : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_w_valid  : std_logic;
  signal r_w_data   : std_logic_vector(31 downto 0);
  signal r_w_strb   : std_logic_vector(3 downto 0);
  signal r_ar_valid : std_logic;
  signal r_ar_addr  : std_logic_vector(G_ADDR_W - 1 downto 0);

  -- Registered AXI4-Lite response channels
  signal r_bvalid : std_logic;
  signal r_bresp  : std_logic_vector(1 downto 0);
  signal r_rvalid : std_logic;
  signal r_rdata  : std_logic_vector(31 downto 0);
  signal r_rresp  : std_logic_vector(1 downto 0);

  -- Registered Native CSR master outputs
  signal r_csr_valid  : std_logic;
  signal r_csr_access : std_logic_vector(1 downto 0);
  signal r_csr_addr   : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_csr_wdata  : std_logic_vector(31 downto 0);
  signal r_csr_wstrb  : std_logic_vector(3 downto 0);

  -- Internal arbitration qualifiers
  signal w_wr_ready : std_logic;
  signal w_rd_ready : std_logic;

begin

  -- Purely registered AXI4-Lite ready outputs (zero valid-to-ready loops)
  s_axi_awready <= not r_aw_valid;
  s_axi_wready  <= not r_w_valid;
  s_axi_arready <= not r_ar_valid;

  -- Registered AXI4-Lite response outputs
  s_axi_bvalid <= r_bvalid;
  s_axi_bresp  <= r_bresp;
  s_axi_rvalid <= r_rvalid;
  s_axi_rdata  <= r_rdata;
  s_axi_rresp  <= r_rresp;

  -- Registered Native CSR master outputs
  csr_valid_o  <= r_csr_valid;
  csr_access_o <= r_csr_access;
  csr_addr_o   <= r_csr_addr;
  csr_wdata_o  <= r_csr_wdata;
  csr_wstrb_o  <= r_csr_wstrb;

  -- Ready to launch write or read when input buffers are full and response buffer is free
  w_wr_ready <= r_aw_valid and r_w_valid and (not r_bvalid);
  w_rd_ready <= r_ar_valid and (not r_rvalid);

  p_axil_bridge : process (aclk) is
  begin
    if (rising_edge(aclk)) then
      if (aresetn = '0') then
        r_state       <= ST_IDLE;
        r_last_was_wr <= '0';
        r_aw_valid    <= '0';
        r_aw_addr     <= (others => '0');
        r_w_valid     <= '0';
        r_w_data      <= (others => '0');
        r_w_strb      <= (others => '0');
        r_ar_valid    <= '0';
        r_ar_addr     <= (others => '0');
        r_bvalid      <= '0';
        r_bresp       <= (others => '0');
        r_rvalid      <= '0';
        r_rdata       <= (others => '0');
        r_rresp       <= (others => '0');
        r_csr_valid   <= '0';
        r_csr_access  <= C_CSR_READ;
        r_csr_addr    <= (others => '0');
        r_csr_wdata   <= (others => '0');
        r_csr_wstrb   <= (others => '0');
      else
        -- Latch incoming AW, W, and AR channels independently whenever buffer is empty
        if ((r_aw_valid = '0') and (s_axi_awvalid = '1')) then
          r_aw_valid <= '1';
          r_aw_addr  <= s_axi_awaddr;
        end if;

        if ((r_w_valid = '0') and (s_axi_wvalid = '1')) then
          r_w_valid <= '1';
          r_w_data  <= s_axi_wdata;
          r_w_strb  <= s_axi_wstrb;
        end if;

        if ((r_ar_valid = '0') and (s_axi_arvalid = '1')) then
          r_ar_valid <= '1';
          r_ar_addr  <= s_axi_araddr;
        end if;

        -- Clear response channels once accepted by AXI4-Lite master
        if ((r_bvalid = '1') and (s_axi_bready = '1')) then
          r_bvalid <= '0';
        end if;

        if ((r_rvalid = '1') and (s_axi_rready = '1')) then
          r_rvalid <= '0';
        end if;

        -- Native CSR request/response FSM with round-robin read/write arbitration
        case r_state is
          when ST_IDLE =>
            if ((w_wr_ready = '1') and ((w_rd_ready = '0') or (r_last_was_wr = '0'))) then
              r_aw_valid    <= '0';
              r_w_valid     <= '0';
              r_csr_valid   <= '1';
              r_csr_access  <= C_CSR_WRITE;
              r_csr_addr    <= r_aw_addr;
              r_csr_wdata   <= r_w_data;
              r_csr_wstrb   <= r_w_strb;
              r_last_was_wr <= '1';
              r_state       <= ST_WAIT_WR;
            elsif (w_rd_ready = '1') then
              r_ar_valid    <= '0';
              r_csr_valid   <= '1';
              r_csr_access  <= C_CSR_READ;
              r_csr_addr    <= r_ar_addr;
              r_csr_wdata   <= (others => '0');
              r_csr_wstrb   <= (others => '0');
              r_last_was_wr <= '0';
              r_state       <= ST_WAIT_RD;
            end if;
          when ST_WAIT_WR =>
            if (csr_ready_i = '1') then
              r_csr_valid <= '0';
              r_bvalid    <= '1';
              r_bresp     <= csr_status_i;
              r_state     <= ST_IDLE;
            end if;
          when ST_WAIT_RD =>
            if (csr_ready_i = '1') then
              r_csr_valid <= '0';
              r_rvalid    <= '1';
              r_rdata     <= csr_rdata_i;
              r_rresp     <= csr_status_i;
              r_state     <= ST_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process p_axil_bridge;

end architecture rtl;
