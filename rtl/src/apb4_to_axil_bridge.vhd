--! @file apb4_to_axil_bridge.vhd
--! @brief AMBA APB4 slave to AXI4-Lite master control-plane protocol bridge.
--! @details Translates 32-bit AMBA APB4 read and write transactions (including
--!          PSTRB byte strobes, PPROT protection attributes, and PSLVERR error
--!          propagation) into single-beat AXI4-Lite master transactions using a
--!          fully registered synchronous FSM with zero combinational valid/ready
--!          paths.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Synchronous AMBA APB4 slave to AXI4-Lite master bridge.
entity apb4_to_axil_bridge is
  generic (
    G_ADDR_W : positive := 8 --!< Byte address width in bits for APB4 and AXI4-Lite.
  );
  port (
    pclk    : in    std_logic; --!< Shared APB4 and AXI4-Lite clock.
    presetn : in    std_logic; --!< Active-low synchronous reset.

    --! @name AMBA APB4 Slave Interface
    --! @{
    psel    : in    std_logic;                               --!< APB4 slave select.
    penable : in    std_logic;                               --!< APB4 access phase enable.
    pwrite  : in    std_logic;                               --!< APB4 write ('1') or read ('0').
    paddr   : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< APB4 byte address.
    pwdata  : in    std_logic_vector(31 downto 0);           --!< APB4 write data.
    pstrb   : in    std_logic_vector(3 downto 0);            --!< APB4 write byte strobes.
    pprot   : in    std_logic_vector(2 downto 0);            --!< APB4 protection attributes.
    pready  : out   std_logic;                               --!< APB4 transfer ready.
    prdata  : out   std_logic_vector(31 downto 0);           --!< APB4 read data.
    pslverr : out   std_logic;                               --!< APB4 slave error response.
    --! @}

    --! @name AXI4-Lite Master Interface
    --! @{
    m_axi_awaddr  : out   std_logic_vector(G_ADDR_W - 1 downto 0); --!< AXI4-Lite write address.
    m_axi_awprot  : out   std_logic_vector(2 downto 0);            --!< AXI4-Lite write protection.
    m_axi_awvalid : out   std_logic;                               --!< AXI4-Lite write address valid.
    m_axi_awready : in    std_logic;                               --!< AXI4-Lite write address ready.
    m_axi_wdata   : out   std_logic_vector(31 downto 0);           --!< AXI4-Lite write data.
    m_axi_wstrb   : out   std_logic_vector(3 downto 0);            --!< AXI4-Lite write byte strobes.
    m_axi_wvalid  : out   std_logic;                               --!< AXI4-Lite write data valid.
    m_axi_wready  : in    std_logic;                               --!< AXI4-Lite write data ready.
    m_axi_bresp   : in    std_logic_vector(1 downto 0);            --!< AXI4-Lite write response.
    m_axi_bvalid  : in    std_logic;                               --!< AXI4-Lite write response valid.
    m_axi_bready  : out   std_logic;                               --!< AXI4-Lite write response ready.
    m_axi_araddr  : out   std_logic_vector(G_ADDR_W - 1 downto 0); --!< AXI4-Lite read address.
    m_axi_arprot  : out   std_logic_vector(2 downto 0);            --!< AXI4-Lite read protection.
    m_axi_arvalid : out   std_logic;                               --!< AXI4-Lite read address valid.
    m_axi_arready : in    std_logic;                               --!< AXI4-Lite read address ready.
    m_axi_rdata   : in    std_logic_vector(31 downto 0);           --!< AXI4-Lite read data.
    m_axi_rresp   : in    std_logic_vector(1 downto 0);            --!< AXI4-Lite read response.
    m_axi_rvalid  : in    std_logic;                               --!< AXI4-Lite read data valid.
    m_axi_rready  : out   std_logic                                --!< AXI4-Lite read data ready.
  --! @}
  );
end entity apb4_to_axil_bridge;

architecture rtl of apb4_to_axil_bridge is

  type t_state is (ST_IDLE, ST_WR_WAIT, ST_RD_WAIT, ST_RESP);

  signal r_state   : t_state;
  signal r_addr    : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_prot    : std_logic_vector(2 downto 0);
  signal r_wdata   : std_logic_vector(31 downto 0);
  signal r_wstrb   : std_logic_vector(3 downto 0);
  signal r_awvalid : std_logic;
  signal r_wvalid  : std_logic;
  signal r_bready  : std_logic;
  signal r_arvalid : std_logic;
  signal r_rready  : std_logic;
  signal r_pready  : std_logic;
  signal r_prdata  : std_logic_vector(31 downto 0);
  signal r_pslverr : std_logic;

begin

  -- Registered APB4 outputs
  pready  <= r_pready;
  prdata  <= r_prdata;
  pslverr <= r_pslverr;

  -- Registered AXI4-Lite master outputs
  m_axi_awaddr  <= r_addr;
  m_axi_awprot  <= r_prot;
  m_axi_awvalid <= r_awvalid;
  m_axi_wdata   <= r_wdata;
  m_axi_wstrb   <= r_wstrb;
  m_axi_wvalid  <= r_wvalid;
  m_axi_bready  <= r_bready;
  m_axi_araddr  <= r_addr;
  m_axi_arprot  <= r_prot;
  m_axi_arvalid <= r_arvalid;
  m_axi_rready  <= r_rready;

  --! Main synchronous APB4-to-AXI4-Lite translation FSM.
  p_fsm : process (pclk) is
  begin
    if (rising_edge(pclk)) then
      if (presetn = '0') then
        r_state   <= ST_IDLE;
        r_addr    <= (others => '0');
        r_prot    <= (others => '0');
        r_wdata   <= (others => '0');
        r_wstrb   <= (others => '0');
        r_awvalid <= '0';
        r_wvalid  <= '0';
        r_bready  <= '0';
        r_arvalid <= '0';
        r_rready  <= '0';
        r_pready  <= '0';
        r_prdata  <= (others => '0');
        r_pslverr <= '0';
      else
        case r_state is
          when ST_IDLE =>
            r_pready  <= '0';
            r_pslverr <= '0';
            if (psel = '1') then
              r_addr <= paddr;
              r_prot <= pprot;
              if (pwrite = '1') then
                r_wdata   <= pwdata;
                r_wstrb   <= pstrb;
                r_awvalid <= '1';
                r_wvalid  <= '1';
                r_bready  <= '1';
                r_state   <= ST_WR_WAIT;
              else
                r_arvalid <= '1';
                r_rready  <= '1';
                r_state   <= ST_RD_WAIT;
              end if;
            end if;
          when ST_WR_WAIT =>
            if ((r_awvalid = '1') and (m_axi_awready = '1')) then
              r_awvalid <= '0';
            end if;
            if ((r_wvalid = '1') and (m_axi_wready = '1')) then
              r_wvalid <= '0';
            end if;
            if ((r_bready = '1') and (m_axi_bvalid = '1')) then
              r_awvalid <= '0';
              r_wvalid  <= '0';
              r_bready  <= '0';
              if (m_axi_bresp /= "00") then
                r_pslverr <= '1';
              else
                r_pslverr <= '0';
              end if;
              r_pready <= '1';
              r_state  <= ST_RESP;
            end if;
          when ST_RD_WAIT =>
            if ((r_arvalid = '1') and (m_axi_arready = '1')) then
              r_arvalid <= '0';
            end if;
            if ((r_rready = '1') and (m_axi_rvalid = '1')) then
              r_arvalid <= '0';
              r_rready  <= '0';
              r_prdata  <= m_axi_rdata;
              if (m_axi_rresp /= "00") then
                r_pslverr <= '1';
              else
                r_pslverr <= '0';
              end if;
              r_pready <= '1';
              r_state  <= ST_RESP;
            end if;
          when ST_RESP =>
            if ((penable = '1') or (psel = '0')) then
              r_pready  <= '0';
              r_pslverr <= '0';
              r_state   <= ST_IDLE;
            end if;
          when others =>
            r_state   <= ST_IDLE;
            r_awvalid <= '0';
            r_wvalid  <= '0';
            r_bready  <= '0';
            r_arvalid <= '0';
            r_rready  <= '0';
            r_pready  <= '0';
            r_pslverr <= '0';
        end case;
      end if;
    end if;
  end process p_fsm;

end architecture rtl;
