--! @file wb_to_axil_bridge.vhd
--! @brief Wishbone B4 slave to AXI4-Lite master control-plane protocol bridge.
--! @details Translates 32-bit Wishbone B4 classic and pipelined slave accesses
--!          (including wb_sel_i byte strobes and wb_err_o error reporting) into
--!          single-beat AXI4-Lite master transactions. Handles mid-transfer
--!          wb_cyc_i deassertion cleanly by draining the in-flight AXI4-Lite
--!          transaction without emitting a spurious wb_ack_o or wb_err_o pulse.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Synchronous Wishbone B4 slave to AXI4-Lite master bridge.
entity wb_to_axil_bridge is
  generic (
    G_ADDR_W : positive := 8 --!< Byte address width in bits for Wishbone B4 and AXI4-Lite.
  );
  port (
    wb_clk_i : in    std_logic; --!< Shared Wishbone B4 and AXI4-Lite clock.
    wb_rst_i : in    std_logic; --!< Active-high synchronous reset.

    --! @name Wishbone B4 Slave Interface (Classic and Pipelined Compatible)
    --! @{
    wb_cyc_i   : in    std_logic;                               --!< Wishbone bus cycle active.
    wb_stb_i   : in    std_logic;                               --!< Wishbone transfer strobe.
    wb_we_i    : in    std_logic;                               --!< Wishbone write ('1') or read ('0').
    wb_adr_i   : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< Wishbone byte address.
    wb_dat_i   : in    std_logic_vector(31 downto 0);           --!< Wishbone write data.
    wb_sel_i   : in    std_logic_vector(3 downto 0);            --!< Wishbone byte lane selects.
    wb_stall_o : out   std_logic;                               --!< Wishbone pipelined stall indicator.
    wb_ack_o   : out   std_logic;                               --!< Wishbone normal completion acknowledge.
    wb_err_o   : out   std_logic;                               --!< Wishbone error completion response.
    wb_dat_o   : out   std_logic_vector(31 downto 0);           --!< Wishbone read data.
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
end entity wb_to_axil_bridge;

architecture rtl of wb_to_axil_bridge is

  type t_state is (ST_IDLE, ST_WR_WAIT, ST_RD_WAIT);

  signal r_state       : t_state;
  signal r_addr        : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_wdata       : std_logic_vector(31 downto 0);
  signal r_wstrb       : std_logic_vector(3 downto 0);
  signal r_awvalid     : std_logic;
  signal r_wvalid      : std_logic;
  signal r_bready      : std_logic;
  signal r_arvalid     : std_logic;
  signal r_rready      : std_logic;
  signal r_ack         : std_logic;
  signal r_err         : std_logic;
  signal r_dat_o       : std_logic_vector(31 downto 0);
  signal r_cyc_aborted : std_logic;

begin

  -- Stall while busy or during the 1-cycle ACK/ERR pulse so both classic and
  -- pipelined Wishbone B4 masters never re-trigger the completed request.
  wb_stall_o <= '0' when ((r_state = ST_IDLE) and (r_ack = '0') and (r_err = '0')) else
                '1';
  wb_ack_o   <= r_ack;
  wb_err_o   <= r_err;
  wb_dat_o   <= r_dat_o;

  -- Registered AXI4-Lite master outputs
  m_axi_awaddr  <= r_addr;
  m_axi_awprot  <= "000";
  m_axi_awvalid <= r_awvalid;
  m_axi_wdata   <= r_wdata;
  m_axi_wstrb   <= r_wstrb;
  m_axi_wvalid  <= r_wvalid;
  m_axi_bready  <= r_bready;
  m_axi_araddr  <= r_addr;
  m_axi_arprot  <= "000";
  m_axi_arvalid <= r_arvalid;
  m_axi_rready  <= r_rready;

  --! Main synchronous Wishbone B4-to-AXI4-Lite translation FSM.
  p_fsm : process (wb_clk_i) is
  begin
    if (rising_edge(wb_clk_i)) then
      if (wb_rst_i = '1') then
        r_state       <= ST_IDLE;
        r_addr        <= (others => '0');
        r_wdata       <= (others => '0');
        r_wstrb       <= (others => '0');
        r_awvalid     <= '0';
        r_wvalid      <= '0';
        r_bready      <= '0';
        r_arvalid     <= '0';
        r_rready      <= '0';
        r_ack         <= '0';
        r_err         <= '0';
        r_dat_o       <= (others => '0');
        r_cyc_aborted <= '0';
      else
        r_ack <= '0';
        r_err <= '0';

        case r_state is
          when ST_IDLE =>
            r_cyc_aborted <= '0';
            if ((r_ack = '0') and (r_err = '0') and (wb_cyc_i = '1') and (wb_stb_i = '1')) then
              r_addr <= wb_adr_i;
              if (wb_we_i = '1') then
                r_wdata   <= wb_dat_i;
                r_wstrb   <= wb_sel_i;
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
            if (wb_cyc_i = '0') then
              r_cyc_aborted <= '1';
            end if;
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
              if ((wb_cyc_i = '1') and (r_cyc_aborted = '0')) then
                if (m_axi_bresp /= "00") then
                  r_err <= '1';
                else
                  r_ack <= '1';
                end if;
              end if;
              r_cyc_aborted <= '0';
              r_state       <= ST_IDLE;
            end if;
          when ST_RD_WAIT =>
            if (wb_cyc_i = '0') then
              r_cyc_aborted <= '1';
            end if;
            if ((r_arvalid = '1') and (m_axi_arready = '1')) then
              r_arvalid <= '0';
            end if;
            if ((r_rready = '1') and (m_axi_rvalid = '1')) then
              r_arvalid <= '0';
              r_rready  <= '0';
              r_dat_o   <= m_axi_rdata;
              if ((wb_cyc_i = '1') and (r_cyc_aborted = '0')) then
                if (m_axi_rresp /= "00") then
                  r_err <= '1';
                else
                  r_ack <= '1';
                end if;
              end if;
              r_cyc_aborted <= '0';
              r_state       <= ST_IDLE;
            end if;
          when others =>
            r_state       <= ST_IDLE;
            r_awvalid     <= '0';
            r_wvalid      <= '0';
            r_bready      <= '0';
            r_arvalid     <= '0';
            r_rready      <= '0';
            r_cyc_aborted <= '0';
        end case;
      end if;
    end if;
  end process p_fsm;

end architecture rtl;
