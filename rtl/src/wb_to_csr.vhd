--! @file wb_to_csr.vhd
--! @brief 1-hop Wishbone B4 slave to RgGen Native CSR master adapter.
--! @details Supports both Wishbone B4 Pipelined (`wb_stall_o` flow control)
--!          and Wishbone B4 Classic masters. Accepts a request on
--!          `wb_cyc_i and wb_stb_i` when idle (`wb_stall_o = '0'`), holds the
--!          Native CSR request valid until `csr_ready_i = '1'`, and pulses
--!          `wb_ack_o` or `wb_err_o` for 1 cycle with `wb_dat_o` driven from
--!          `csr_rdata_i`.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Wishbone B4 slave to RgGen Native CSR master bridge.
entity wb_to_csr is
  generic (
    G_ADDR_W : positive := 8 --!< Address bus width in bits.
  );
  port (
    wb_clk_i : in    std_logic; --!< Shared Wishbone and CSR clock.
    wb_rst_i : in    std_logic; --!< Active-high synchronous reset.

    --! @name Wishbone B4 Slave Interface
    --! @{
    wb_cyc_i   : in    std_logic;                               --!< Wishbone bus cycle active.
    wb_stb_i   : in    std_logic;                               --!< Wishbone strobe (request valid).
    wb_we_i    : in    std_logic;                               --!< Wishbone write enable ('1'=Write, '0'=Read).
    wb_adr_i   : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< Wishbone byte address.
    wb_dat_i   : in    std_logic_vector(31 downto 0);           --!< Wishbone write data.
    wb_sel_i   : in    std_logic_vector(3 downto 0);            --!< Wishbone byte select strobes.
    wb_stall_o : out   std_logic;                               --!< Wishbone pipelined stall ('0'=Idle, '1'=Busy).
    wb_ack_o   : out   std_logic;                               --!< Wishbone 1-cycle normal acknowledge pulse.
    wb_err_o   : out   std_logic;                               --!< Wishbone 1-cycle error response pulse.
    wb_dat_o   : out   std_logic_vector(31 downto 0);           --!< Wishbone read data.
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
end entity wb_to_csr;

architecture rtl of wb_to_csr is

  constant C_CSR_READ  : std_logic_vector(1 downto 0) := "10";
  constant C_CSR_WRITE : std_logic_vector(1 downto 0) := "11";
  constant C_CSR_OKAY  : std_logic_vector(1 downto 0) := "00";

  type t_state is (ST_IDLE, ST_BUSY);

  -- Registered FSM and Native CSR master outputs
  signal r_state      : t_state;
  signal r_csr_valid  : std_logic;
  signal r_csr_access : std_logic_vector(1 downto 0);
  signal r_csr_addr   : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_csr_wdata  : std_logic_vector(31 downto 0);
  signal r_csr_wstrb  : std_logic_vector(3 downto 0);

  -- Completion qualifier
  signal w_done : std_logic;

begin

  -- Purely registered stall output (zero combinational valid-to-ready loop)
  wb_stall_o <= '0' when (r_state = ST_IDLE) else
                '1';

  w_done   <= '1' when ((r_state = ST_BUSY) and (csr_ready_i = '1')) else
              '0';
  wb_ack_o <= '1' when ((w_done = '1') and (wb_cyc_i = '1') and (csr_status_i = C_CSR_OKAY)) else
              '0';
  wb_err_o <= '1' when ((w_done = '1') and (wb_cyc_i = '1') and (csr_status_i /= C_CSR_OKAY)) else
              '0';
  wb_dat_o <= csr_rdata_i when (w_done = '1') else
              (others => '0');

  -- Registered Native CSR master outputs
  csr_valid_o  <= r_csr_valid;
  csr_access_o <= r_csr_access;
  csr_addr_o   <= r_csr_addr;
  csr_wdata_o  <= r_csr_wdata;
  csr_wstrb_o  <= r_csr_wstrb;

  p_wb_bridge : process (wb_clk_i) is
  begin
    if (rising_edge(wb_clk_i)) then
      if (wb_rst_i = '1') then
        r_state      <= ST_IDLE;
        r_csr_valid  <= '0';
        r_csr_access <= C_CSR_READ;
        r_csr_addr   <= (others => '0');
        r_csr_wdata  <= (others => '0');
        r_csr_wstrb  <= (others => '0');
      else
        case r_state is
          when ST_IDLE =>
            if ((wb_cyc_i = '1') and (wb_stb_i = '1')) then
              r_csr_valid <= '1';
              r_csr_addr  <= wb_adr_i;
              r_csr_wdata <= wb_dat_i;
              if (wb_we_i = '1') then
                r_csr_access <= C_CSR_WRITE;
                r_csr_wstrb  <= wb_sel_i;
              else
                r_csr_access <= C_CSR_READ;
                r_csr_wstrb  <= (others => '0');
              end if;
              r_state <= ST_BUSY;
            end if;
          when ST_BUSY =>
            if (csr_ready_i = '1') then
              r_csr_valid <= '0';
              r_state     <= ST_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process p_wb_bridge;

end architecture rtl;
