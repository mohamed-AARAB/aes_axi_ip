--! @file apb4_to_csr.vhd
--! @brief 0-wait-state AMBA APB4 slave to RgGen Native CSR master adapter.
--! @details Launches the Native CSR transaction during the APB4 SETUP phase
--!          (`psel = '1' and penable = '0'`) so RgGen's registered
--!          `csr_ready_i` arrives on the very next ACCESS cycle
--!          (`psel = '1' and penable = '1'`), achieving 0-wait-state APB4
--!          transfers including back-to-back accesses without double-triggering
--!          W1TRG registers. Also supports arbitrary CSR wait states cleanly.
library ieee;
use ieee.std_logic_1164.all;

--! @brief AMBA APB4 slave to RgGen Native CSR master bridge.
entity apb4_to_csr is
  generic (
    G_ADDR_W : positive := 8 --!< Address bus width in bits.
  );
  port (
    pclk    : in    std_logic; --!< Shared APB4 and CSR clock.
    presetn : in    std_logic; --!< Active-low synchronous reset.

    --! @name AMBA APB4 Slave Interface
    --! @{
    psel    : in    std_logic;                               --!< APB4 slave select.
    penable : in    std_logic;                               --!< APB4 enable (ACCESS phase indicator).
    pwrite  : in    std_logic;                               --!< APB4 direction ('1'=Write, '0'=Read).
    paddr   : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< APB4 byte address.
    pwdata  : in    std_logic_vector(31 downto 0);           --!< APB4 write data.
    pstrb   : in    std_logic_vector(3 downto 0);            --!< APB4 write byte strobes.
    pprot   : in    std_logic_vector(2 downto 0);            --!< APB4 protection attributes.
    pready  : out   std_logic;                               --!< APB4 transfer ready.
    prdata  : out   std_logic_vector(31 downto 0);           --!< APB4 read data.
    pslverr : out   std_logic;                               --!< APB4 slave error response.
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
end entity apb4_to_csr;

architecture rtl of apb4_to_csr is

  constant C_CSR_READ  : std_logic_vector(1 downto 0) := "10";
  constant C_CSR_WRITE : std_logic_vector(1 downto 0) := "11";
  constant C_CSR_OKAY  : std_logic_vector(1 downto 0) := "00";

  -- Registered transaction tracking (handles wait states and stretched SETUP safely)
  signal r_active   : std_logic;
  signal r_rsp_held : std_logic;
  signal r_rsp_data : std_logic_vector(31 downto 0);
  signal r_rsp_err  : std_logic;

  -- Combinational phase decode and response gating
  signal w_setup           : std_logic;
  signal w_access          : std_logic;
  signal w_launch          : std_logic;
  signal w_pready          : std_logic;
  signal w_csr_err         : std_logic;
  signal w_csr_rdata_gated : std_logic_vector(31 downto 0);

begin

  w_setup  <= psel and (not penable);
  w_access <= psel and penable;
  w_launch <= w_setup and (not r_active);
  w_pready <= csr_ready_i or r_rsp_held;

  w_csr_err         <= '1' when ((csr_ready_i = '1') and (csr_status_i /= C_CSR_OKAY)) else
                       '0';
  w_csr_rdata_gated <= csr_rdata_i when (csr_ready_i = '1') else
                       (others => '0');

  -- Assert csr_valid_o on SETUP and hold through the cycle csr_ready_i pulses high
  csr_valid_o  <= psel and (w_launch or (r_active and (not r_rsp_held)));
  csr_access_o <= C_CSR_WRITE when (pwrite = '1') else
                  C_CSR_READ;
  csr_addr_o   <= paddr;
  csr_wdata_o  <= pwdata;
  csr_wstrb_o  <= pstrb when (pwrite = '1') else
                  (others => '0');

  -- Purely registered/held response path to APB4 (zero combinational valid-to-ready loop)
  pready  <= w_pready;
  prdata  <= r_rsp_data when (r_rsp_held = '1') else
             w_csr_rdata_gated;
  pslverr <= r_rsp_err when (r_rsp_held = '1') else
             w_csr_err;

  p_apb4_ctrl : process (pclk) is
  begin
    if (rising_edge(pclk)) then
      if (presetn = '0') then
        r_active   <= '0';
        r_rsp_held <= '0';
        r_rsp_data <= (others => '0');
        r_rsp_err  <= '0';
      elsif (psel = '0') then
        r_active   <= '0';
        r_rsp_held <= '0';
      elsif ((w_access = '1') and (w_pready = '1')) then
        -- ACCESS phase completed; ready immediately for back-to-back SETUP on next cycle
        r_active   <= '0';
        r_rsp_held <= '0';
      else
        if (w_launch = '1') then
          r_active <= '1';
        end if;

        -- Hold response if csr_ready_i completes before ACCESS phase is active
        if ((r_active = '1') and (csr_ready_i = '1') and (w_access = '0')) then
          r_rsp_held <= '1';
          r_rsp_data <= csr_rdata_i;
          r_rsp_err  <= w_csr_err;
        end if;
      end if;
    end if;
  end process p_apb4_ctrl;

end architecture rtl;
