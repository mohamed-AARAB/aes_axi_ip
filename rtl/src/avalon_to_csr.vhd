--! @file avalon_to_csr.vhd
--! @brief 1-hop Intel Avalon-MM slave to RgGen Native CSR master adapter.
--! @details Accepts Avalon-MM read and write requests on the rising clock edge
--!          when idle (`avm_waitrequest_o = '0'`), asserts `avm_waitrequest_o`
--!          while the Native CSR transaction is in flight, pulses
--!          `avm_readdatavalid_o` for 1 cycle with `avm_readdata_o` on read
--!          completion, and drives `avm_response_o` from `csr_status_i`.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Intel Avalon-MM slave to RgGen Native CSR master bridge.
entity avalon_to_csr is
  generic (
    G_ADDR_W : positive := 8 --!< Address bus width in bits.
  );
  port (
    clk   : in    std_logic; --!< Shared Avalon-MM and CSR clock.
    rst_n : in    std_logic; --!< Active-low synchronous reset.

    --! @name Intel Avalon-MM Slave Interface
    --! @{
    avm_read_i          : in    std_logic;                               --!< Avalon-MM read request.
    avm_write_i         : in    std_logic;                               --!< Avalon-MM write request.
    avm_addr_i          : in    std_logic_vector(G_ADDR_W - 1 downto 0); --!< Avalon-MM byte address.
    avm_writedata_i     : in    std_logic_vector(31 downto 0);           --!< Avalon-MM write data.
    avm_byteenable_i    : in    std_logic_vector(3 downto 0);            --!< Avalon-MM byte enable strobes.
    avm_waitrequest_o   : out   std_logic;                               --!< Avalon-MM wait request ('0'=Idle).
    avm_readdata_o      : out   std_logic_vector(31 downto 0);           --!< Avalon-MM read data.
    avm_readdatavalid_o : out   std_logic;                               --!< Avalon-MM 1-cycle read data valid.
    avm_response_o      : out   std_logic_vector(1 downto 0);            --!< Avalon-MM response ("00"=OKAY).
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
end entity avalon_to_csr;

architecture rtl of avalon_to_csr is

  constant C_CSR_READ  : std_logic_vector(1 downto 0) := "10";
  constant C_CSR_WRITE : std_logic_vector(1 downto 0) := "11";
  constant C_CSR_OKAY  : std_logic_vector(1 downto 0) := "00";

  type t_state is (ST_IDLE, ST_WAIT_WR, ST_WAIT_RD);

  -- Registered FSM, response status, and Native CSR master outputs
  signal r_state      : t_state;
  signal r_response   : std_logic_vector(1 downto 0);
  signal r_csr_valid  : std_logic;
  signal r_csr_access : std_logic_vector(1 downto 0);
  signal r_csr_addr   : std_logic_vector(G_ADDR_W - 1 downto 0);
  signal r_csr_wdata  : std_logic_vector(31 downto 0);
  signal r_csr_wstrb  : std_logic_vector(3 downto 0);

  -- Completion qualifiers
  signal w_rd_done : std_logic;
  signal w_wr_done : std_logic;

begin

  -- Purely registered waitrequest output (zero combinational valid-to-ready loop)
  avm_waitrequest_o <= '0' when (r_state = ST_IDLE) else
                       '1';

  w_rd_done <= '1' when ((r_state = ST_WAIT_RD) and (csr_ready_i = '1')) else
               '0';
  w_wr_done <= '1' when ((r_state = ST_WAIT_WR) and (csr_ready_i = '1')) else
               '0';

  avm_readdatavalid_o <= w_rd_done;
  avm_readdata_o      <= csr_rdata_i when (w_rd_done = '1') else
                         (others => '0');
  avm_response_o      <= csr_status_i when ((w_rd_done = '1') or (w_wr_done = '1')) else
                         r_response;

  -- Registered Native CSR master outputs
  csr_valid_o  <= r_csr_valid;
  csr_access_o <= r_csr_access;
  csr_addr_o   <= r_csr_addr;
  csr_wdata_o  <= r_csr_wdata;
  csr_wstrb_o  <= r_csr_wstrb;

  p_avalon_bridge : process (clk) is
  begin
    if (rising_edge(clk)) then
      if (rst_n = '0') then
        r_state      <= ST_IDLE;
        r_response   <= C_CSR_OKAY;
        r_csr_valid  <= '0';
        r_csr_access <= C_CSR_READ;
        r_csr_addr   <= (others => '0');
        r_csr_wdata  <= (others => '0');
        r_csr_wstrb  <= (others => '0');
      else
        case r_state is
          when ST_IDLE =>
            if (avm_write_i = '1') then
              r_csr_valid  <= '1';
              r_csr_access <= C_CSR_WRITE;
              r_csr_addr   <= avm_addr_i;
              r_csr_wdata  <= avm_writedata_i;
              r_csr_wstrb  <= avm_byteenable_i;
              r_state      <= ST_WAIT_WR;
            elsif (avm_read_i = '1') then
              r_csr_valid  <= '1';
              r_csr_access <= C_CSR_READ;
              r_csr_addr   <= avm_addr_i;
              r_csr_wdata  <= (others => '0');
              r_csr_wstrb  <= (others => '0');
              r_state      <= ST_WAIT_RD;
            end if;
          when ST_WAIT_WR =>
            if (csr_ready_i = '1') then
              r_csr_valid <= '0';
              r_response  <= csr_status_i;
              r_state     <= ST_IDLE;
            end if;
          when ST_WAIT_RD =>
            if (csr_ready_i = '1') then
              r_csr_valid <= '0';
              r_response  <= csr_status_i;
              r_state     <= ST_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process p_avalon_bridge;

end architecture rtl;
