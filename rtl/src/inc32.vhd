--! @file inc32.vhd
--! @brief NIST SP 800-38D 32-bit modulo counter block generator (inc_32).
--! @details Loads an initial 128-bit counter block (ICB) and emits it as the
--!          first output beat, then increments only the least-significant
--!          32 bits modulo 2^32 on each subsequent increment handshake while
--!          leaving the upper 96 bits unchanged.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Streaming 128-bit counter incrementing the lower 32 bits modulo 2^32.
--! @details Load and increment requests are qualified by ready_o = '1'.
--!          When both load_valid_i and inc_valid_i are asserted, load takes
--!          precedence over increment.
entity inc32 is
  port (
    clk             : in    std_logic;                      --!< System clock.
    rst             : in    std_logic;                      --!< Active-high synchronous reset.
    load_data_i     : in    std_logic_vector(127 downto 0); --!< Initial 128-bit big-endian counter block (ICB).
    load_valid_i    : in    std_logic;                      --!< Load request when ready_o='1' (priority over inc).
    inc_valid_i     : in    std_logic;                      --!< Increment request; accepted when ready_o = '1'.
    ready_o         : out   std_logic;                      --!< High when ready to accept a load or increment.
    count_out_data  : out   std_logic_vector(127 downto 0); --!< Current 128-bit counter output stream data.
    count_out_valid : out   std_logic;                      --!< Output stream valid handshake.
    count_out_ready : in    std_logic                       --!< Output stream ready handshake.
  );
end entity inc32;

architecture rtl of inc32 is

  signal w_ready : std_logic;

  signal r_count_out_valid : std_logic;

  signal r_counter : std_logic_vector(127 downto 0);

begin

  w_ready <= count_out_ready or (not r_count_out_valid);
  ready_o <= w_ready;

  count_out_data  <= r_counter;
  count_out_valid <= r_count_out_valid;

  p_main : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_count_out_valid <= '0';
        r_counter         <= (others => '0');
      elsif (load_valid_i = '1' and w_ready = '1') then
        r_count_out_valid <= '1';
        -- Load the initial value of the counter
        r_counter <= load_data_i;
      elsif (inc_valid_i = '1' and w_ready = '1') then
        r_count_out_valid <= '1';
        -- Increment the first 32 bits (LSB)
        r_counter <= r_counter(127 downto 32) & std_logic_vector(unsigned(r_counter(31 downto 0)) + 1);
      elsif (count_out_ready = '1' and r_count_out_valid = '1') then
        r_count_out_valid <= '0';
      end if;
    end if;
  end process p_main;

end architecture rtl;
