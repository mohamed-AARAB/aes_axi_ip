--! @file stream_join.vhd
--! @brief Combinational 2-to-1 valid/ready stream synchronizer (joiner).
--! @details Advances both upstream streams (A and B) in lockstep only when
--!          both inputs are valid and the downstream consumer is ready.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Pure combinational 2-input handshake joiner.
entity stream_join is
  port (
    s_a_valid   : in    std_logic; --!< Upstream stream A valid.
    s_a_ready   : out   std_logic; --!< Upstream stream A ready.
    s_b_valid   : in    std_logic; --!< Upstream stream B valid.
    s_b_ready   : out   std_logic; --!< Upstream stream B ready.
    m_out_valid : out   std_logic; --!< Joined output valid (s_a_valid and s_b_valid).
    m_out_ready : in    std_logic  --!< Downstream ready handshake.
  );
end entity stream_join;

architecture rtl of stream_join is
begin
  m_out_valid <= s_a_valid and s_b_valid;
  s_a_ready   <= s_b_valid and m_out_ready;
  s_b_ready   <= s_a_valid and m_out_ready;
end architecture rtl;
