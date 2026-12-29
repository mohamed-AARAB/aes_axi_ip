--! @file stream_fork.vhd
--! @brief AXI4-Stream 1-to-N handshake broadcaster (stream fork).
--! @details Broadcasts each incoming valid/ready beat to NUM_OUTPUTS downstream
--!          branches independently. Tracks per-branch completion in r_sent so
--!          faster branches do not re-receive the same beat while slower
--!          branches are backpressured. Upstream in_ready is computed solely
--!          from r_sent and out_ready (independent of in_valid) to prevent
--!          combinational valid-to-ready loops.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Handshake-only 1-to-N stream fork (data signals fan out in parallel).
entity stream_fork is
  generic (
    NUM_OUTPUTS : positive := 2 --!< Number of independent downstream output branches.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Upstream Input Handshake
    --! @{
    in_valid : in    std_logic; --!< Upstream valid signal.
    in_ready : out   std_logic; --!< Upstream ready signal (independent of in_valid).
    --! @}

    --! @name Downstream Output Handshakes
    --! @{
    out_valid : out   std_logic_vector(NUM_OUTPUTS - 1 downto 0); --!< Per-branch output valid vector.
    out_ready : in    std_logic_vector(NUM_OUTPUTS - 1 downto 0)  --!< Per-branch output ready vector.
  --! @}
  );
end entity stream_fork;

architecture rtl of stream_fork is

  -- Tracks which branches have already consumed the current input beat
  signal r_sent         : std_logic_vector(NUM_OUTPUTS - 1 downto 0);
  signal w_out_valid    : std_logic_vector(NUM_OUTPUTS - 1 downto 0);
  signal w_branch_ready : std_logic_vector(NUM_OUTPUTS - 1 downto 0);
  signal w_branch_done  : std_logic_vector(NUM_OUTPUTS - 1 downto 0);
  signal w_all_ready    : std_logic;

begin

  -- Generate per-branch valid, readiness, and completion status
  gen_branches : for i in 0 to NUM_OUTPUTS - 1 generate
    -- Assert valid only if input is valid and this branch hasn't taken it yet
    w_out_valid(i) <= in_valid and (not r_sent(i));

    -- Branch can complete on this cycle if it already fired earlier OR is ready now
    w_branch_ready(i) <= r_sent(i) or out_ready(i);

    -- Branch actually fired (used to latch partial completions while stalled)
    w_branch_done(i) <= r_sent(i) or (w_out_valid(i) and out_ready(i));
  end generate gen_branches;

  out_valid <= w_out_valid;

  -- Upstream ready is independent of in_valid to avoid combinational valid->ready loops
  w_all_ready <= '1' when (w_branch_ready = (w_branch_ready'range => '1')) else
                 '0';
  in_ready    <= w_all_ready;

  -- Update per-branch completion state
  p_main : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        r_sent <= (others => '0');
      elsif (in_valid = '1') then
        if (w_all_ready = '1') then
          -- Entire beat transferred to all branches; clear tracking for next beat
          r_sent <= (others => '0');
        else
          -- Latch branches that fired on this cycle while waiting on slower ones
          r_sent <= w_branch_done;
        end if;
      end if;
    end if;
  end process p_main;

end architecture rtl;
