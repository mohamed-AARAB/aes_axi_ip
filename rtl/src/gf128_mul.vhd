--! @file gf128_mul.vhd
--! @brief Configurable NIST SP 800-38D GF(2^128) field multiplier.
--! @details Computes A * B in GF(2^128) modulo P(x) = x^128 + x^7 + x^2 + x + 1
--!          using the NIST SP 800-38D bit-reflected representation (MSB bit 127
--!          is x^0, LSB bit 0 is x^127, reduction constant R = 0xE1 || 0^120).
--!          Processes G_BITS_PER_CYCLE bits of operand A per clock cycle using
--!          pure combinational XOR/shift logic (no vendor primitives, FPGA and
--!          ASIC portable). Setting G_BITS_PER_CYCLE = 16 finishes in 8 cycles
--!          (faster than iterative AES-128); setting 128 yields a 1-cycle
--!          single-beat multiplier suited for a pipelined AES core.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Parameterized streaming GF(2^128) multiplier with lookahead output capture.
entity gf128_mul is
  generic (
    G_BITS_PER_CYCLE : positive := 16 --!< Bits/cycle of operand A (divides 128: 1,2,4,8,16,32,64,128).
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Input Operand Stream
    --! @{
    a_i        : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian operand A (bit 127 = x^0).
    b_i        : in    std_logic_vector(127 downto 0); --!< 128-bit big-endian operand B (bit 127 = x^0).
    in_valid_i : in    std_logic;                      --!< Input operands valid handshake.
    in_ready_o : out   std_logic;                      --!< High when ready to accept a new multiplication.
    --! @}

    --! @name Output Product Stream
    --! @{
    res_o       : out   std_logic_vector(127 downto 0); --!< Registered 128-bit GF(2^128) product A * B.
    out_valid_o : out   std_logic;                      --!< Output product valid handshake.
    out_ready_i : in    std_logic                       --!< Downstream ready handshake.
  --! @}
  );
end entity gf128_mul;

architecture rtl of gf128_mul is

  constant C_CYCLES : positive                       := 128 / G_BITS_PER_CYCLE;
  constant C_R      : std_logic_vector(127 downto 0) := x"e1000000000000000000000000000000";

  --! @brief Advance NIST SP 800-38D Algorithm 1 by G_BITS_PER_CYCLE bits.
  procedure gf128_step (
    constant c_bits : in    positive;
    variable v_x    : inout std_logic_vector(127 downto 0);
    variable v_v    : inout std_logic_vector(127 downto 0);
    variable v_z    : inout std_logic_vector(127 downto 0)
  ) is
  begin
    for i in 0 to c_bits - 1 loop
      if (v_x(127 - i) = '1') then
        v_z := v_z xor v_v;
      end if;

      if (v_v(0) = '0') then
        v_v := '0' & v_v(127 downto 1);
      else
        v_v := ('0' & v_v(127 downto 1)) xor C_R;
      end if;
    end loop;

    if (c_bits < 128) then
      v_x := v_x(127 - c_bits downto 0) & (c_bits - 1 downto 0 => '0');
    end if;
  end procedure gf128_step;

begin

  -- synthesis translate_off
  assert (128 mod G_BITS_PER_CYCLE = 0) and (G_BITS_PER_CYCLE <= 128)
    report "gf128_mul: G_BITS_PER_CYCLE must divide 128 evenly (1, 2, 4, 8, 16, 32, 64, or 128)"
    severity failure;
  -- synthesis translate_on

  ------------------------------------------------------------------------------
  -- Single-Cycle Architecture (G_BITS_PER_CYCLE = 128)
  ------------------------------------------------------------------------------
  gen_single_cycle : if C_CYCLES = 1 generate
    signal r_res       : std_logic_vector(127 downto 0);
    signal r_out_valid : std_logic;
    signal w_in_ready  : std_logic;
  begin

    w_in_ready  <= (not r_out_valid) or out_ready_i;
    in_ready_o  <= w_in_ready;
    res_o       <= r_res;
    out_valid_o <= r_out_valid;

    p_main : process (clk) is
      variable v_x : std_logic_vector(127 downto 0);
      variable v_v : std_logic_vector(127 downto 0);
      variable v_z : std_logic_vector(127 downto 0);
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_res       <= (others => '0');
          r_out_valid <= '0';
        elsif (in_valid_i = '1' and w_in_ready = '1') then
          v_x         := a_i;
          v_v         := b_i;
          v_z         := (others => '0');
          gf128_step(128, v_x, v_v, v_z);
          r_res       <= v_z;
          r_out_valid <= '1';
        elsif (out_ready_i = '1') then
          r_out_valid <= '0';
        end if;
      end if;
    end process p_main;

  end generate gen_single_cycle;

  ------------------------------------------------------------------------------
  -- Iterative Radix-2^G_BITS_PER_CYCLE Architecture (C_CYCLES >= 2)
  ------------------------------------------------------------------------------
  gen_iterative : if C_CYCLES > 1 generate
    type state_t is (ST_IDLE, ST_CALC, ST_WAIT_OUT);

    signal r_state     : state_t;
    signal r_step      : natural range 0 to C_CYCLES - 1;
    signal r_x         : std_logic_vector(127 downto 0);
    signal r_v         : std_logic_vector(127 downto 0);
    signal r_z         : std_logic_vector(127 downto 0);
    signal r_res       : std_logic_vector(127 downto 0);
    signal r_out_valid : std_logic;
    signal w_in_ready  : std_logic;
  begin

    w_in_ready  <= '1' when (r_state = ST_IDLE) else
                   '0';
    in_ready_o  <= w_in_ready;
    res_o       <= r_res;
    out_valid_o <= r_out_valid;

    p_main : process (clk) is
      variable v_x : std_logic_vector(127 downto 0);
      variable v_v : std_logic_vector(127 downto 0);
      variable v_z : std_logic_vector(127 downto 0);
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          r_state     <= ST_IDLE;
          r_step      <= 0;
          r_x         <= (others => '0');
          r_v         <= (others => '0');
          r_z         <= (others => '0');
          r_res       <= (others => '0');
          r_out_valid <= '0';
        else
          -- Clear output valid on downstream handshake (may be re-asserted below)
          if (r_out_valid = '1' and out_ready_i = '1') then
            r_out_valid <= '0';
          end if;

          case r_state is
            when ST_IDLE =>
              if (in_valid_i = '1' and w_in_ready = '1') then
                v_x := a_i;
                v_v := b_i;
                v_z := (others => '0');
                gf128_step(G_BITS_PER_CYCLE, v_x, v_v, v_z);

                r_x     <= v_x;
                r_v     <= v_v;
                r_z     <= v_z;
                r_step  <= 1;
                r_state <= ST_CALC;
              end if;
            when ST_CALC =>
              v_x := r_x;
              v_v := r_v;
              v_z := r_z;
              gf128_step(G_BITS_PER_CYCLE, v_x, v_v, v_z);

              if (r_step = C_CYCLES - 1) then
                r_step <= 0;
                -- Lookahead output capture when output register is free or draining
                if (r_out_valid = '0' or out_ready_i = '1') then
                  r_res       <= v_z;
                  r_out_valid <= '1';
                  r_state     <= ST_IDLE;
                else
                  r_z     <= v_z;
                  r_state <= ST_WAIT_OUT;
                end if;
              else
                r_x    <= v_x;
                r_v    <= v_v;
                r_z    <= v_z;
                r_step <= r_step + 1;
              end if;
            when ST_WAIT_OUT =>
              if (r_out_valid = '0' or out_ready_i = '1') then
                r_res       <= r_z;
                r_out_valid <= '1';
                r_state     <= ST_IDLE;
              end if;
            when others =>
              r_state <= ST_IDLE;
          end case;
        end if;
      end if;
    end process p_main;

  end generate gen_iterative;

end architecture rtl;
