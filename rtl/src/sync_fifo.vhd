--! @file sync_fifo.vhd
--! @brief Synchronous First-Word-Fall-Through (FWFT) streaming FIFO.
--! @details Implements a power-of-2 depth synchronous RAM array (unreset for
--!          clean FPGA BRAM/LUTRAM and ASIC SRAM/register-file inference)
--!          paired with a 1-word registered output prefetch stage to provide
--!          FWFT semantics (total storage capacity = DEPTH + 1 words).
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

--! @brief Single-clock FWFT FIFO with valid/ready stream interfaces.
entity sync_fifo is
  generic (
    DATA_WIDTH       : positive := 128;  --!< Word width in bits.
    DEPTH            : positive := 16;   --!< Internal RAM depth (power of 2 >= 2; effective capacity is DEPTH + 1).
    G_ENABLE_ZEROIZE : boolean  := false --!< Synchronously clear RAM array and prefetch register on rst='1'.
  );
  port (
    clk : in    std_logic; --!< System clock.
    rst : in    std_logic; --!< Active-high synchronous reset.

    --! @name Write Stream Interface (Sink)
    --! @{
    s_data  : in    std_logic_vector(DATA_WIDTH - 1 downto 0); --!< Input word to enqueue.
    s_valid : in    std_logic;                                 --!< Input valid handshake.
    s_ready : out   std_logic;                                 --!< High when internal RAM is not full.
    --! @}

    --! @name Read Stream Interface (FWFT Source)
    --! @{
    m_data  : out   std_logic_vector(DATA_WIDTH - 1 downto 0); --!< Head word (valid whenever m_valid = '1').
    m_valid : out   std_logic;                                 --!< High when prefetch register holds a valid word.
    m_ready : in    std_logic                                  --!< Downstream ready handshake.
  --! @}
  );
end entity sync_fifo;

architecture rtl of sync_fifo is

  function clog2 (
    n : positive
  ) return natural is
    variable v : natural := n - 1;
    variable r : natural := 0;
  begin
    while v > 0 loop
      v := v / 2;
      r := r + 1;
    end loop;
    return r;
  end function clog2;

  constant ADDR_W : natural := clog2(DEPTH);

  -- No reset on ram_mem so synthesis infers BRAM or LUTRAM cleanly
  type   ram_t is array(0 to DEPTH - 1) of std_logic_vector(DATA_WIDTH - 1 downto 0);
  signal ram_mem : ram_t;

  -- Extra MSB bit distinguishes full vs. empty without a separate count register
  signal wr_ptr : unsigned(ADDR_W downto 0);
  signal rd_ptr : unsigned(ADDR_W downto 0);

  signal ram_empty : std_logic;
  signal ram_full  : std_logic;
  signal ram_wr_en : std_logic;
  signal ram_rd_en : std_logic;

  -- 1-word output prefetch register (converts synchronous RAM read into FWFT)
  signal out_data_reg  : std_logic_vector(DATA_WIDTH - 1 downto 0);
  signal out_valid_reg : std_logic;

begin

  -- synthesis translate_off
  assert (DEPTH >= 2) and (DEPTH = 2 ** ADDR_W)
    report "sync_fifo: DEPTH must be a power of 2 >= 2"
    severity failure;
  -- synthesis translate_on

  ------------------------------------------------------------------------------
  -- Pointer Status & Handshake Control
  ------------------------------------------------------------------------------
  ram_empty <= '1' when wr_ptr = rd_ptr else
               '0';
  ram_full  <= '1' when (wr_ptr(ADDR_W) /= rd_ptr(ADDR_W)) and
                        (wr_ptr(ADDR_W - 1 downto 0) = rd_ptr(ADDR_W - 1 downto 0)) else
               '0';

  s_ready   <= not ram_full;
  ram_wr_en <= s_valid and (not ram_full);

  -- Prefetch next word from RAM whenever output register is empty or being read
  ram_rd_en <= (not ram_empty) and ((not out_valid_reg) or m_ready);

  m_data  <= out_data_reg;
  m_valid <= out_valid_reg;

  ------------------------------------------------------------------------------
  -- Write Port
  ------------------------------------------------------------------------------
  p_write : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        wr_ptr <= (others => '0');
        if (G_ENABLE_ZEROIZE) then
          ram_mem <= (others => (others => '0'));
        end if;
      elsif (ram_wr_en = '1') then
        ram_mem(to_integer(wr_ptr(ADDR_W - 1 downto 0))) <= s_data;
        wr_ptr                                           <= wr_ptr + 1;
      end if;
    end if;
  end process p_write;

  ------------------------------------------------------------------------------
  -- Synchronous Read Port + FWFT Output Register
  ------------------------------------------------------------------------------
  p_read : process (clk) is
  begin
    if rising_edge(clk) then
      if (rst = '1') then
        rd_ptr        <= (others => '0');
        out_valid_reg <= '0';
        if (G_ENABLE_ZEROIZE) then
          out_data_reg <= (others => '0');
        end if;
      else
        if (ram_rd_en = '1') then
          out_data_reg  <= ram_mem(to_integer(rd_ptr(ADDR_W - 1 downto 0)));
          rd_ptr        <= rd_ptr + 1;
          out_valid_reg <= '1';
        elsif (m_ready = '1') then
          -- Downstream consumed the word and RAM is currently empty
          out_valid_reg <= '0';
        end if;
      end if;
    end if;
  end process p_read;

end architecture rtl;
