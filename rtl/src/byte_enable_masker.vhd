--! @file byte_enable_masker.vhd
--! @brief Combinational byte-lane masking utility.
--! @details Passes each input byte through when its corresponding byte-enable
--!          bit is '1', and substitutes MASK_VALUE (default 0x00) when '0'.
library ieee;
use ieee.std_logic_1164.all;

--! @brief Parameterized combinational byte-enable masker.
entity byte_enable_masker is
  generic (
    NUM_BYTES  : positive                     := 8 * 4; --!< Number of byte lanes in d_in / d_out.
    MASK_VALUE : std_logic_vector(7 downto 0) := x"00"  --!< Replacement byte value for disabled lanes.
  );
  port (
    d_in  : in    std_logic_vector(NUM_BYTES * 8 - 1 downto 0); --!< Input data vector.
    be    : in    std_logic_vector(NUM_BYTES - 1 downto 0);     --!< Per-byte enable mask (bit i controls byte i).
    d_out : out   std_logic_vector(NUM_BYTES * 8 - 1 downto 0)  --!< Masked output data vector.
  );
end entity byte_enable_masker;

architecture rtl of byte_enable_masker is

begin

  g_mask : for i in 0 to NUM_BYTES - 1 generate
    d_out((i * 8 + 7) downto i * 8) <= d_in((i * 8 + 7) downto i * 8) when be(i) = '1' else
                                       MASK_VALUE;
  end generate g_mask;

end architecture rtl;
