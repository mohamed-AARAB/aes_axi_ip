library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use ieee.math_real.all;

library vunit_lib;
context vunit_lib.vunit_context;

use work.aes_pkg.all;

entity tb_aes_gctr is
  generic (
    RUNNER_CFG      : string;
    G_ENABLE_AES192 : boolean := true;
    G_PIPELINED     : boolean := false;
    -- True when aes_key_expansion has 0-cycle async reads and aes_gctr expects 1-cycle registered RAM latency
    G_REG_ROUND_KEY : boolean := false;
    -- True if AES-128/192 keys sit in key_i(255 downto 128 / 64); false if LSB-aligned
    G_KEY_MSB_ALIGNED : boolean := true;
    -- True if aes_key_expansion.done_o is a 1-cycle strobe instead of a level-high valid flag
    G_DONE_IS_PULSE : boolean := false
  );
end entity tb_aes_gctr;

architecture tb of tb_aes_gctr is

  -----------------------------------------------------------------------------
  -- Types & Constants
  -----------------------------------------------------------------------------
  constant C_CLK_PERIOD : time := 10 ns;

  constant C_KEY_128 : std_logic_vector(1 downto 0) := "00";
  constant C_KEY_192 : std_logic_vector(1 downto 0) := "01";
  constant C_KEY_256 : std_logic_vector(1 downto 0) := "10";
  constant C_KEY_INV : std_logic_vector(1 downto 0) := "11";

  type byte_array_t is array(natural range <>) of std_logic_vector(7 downto 0);
  type slv32_array_t is array(natural range <>) of std_logic_vector(31 downto 0);
  type slv128_array_t is array(natural range <>) of std_logic_vector(127 downto 0);
  type slv16_array_t is array(natural range <>) of std_logic_vector(15 downto 0);

  constant C_EMPTY_DATA : slv128_array_t(1 to 0) := (others => (others => '0'));
  constant C_EMPTY_KEEP : slv16_array_t(1 to 0)  := (others => (others => '0'));

  constant C_RCON : byte_array_t(1 to 10) :=
  (
    x"01", x"02", x"04", x"08", x"10", x"20", x"40", x"80", x"1b", x"36"
  );

  -----------------------------------------------------------------------------
  -- Verified NIST SP 800-38D / GCM Reference Vectors
  -----------------------------------------------------------------------------
  -- Test Case 2 (AES-128, 16B PT, no AAD, IV = 0^96 -> ICB = inc32(J0) = 0...02)
  constant C_TC2_KEY : std_logic_vector(127 downto 0) := (others => '0');
  constant C_TC2_ICB : std_logic_vector(127 downto 0) := x"00000000000000000000000000000002";
  constant C_TC2_PT  : std_logic_vector(127 downto 0) := (others => '0');
  constant C_TC2_CT  : std_logic_vector(127 downto 0) := x"0388dace60b6a392f328c2b971b2fe78";

  -- Shared inputs for Test Cases 3/4 (AES-128), 10 (AES-192), 16 (AES-256)
  constant C_TC_KEY128 : std_logic_vector(127 downto 0) := x"feffe9928665731c6d6a8f9467308308";
  constant C_TC_KEY192 : std_logic_vector(191 downto 0) := x"feffe9928665731c6d6a8f9467308308feffe9928665731c";
  constant C_TC_KEY256 : std_logic_vector(255 downto 0) := x"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
  constant C_TC_ICB    : std_logic_vector(127 downto 0) := x"cafebabefacedbaddecaf88800000002";

  constant C_TC_AAD      : slv128_array_t(0 to 1) :=
  (
    x"feedfacedeadbeeffeedfacedeadbeef",
    x"abaddad2000000000000000000000000"
  );
  constant C_TC_AAD_KEEP : slv16_array_t(0 to 1)  := (x"ffff", x"f000");

  constant C_TC_PT64   : slv128_array_t(0 to 3) :=
  (
    x"d9313225f88406e5a55909c5aff5269a",
    x"86a7a9531534f7da2e4c303d8a318a72",
    x"1c3c0c95956809532fcf0e2449a6b525",
    x"b16aedf5aa0de657ba637b391aafd255"
  );
  constant C_TC_PT60   : slv128_array_t(0 to 3) :=
  (
    x"d9313225f88406e5a55909c5aff5269a",
    x"86a7a9531534f7da2e4c303d8a318a72",
    x"1c3c0c95956809532fcf0e2449a6b525",
    x"b16aedf5aa0de657ba637b3900000000"
  );
  constant C_TC_KEEP64 : slv16_array_t(0 to 3)  := (x"ffff", x"ffff", x"ffff", x"ffff");
  constant C_TC_KEEP60 : slv16_array_t(0 to 3)  := (x"ffff", x"ffff", x"ffff", x"fff0");

  constant C_TC3_CT64  : slv128_array_t(0 to 3) :=
  (
    x"42831ec2217774244b7221b784d0d49c",
    x"e3aa212f2c02a4e035c17e2329aca12e",
    x"21d514b25466931c7d8f6a5aac84aa05",
    x"1ba30b396a0aac973d58e091473f5985"
  );
  constant C_TC4_CT60  : slv128_array_t(0 to 3) :=
  (
    x"42831ec2217774244b7221b784d0d49c",
    x"e3aa212f2c02a4e035c17e2329aca12e",
    x"21d514b25466931c7d8f6a5aac84aa05",
    x"1ba30b396a0aac973d58e09100000000"
  );
  constant C_TC10_CT60 : slv128_array_t(0 to 3) :=
  (
    x"3980ca0b3c00e841eb06fac4872a2757",
    x"859e1ceaa6efd984628593b40ca1e19c",
    x"7d773d00c144c525ac619d18c84a3f47",
    x"18e2448b2fe324d9ccda271000000000"
  );
  constant C_TC16_CT60 : slv128_array_t(0 to 3) :=
  (
    x"522dc1f099567d07f47f37a32a84427d",
    x"643a8cdcbfe5c0c97598a2bd2555d1aa",
    x"8cb08e48590dbb3da7b08b1056828838",
    x"c5f61e6393ba7a0abcc9f66200000000"
  );

  -----------------------------------------------------------------------------
  -- Pure-VHDL Golden Reference Model (FIPS-197 AES + NIST SP 800-38D GCTR)
  -----------------------------------------------------------------------------
  function gf_xtime (
    b : std_logic_vector(7 downto 0)
  ) return std_logic_vector is
  begin
    if (b(7) = '1') then
      return (b(6 downto 0) & '0') xor x"1b";
    else
      return b(6 downto 0) & '0';
    end if;
  end function gf_xtime;

  function gf_mul (
    a,
    b : std_logic_vector(7 downto 0)
  ) return std_logic_vector is
    variable p  : std_logic_vector(7 downto 0) := (others => '0');
    variable aa : std_logic_vector(7 downto 0) := a;
    variable bb : std_logic_vector(7 downto 0) := b;
  begin
    for i in 0 to 7 loop
      if (bb(0) = '1') then
        p := p xor aa;
      end if;
      aa := gf_xtime(aa);
      bb := '0' & bb(7 downto 1);
    end loop;
    return p;
  end function gf_mul;

  -- Algebraic AES S-Box: multiplicative inverse in GF(2^8) (a^254) + affine map
  function sbox_byte (
    a : std_logic_vector(7 downto 0)
  ) return std_logic_vector is
    variable sq : std_logic_vector(7 downto 0);
    variable q  : std_logic_vector(7 downto 0);
    variable r1 : std_logic_vector(7 downto 0);
    variable r2 : std_logic_vector(7 downto 0);
    variable r3 : std_logic_vector(7 downto 0);
    variable r4 : std_logic_vector(7 downto 0);
  begin
    sq := gf_mul(a, a);
    q  := sq;
    for i in 1 to 6 loop
      sq := gf_mul(sq, sq);
      q  := gf_mul(q, sq);
    end loop;
    r1 := q(6 downto 0) & q(7);
    r2 := q(5 downto 0) & q(7 downto 6);
    r3 := q(4 downto 0) & q(7 downto 5);
    r4 := q(3 downto 0) & q(7 downto 4);
    return q xor r1 xor r2 xor r3 xor r4 xor x"63";
  end function sbox_byte;

  function sub_word (
    w : std_logic_vector(31 downto 0)
  ) return std_logic_vector is
    variable res : std_logic_vector(31 downto 0);
  begin
    for i in 0 to 3 loop
      res(8 * i + 7 downto 8 * i) := sbox_byte(w(8 * i + 7 downto 8 * i));
    end loop;
    return res;
  end function sub_word;

  function rot_word (
    w : std_logic_vector(31 downto 0)
  ) return std_logic_vector is
  begin
    return w(23 downto 0) & w(31 downto 24);
  end function rot_word;

  function get_byte (
    s : std_logic_vector(127 downto 0);
    idx : natural
  ) return std_logic_vector is
  begin
    return s(127 - 8 * idx downto 120 - 8 * idx);
  end function get_byte;

  function aes_sub_bytes (
    s : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable res : std_logic_vector(127 downto 0);
  begin
    for i in 0 to 15 loop
      res(127 - 8 * i downto 120 - 8 * i) := sbox_byte(get_byte(s, i));
    end loop;
    return res;
  end function aes_sub_bytes;

  function aes_shift_rows (
    s : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable res     : std_logic_vector(127 downto 0);
    variable src_idx : natural;
    variable dst_idx : natural;
  begin
    for col in 0 to 3 loop
      for row in 0 to 3 loop
        dst_idx                                         := 4 * col + row;
        src_idx                                         := 4 * ((col + row) mod 4) + row;
        res(127 - 8 * dst_idx downto 120 - 8 * dst_idx) := get_byte(s, src_idx);
      end loop;
    end loop;
    return res;
  end function aes_shift_rows;

  function aes_mix_columns (
    s : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable res  : std_logic_vector(127 downto 0);
    variable s0   : std_logic_vector(7 downto 0);
    variable s1   : std_logic_vector(7 downto 0);
    variable s2   : std_logic_vector(7 downto 0);
    variable s3   : std_logic_vector(7 downto 0);
    variable r0   : std_logic_vector(7 downto 0);
    variable r1   : std_logic_vector(7 downto 0);
    variable r2   : std_logic_vector(7 downto 0);
    variable r3   : std_logic_vector(7 downto 0);
    variable base : natural;
  begin
    for col in 0 to 3 loop
      base                                                  := 4 * col;
      s0                                                    := get_byte(s, base + 0);
      s1                                                    := get_byte(s, base + 1);
      s2                                                    := get_byte(s, base + 2);
      s3                                                    := get_byte(s, base + 3);
      r0                                                    := gf_xtime(s0) xor (gf_xtime(s1) xor s1) xor s2 xor s3;
      r1                                                    := s0 xor gf_xtime(s1) xor (gf_xtime(s2) xor s2) xor s3;
      r2                                                    := s0 xor s1 xor gf_xtime(s2) xor (gf_xtime(s3) xor s3);
      r3                                                    := (gf_xtime(s0) xor s0) xor s1 xor s2 xor gf_xtime(s3);
      res(127 - 8 * (base + 0) downto 120 - 8 * (base + 0)) := r0;
      res(127 - 8 * (base + 1) downto 120 - 8 * (base + 1)) := r1;
      res(127 - 8 * (base + 2) downto 120 - 8 * (base + 2)) := r2;
      res(127 - 8 * (base + 3) downto 120 - 8 * (base + 3)) := r3;
    end loop;
    return res;
  end function aes_mix_columns;

  -- Key must be MSB-aligned in key_256(255 downto 0)
  function aes_encrypt_block (
    key_256  : std_logic_vector(255 downto 0);
    key_type : std_logic_vector(1 downto 0);
    block_in : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable nk, nr : natural;
    variable w      : slv32_array_t(0 to 59) := (others => (others => '0'));
    variable temp   : std_logic_vector(31 downto 0);
    variable state  : std_logic_vector(127 downto 0);
    variable rkey   : std_logic_vector(127 downto 0);
  begin
    case key_type is
      when C_KEY_128 =>
        nk := 4; nr := 10;
      when C_KEY_192 =>
        nk := 6; nr := 12;
      when others =>
        nk := 8; nr := 14;
    end case;

    for i in 0 to nk - 1 loop
      w(i) := key_256(255 - 32 * i downto 224 - 32 * i);
    end loop;

    for i in nk to 4 * (nr + 1) - 1 loop
      temp := w(i - 1);
      if ((i mod nk) = 0) then
        temp := sub_word(rot_word(temp)) xor (C_RCON(i / nk) & x"000000");
      elsif ((nk = 8) and ((i mod nk) = 4)) then
        temp := sub_word(temp);
      end if;
      w(i) := w(i - nk) xor temp;
    end loop;

    rkey  := w(0) & w(1) & w(2) & w(3);
    state := block_in xor rkey;

    for r in 1 to nr - 1 loop
      rkey  := w(4 * r) & w(4 * r + 1) & w(4 * r + 2) & w(4 * r + 3);
      state := aes_mix_columns(aes_shift_rows(aes_sub_bytes(state))) xor rkey;
    end loop;

    rkey  := w(4 * nr) & w(4 * nr + 1) & w(4 * nr + 2) & w(4 * nr + 3);
    state := aes_shift_rows(aes_sub_bytes(state)) xor rkey;
    return state;
  end function aes_encrypt_block;

  function inc32 (
    cb : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable res : std_logic_vector(127 downto 0);
  begin
    res(127 downto 32) := cb(127 downto 32);
    res(31 downto 0)   := std_logic_vector(unsigned(cb(31 downto 0)) + 1);
    return res;
  end function inc32;

  function pack_key (
    k : std_logic_vector;
    msb_aligned : boolean
  ) return std_logic_vector is
    alias    k_norm : std_logic_vector(k'length - 1 downto 0) is k;
    variable res    : std_logic_vector(255 downto 0) := (others => '0');
  begin
    if (msb_aligned) then
      res(255 downto 256 - k_norm'length) := k_norm;
    else
      res(k_norm'length - 1 downto 0) := k_norm;
    end if;
    return res;
  end function pack_key;

  function make_keep (
    n_bytes : natural
  ) return std_logic_vector is
    variable res : std_logic_vector(15 downto 0) := (others => '0');
  begin
    if (n_bytes > 0) then
      for i in 0 to n_bytes - 1 loop
        res(15 - i) := '1';
      end loop;
    end if;
    return res;
  end function make_keep;

  function mask_block (
    data : std_logic_vector(127 downto 0);
    keep : std_logic_vector(15 downto 0)
  ) return std_logic_vector is
    variable res : std_logic_vector(127 downto 0) := (others => '0');
  begin
    for i in 0 to 15 loop
      if (keep(i) = '1') then
        res(8 * i + 7 downto 8 * i) := data(8 * i + 7 downto 8 * i);
      end if;
    end loop;
    return res;
  end function mask_block;

  -----------------------------------------------------------------------------
  -- DUT Interconnect & Testbench Signals
  -----------------------------------------------------------------------------
  signal clk : std_logic := '0';
  signal rst : std_logic := '1';

  -- Key expansion interface
  signal key_i       : std_logic_vector(255 downto 0) := (others => '0');
  signal key_type_i  : std_logic_vector(1 downto 0)   := C_KEY_128;
  signal key_ready_o : std_logic;
  signal key_valid_i : std_logic                      := '0';
  signal key_error_o : std_logic;
  signal done_o      : std_logic;

  -- Interconnect between aes_key_expansion and aes_gctr
  signal round_idx        : std_logic_vector(3 downto 0);
  signal rk_from_exp      : std_logic_vector(127 downto 0);
  signal ktype_from_exp   : std_logic_vector(1 downto 0);
  signal rk_valid_raw     : std_logic;
  signal rk_valid_latched : std_logic := '0';
  signal rk_to_gctr       : std_logic_vector(127 downto 0);
  signal rk_valid_to_gctr : std_logic;
  signal ktype_to_gctr    : std_logic_vector(1 downto 0);

  -- aes_gctr ICB channel
  signal in_icb_data_i  : std_logic_vector(127 downto 0) := (others => '0');
  signal in_icb_valid_i : std_logic                      := '0';
  signal in_icb_ready_o : std_logic;

  -- aes_gctr input data channel
  signal in_data_i   : std_logic_vector(127 downto 0) := (others => '0');
  signal in_keep_i   : std_logic_vector(15 downto 0)  := (others => '0');
  signal in_valid_i  : std_logic                      := '0';
  signal in_ready_o  : std_logic;
  signal in_last_i   : std_logic                      := '0';
  signal in_is_aad_i : std_logic                      := '0';

  -- aes_gctr output data channel
  signal out_data_o   : std_logic_vector(127 downto 0);
  signal out_keep_o   : std_logic_vector(15 downto 0);
  signal out_valid_o  : std_logic;
  signal out_ready_i  : std_logic := '0';
  signal out_last_o   : std_logic;
  signal out_is_aad_o : std_logic;

  -- VUnit Queues & BFM Control
  constant ICB_TX_Q  : queue_t := new_queue;
  constant DATA_TX_Q : queue_t := new_queue;
  constant EXP_RX_Q  : queue_t := new_queue;

  signal icb_stall_pct   : integer := 0;
  signal data_stall_pct  : integer := 0;
  signal out_stall_pct   : integer := 0;
  signal out_force_stall : boolean := false;
  signal icb_drv_idle    : boolean := true;
  signal data_drv_idle   : boolean := true;
  signal rx_beats_total  : natural := 0;
  signal rks_from_exp    : round_keys_arr_t;

begin

  -----------------------------------------------------------------------------
  -- Clock Generator
  -----------------------------------------------------------------------------
  clk <= not clk after C_CLK_PERIOD / 2;

  -----------------------------------------------------------------------------
  -- DUT Instantiations & Optional Latency/Pulse Adapters
  -----------------------------------------------------------------------------
  u_key_exp : entity work.aes_key_expansion(rtl)
    generic map (
      G_ENABLE_AES192   => G_ENABLE_AES192,
      G_EXPORT_ALL_KEYS => G_PIPELINED
    )
    port map (
      clk          => clk,
      rst          => rst,
      zeroize_i    => '0',
      key_i        => key_i,
      key_type_i   => key_type_i,
      key_ready_o  => key_ready_o,
      key_valid_i  => key_valid_i,
      key_error_o  => key_error_o,
      done_o       => done_o,
      round_idx_i  => round_idx,
      round_key_o  => rk_from_exp,
      key_type_o   => ktype_from_exp,
      round_keys_o => rks_from_exp
    );

  gen_done_pulse : if G_DONE_IS_PULSE generate
    p_latch_done : process (clk) is
    begin
      if rising_edge(clk) then
        if (rst = '1' or (key_valid_i = '1' and key_ready_o = '1')) then
          rk_valid_latched <= '0';
        elsif (done_o = '1') then
          rk_valid_latched <= '1';
        end if;
      end if;
    end process p_latch_done;
    rk_valid_raw <= rk_valid_latched;
  else generate
    rk_valid_raw <= done_o;
  end generate gen_done_pulse;

  gen_reg_rk : if G_REG_ROUND_KEY generate
    p_reg_rk : process (clk) is
    begin
      if rising_edge(clk) then
        if (rst = '1') then
          rk_to_gctr       <= (others => '0');
          rk_valid_to_gctr <= '0';
          ktype_to_gctr    <= C_KEY_128;
        else
          rk_to_gctr       <= rk_from_exp;
          rk_valid_to_gctr <= rk_valid_raw;
          ktype_to_gctr    <= ktype_from_exp;
        end if;
      end if;
    end process p_reg_rk;
  else generate
    rk_to_gctr       <= rk_from_exp;
    rk_valid_to_gctr <= rk_valid_raw;
    ktype_to_gctr    <= ktype_from_exp;
  end generate gen_reg_rk;

  u_dut : entity work.aes_gctr(rtl)
    generic map (
      G_PIPELINED     => G_PIPELINED,
      G_ENABLE_AES192 => G_ENABLE_AES192
    )
    port map (
      clk                => clk,
      rst                => rst,
      round_idx_o        => round_idx,
      round_key_i        => rk_to_gctr,
      round_keys_i       => rks_from_exp,
      round_keys_valid_i => rk_valid_to_gctr,
      key_size_i         => ktype_to_gctr,
      in_icb_data_i      => in_icb_data_i,
      in_icb_valid_i     => in_icb_valid_i,
      in_icb_ready_o     => in_icb_ready_o,
      in_data_i          => in_data_i,
      in_keep_i          => in_keep_i,
      in_valid_i         => in_valid_i,
      in_ready_o         => in_ready_o,
      in_last_i          => in_last_i,
      in_is_aad_i        => in_is_aad_i,
      out_data_o         => out_data_o,
      out_keep_o         => out_keep_o,
      out_valid_o        => out_valid_o,
      out_ready_i        => out_ready_i,
      out_last_o         => out_last_o,
      out_is_aad_o       => out_is_aad_o
    );

  -----------------------------------------------------------------------------
  -- Concurrent BFM 1: Zero-Bubble ICB Stream Driver
  -----------------------------------------------------------------------------
  p_icb_driver : process is
    variable s1, s2       : positive := 11117;
    variable rnd          : real;
    variable v_active     : boolean  := false;
    variable v_pend_valid : boolean  := false;
    variable v_delay_cnt  : integer  := 0;
    variable v_icb        : std_logic_vector(127 downto 0);
  begin
    in_icb_valid_i <= '0';
    in_icb_data_i  <= (others => '0');
    icb_drv_idle   <= true;
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_active       := false;
        v_pend_valid   := false;
        v_delay_cnt    := 0;
        in_icb_valid_i <= '0';
        in_icb_data_i  <= (others => '0');
        icb_drv_idle   <= true;
      else
        if (v_active and in_icb_ready_o = '1') then
          v_active := false;
        end if;

        if (not v_active) then
          if ((not v_pend_valid) and (not is_empty(ICB_TX_Q))) then
            v_icb        := pop_std_ulogic_vector(ICB_TX_Q);
            v_delay_cnt  := pop_integer(ICB_TX_Q);
            v_pend_valid := true;
          end if;

          if (v_pend_valid) then
            if (v_delay_cnt > 0) then
              v_delay_cnt    := v_delay_cnt - 1;
              in_icb_valid_i <= '0';
            else
              uniform(s1, s2, rnd);
              if (rnd * 100.0 >= real(icb_stall_pct)) then
                in_icb_data_i  <= v_icb;
                in_icb_valid_i <= '1';
                v_active       := true;
                v_pend_valid   := false;
              else
                in_icb_valid_i <= '0';
              end if;
            end if;
          else
            in_icb_valid_i <= '0';
          end if;
        end if;

        icb_drv_idle <= (not v_active) and (not v_pend_valid) and is_empty(ICB_TX_Q);
      end if;
    end loop;
  end process p_icb_driver;

  -----------------------------------------------------------------------------
  -- Concurrent BFM 2: Zero-Bubble Input Data Stream Driver
  -----------------------------------------------------------------------------
  p_data_driver : process is
    variable s1, s2       : positive := 22229;
    variable rnd          : real;
    variable v_active     : boolean  := false;
    variable v_pend_valid : boolean  := false;
    variable v_delay_cnt  : integer  := 0;
    variable v_data       : std_logic_vector(127 downto 0);
    variable v_keep       : std_logic_vector(15 downto 0);
    variable v_last       : boolean;
    variable v_is_aad     : boolean;
  begin
    in_valid_i    <= '0';
    in_data_i     <= (others => '0');
    in_keep_i     <= (others => '0');
    in_last_i     <= '0';
    in_is_aad_i   <= '0';
    data_drv_idle <= true;
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_active      := false;
        v_pend_valid  := false;
        v_delay_cnt   := 0;
        in_valid_i    <= '0';
        in_data_i     <= (others => '0');
        in_keep_i     <= (others => '0');
        in_last_i     <= '0';
        in_is_aad_i   <= '0';
        data_drv_idle <= true;
      else
        if (v_active and in_ready_o = '1') then
          v_active := false;
        end if;

        if (not v_active) then
          if ((not v_pend_valid) and (not is_empty(DATA_TX_Q))) then
            v_data       := pop_std_ulogic_vector(DATA_TX_Q);
            v_keep       := pop_std_ulogic_vector(DATA_TX_Q);
            v_last       := pop_boolean(DATA_TX_Q);
            v_is_aad     := pop_boolean(DATA_TX_Q);
            v_delay_cnt  := pop_integer(DATA_TX_Q);
            v_pend_valid := true;
          end if;

          if (v_pend_valid) then
            if (v_delay_cnt > 0) then
              v_delay_cnt := v_delay_cnt - 1;
              in_valid_i  <= '0';
            else
              uniform(s1, s2, rnd);
              if (rnd * 100.0 >= real(data_stall_pct)) then
                in_data_i    <= v_data;
                in_keep_i    <= v_keep;
                in_last_i    <= '1' when v_last else '0';
                in_is_aad_i  <= '1' when v_is_aad else '0';
                in_valid_i   <= '1';
                v_active     := true;
                v_pend_valid := false;
              else
                in_valid_i <= '0';
              end if;
            end if;
          else
            in_valid_i <= '0';
          end if;
        end if;

        data_drv_idle <= (not v_active) and (not v_pend_valid) and is_empty(DATA_TX_Q);
      end if;
    end loop;
  end process p_data_driver;

  -----------------------------------------------------------------------------
  -- Concurrent BFM 3: Output Checker + Continuous Protocol Monitor
  -----------------------------------------------------------------------------
  p_out_checker : process is
    variable s1, s2        : positive := 33331;
    variable rnd           : real;
    variable v_prev_stall  : boolean  := false;
    variable v_prev_data   : std_logic_vector(127 downto 0);
    variable v_prev_keep   : std_logic_vector(15 downto 0);
    variable v_prev_last   : std_logic;
    variable v_prev_is_aad : std_logic;
    variable v_exp_data    : std_logic_vector(127 downto 0);
    variable v_exp_keep    : std_logic_vector(15 downto 0);
    variable v_exp_last    : boolean;
    variable v_exp_is_aad  : boolean;
    variable v_beat_cnt    : natural  := 0;
  begin
    out_ready_i <= '0';
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_prev_stall := false;
        out_ready_i  <= '0';
      else
        -- 1. No X/U on handshakes
        check(not is_x(out_valid_o), "out_valid_o is X/U");
        check(not is_x(in_ready_o), "in_ready_o is X/U");
        check(not is_x(in_icb_ready_o), "in_icb_ready_o is X/U");

        -- 2. AXI-Stream stability check while stalled
        if (v_prev_stall) then
          check_equal(out_valid_o, '1', "Protocol violation: out_valid_o dropped while out_ready_i='0'");
          check_equal(out_data_o, v_prev_data, "Protocol violation: out_data_o mutated while stalled");
          check_equal(out_keep_o, v_prev_keep, "Protocol violation: out_keep_o mutated while stalled");
          check_equal(out_last_o, v_prev_last, "Protocol violation: out_last_o mutated while stalled");
          check_equal(out_is_aad_o, v_prev_is_aad, "Protocol violation: out_is_aad_o mutated while stalled");
        end if;

        -- 3. Valid-beat invariants (no X/U + strict zero-padding)
        if (out_valid_o = '1') then
          check(not is_x(out_data_o), "out_data_o has X/U while out_valid_o='1'");
          check(not is_x(out_keep_o), "out_keep_o has X/U while out_valid_o='1'");
          check(not is_x(out_last_o), "out_last_o is X/U while out_valid_o='1'");
          check(not is_x(out_is_aad_o), "out_is_aad_o is X/U while out_valid_o='1'");
          for b in 0 to 15 loop
            if (out_keep_o(b) = '0') then
              check_equal(
                          out_data_o(8 * b + 7 downto 8 * b),
                          std_logic_vector'(x"00"),
                          "Zero-padding violated on byte lane " & integer'image(b)
                        );
            end if;
          end loop;
        end if;

        -- 4. Scoreboard comparison on handshake
        if (out_valid_o = '1' and out_ready_i = '1') then
          v_prev_stall := false;
          check(not is_empty(exp_rx_q),
                "Unexpected output beat with empty expected queue! data=0x" & to_hstring(out_data_o));
          if (not is_empty(EXP_RX_Q)) then
            v_exp_data     := pop_std_ulogic_vector(EXP_RX_Q);
            v_exp_keep     := pop_std_ulogic_vector(EXP_RX_Q);
            v_exp_last     := pop_boolean(EXP_RX_Q);
            v_exp_is_aad   := pop_boolean(EXP_RX_Q);
            v_beat_cnt     := v_beat_cnt + 1;
            rx_beats_total <= v_beat_cnt;

            check_equal(out_data_o, v_exp_data,
                        "Beat #" & integer'image(v_beat_cnt) & " out_data_o mismatch");
            check_equal(out_keep_o, v_exp_keep,
                        "Beat #" & integer'image(v_beat_cnt) & " out_keep_o mismatch");
            check_equal(out_last_o = '1', v_exp_last,
                        "Beat #" & integer'image(v_beat_cnt) & " out_last_o mismatch");
            check_equal(out_is_aad_o = '1', v_exp_is_aad,
                        "Beat #" & integer'image(v_beat_cnt) & " out_is_aad_o mismatch");
          end if;
        elsif (out_valid_o = '1' and out_ready_i = '0') then
          v_prev_stall  := true;
          v_prev_data   := out_data_o;
          v_prev_keep   := out_keep_o;
          v_prev_last   := out_last_o;
          v_prev_is_aad := out_is_aad_o;
        else
          v_prev_stall := false;
        end if;

        -- 5. Drive next-cycle backpressure
        if (out_force_stall) then
          out_ready_i <= '0';
        else
          uniform(s1, s2, rnd);
          if (integer(rnd * 100.0) >= out_stall_pct) then
            out_ready_i <= '1';
          else
            out_ready_i <= '0';
          end if;
        end if;
      end if;
    end loop;
  end process p_out_checker;

  -----------------------------------------------------------------------------
  -- Main VUnit Test Sequencer
  -----------------------------------------------------------------------------
  p_main : process is
    variable f_s1, f_s2 : positive := 98765;

    procedure rand_int (
      lo,
      hi  : in    integer;
      val : out   integer;
      s1,
      s2  : inout positive
    ) is
      variable r : real;
    begin
      uniform(s1, s2, r);
      val := lo + integer(floor(r * real(hi - lo + 1)));
      if (val > hi) then
        val := hi;
      end if;
    end procedure rand_int;

    procedure rand_slv128 (
      val : out   std_logic_vector(127 downto 0);
      s1,
      s2  : inout positive
    ) is
      variable b : integer;
    begin
      for i in 0 to 15 loop
        rand_int(0, 255, b, s1, s2);
        val(8 * i + 7 downto 8 * i) := std_logic_vector(to_unsigned(b, 8));
      end loop;
    end procedure rand_slv128;

    procedure set_stalls (
      icb_p,
      data_p,
      out_p : integer
    ) is
    begin
      icb_stall_pct   <= icb_p;
      data_stall_pct  <= data_p;
      out_stall_pct   <= out_p;
      out_force_stall <= false;
    end procedure set_stalls;

    procedure reset_dut (
      cycles : positive := 4
    ) is
    begin
      rst             <= '1';
      key_valid_i     <= '0';
      out_force_stall <= false;
      set_stalls(0, 0, 0);
      for i in 1 to cycles loop
        wait until rising_edge(clk);
      end loop;
      flush(icb_tx_q);
      flush(data_tx_q);
      flush(exp_rx_q);
      rst <= '0';
      wait until rising_edge(clk);
      check_equal(out_valid_o, '0', "out_valid_o must be '0' immediately after reset");
    end procedure reset_dut;

    procedure load_key (
      k            : in std_logic_vector;
      ktype        : in std_logic_vector(1 downto 0);
      expect_error : in boolean := false
    ) is
    begin
      wait until rising_edge(clk);
      key_i       <= pack_key(k, G_KEY_MSB_ALIGNED);
      key_type_i  <= ktype;
      key_valid_i <= '1';
      loop
        wait until rising_edge(clk);
        exit when key_ready_o = '1';
      end loop;
      key_valid_i <= '0';

      wait until rising_edge(clk);
      while done_o /= '1' and key_error_o /= '1' loop
        wait until rising_edge(clk);
      end loop;

      if (expect_error) then
        check_equal(key_error_o, '1', "Expected key_error_o='1' for key_type=" & to_string(ktype));
      else
        check_equal(key_error_o, '0', "Unexpected key_error_o='1' for key_type=" & to_string(ktype));
        -- Allow optional 1-cycle key-output pipeline register to settle
        wait until rising_edge(clk);
        if (G_REG_ROUND_KEY) then
          wait until rising_edge(clk);
        end if;
        check_equal(rk_valid_to_gctr, '1', "round_keys_valid_i did not assert after key expansion");
      end if;
    end procedure load_key;

    procedure wait_all_done (
      extra_idle_cycles : natural := 4
    ) is
    begin
      loop
        wait until rising_edge(clk);
        exit when icb_drv_idle and data_drv_idle
          and is_empty(icb_tx_q) and is_empty(data_tx_q) and is_empty(exp_rx_q);
      end loop;
      for i in 1 to extra_idle_cycles loop
        wait until rising_edge(clk);
        check_equal(out_valid_o, '0', "Spurious out_valid_o after all expected beats received");
      end loop;
    end procedure wait_all_done;

    -- Enqueue a packet with explicit expected ciphertext (used for NIST vector checks)
    procedure push_packet_explicit (
      icb               : in std_logic_vector(127 downto 0);
      aad_blocks        : in slv128_array_t;
      aad_keeps         : in slv16_array_t;
      pt_blocks         : in slv128_array_t;
      pt_keeps          : in slv16_array_t;
      exp_ct_blocks     : in slv128_array_t;
      append_empty_last : in boolean := false;
      icb_delay         : in integer := 0;
      first_data_delay  : in integer := 0
    ) is
      variable v_first   : boolean := true;
      variable v_delay   : integer;
      variable v_is_last : boolean;
      variable v_masked  : std_logic_vector(127 downto 0);
    begin
      push_std_ulogic_vector(icb_tx_q, icb);
      push_integer(icb_tx_q, icb_delay);

      if (aad_blocks'length = 0 and pt_blocks'length = 0) then
        -- Empty 0-byte frame (keep = 0x0000, last = 1)
        push_std_ulogic_vector(data_tx_q, (127 downto 0 => '0'));
        push_std_ulogic_vector(data_tx_q, (15 downto 0 => '0'));
        push_boolean(data_tx_q, true);
        push_boolean(data_tx_q, false);
        push_integer(data_tx_q, first_data_delay);

        push_std_ulogic_vector(exp_rx_q, (127 downto 0 => '0'));
        push_std_ulogic_vector(exp_rx_q, (15 downto 0 => '0'));
        push_boolean(exp_rx_q, true);
        push_boolean(exp_rx_q, false);
        return;
      end if;

      for i in aad_blocks'range loop
        v_delay   := first_data_delay when v_first else 0;
        v_first   := false;
        v_is_last := (i = aad_blocks'high) and (pt_blocks'length = 0) and (not append_empty_last);
        v_masked  := mask_block(aad_blocks(i), aad_keeps(i));

        push_std_ulogic_vector(data_tx_q, v_masked);
        push_std_ulogic_vector(data_tx_q, aad_keeps(i));
        push_boolean(data_tx_q, v_is_last);
        push_boolean(data_tx_q, true);
        push_integer(data_tx_q, v_delay);

        push_std_ulogic_vector(exp_rx_q, v_masked);
        push_std_ulogic_vector(exp_rx_q, aad_keeps(i));
        push_boolean(exp_rx_q, v_is_last);
        push_boolean(exp_rx_q, true);
      end loop;

      for i in pt_blocks'range loop
        v_delay   := first_data_delay when v_first else 0;
        v_first   := false;
        v_is_last := (i = pt_blocks'high) and (not append_empty_last);
        v_masked  := mask_block(pt_blocks(i), pt_keeps(i));

        push_std_ulogic_vector(data_tx_q, v_masked);
        push_std_ulogic_vector(data_tx_q, pt_keeps(i));
        push_boolean(data_tx_q, v_is_last);
        push_boolean(data_tx_q, false);
        push_integer(data_tx_q, v_delay);

        push_std_ulogic_vector(exp_rx_q, mask_block(exp_ct_blocks(i), pt_keeps(i)));
        push_std_ulogic_vector(exp_rx_q, pt_keeps(i));
        push_boolean(exp_rx_q, v_is_last);
        push_boolean(exp_rx_q, false);
      end loop;

      if (append_empty_last) then
        push_std_ulogic_vector(data_tx_q, (127 downto 0 => '0'));
        push_std_ulogic_vector(data_tx_q, (15 downto 0 => '0'));
        push_boolean(data_tx_q, true);
        push_boolean(data_tx_q, false);
        push_integer(data_tx_q, 0);

        push_std_ulogic_vector(exp_rx_q, (127 downto 0 => '0'));
        push_std_ulogic_vector(exp_rx_q, (15 downto 0 => '0'));
        push_boolean(exp_rx_q, true);
        push_boolean(exp_rx_q, false);
      end if;
    end procedure push_packet_explicit;

    -- Enqueue a packet computing expected ciphertext via the VHDL golden model
    procedure push_packet_golden (
      key_256_msb       : in std_logic_vector(255 downto 0);
      ktype             : in std_logic_vector(1 downto 0);
      icb               : in std_logic_vector(127 downto 0);
      aad_blocks        : in slv128_array_t;
      aad_keeps         : in slv16_array_t;
      pt_blocks         : in slv128_array_t;
      pt_keeps          : in slv16_array_t;
      append_empty_last : in boolean := false;
      icb_delay         : in integer := 0;
      first_data_delay  : in integer := 0
    ) is
      variable v_cb : std_logic_vector(127 downto 0) := icb;
      variable v_ct : slv128_array_t(pt_blocks'range);
      variable v_ks : std_logic_vector(127 downto 0);
    begin
      for i in pt_blocks'range loop
        v_ks    := aes_encrypt_block(key_256_msb, ktype, v_cb);
        v_ct(i) := mask_block(mask_block(pt_blocks(i), pt_keeps(i)) xor v_ks, pt_keeps(i));
        v_cb    := inc32(v_cb);
      end loop;

      push_packet_explicit(
                           icb               => icb,
                           aad_blocks        => aad_blocks,
                           aad_keeps         => aad_keeps,
                           pt_blocks         => pt_blocks,
                           pt_keeps          => pt_keeps,
                           exp_ct_blocks     => v_ct,
                           append_empty_last => append_empty_last,
                           icb_delay         => icb_delay,
                           first_data_delay  => first_data_delay
                         );
    end procedure push_packet_golden;

    -- Local variables for test scenarios
    variable v_cb       : std_logic_vector(127 downto 0);
    variable v_ks       : std_logic_vector(127 downto 0);
    variable v_key256   : std_logic_vector(255 downto 0);
    variable v_icb      : std_logic_vector(127 downto 0);
    variable v_pt5      : slv128_array_t(0 to 4);
    variable v_k5       : slv16_array_t(0 to 4);
    variable v_one_d    : slv128_array_t(0 to 0);
    variable v_one_k    : slv16_array_t(0 to 0);
    variable v_one_ct   : slv128_array_t(0 to 0);
    variable v_ktype    : std_logic_vector(1 downto 0);
    variable v_n_aad    : integer;
    variable v_n_pt     : integer;
    variable v_last_len : integer;
    variable v_icb_sp   : integer;
    variable v_dat_sp   : integer;
    variable v_out_sp   : integer;
    variable v_ksel     : integer;
    variable v_roll     : integer;
    variable v_aad_buf  : slv128_array_t(0 to 3);
    variable v_aad_kbuf : slv16_array_t(0 to 3);
    variable v_pt_buf   : slv128_array_t(0 to 7);
    variable v_pt_kbuf  : slv16_array_t(0 to 7);
  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop

      -------------------------------------------------------------------------
      if run("golden_model_self_check") then
        -------------------------------------------------------------------------
        info("Validating pure-VHDL FIPS-197 + GCTR golden model against NIST vectors");
        -- TC2 (AES-128)
        v_ks := aes_encrypt_block(pack_key(C_TC2_KEY, true), C_KEY_128, C_TC2_ICB);
        check_equal(C_TC2_PT xor v_ks, C_TC2_CT, "Golden model failed NIST TC2");
        -- TC3/TC4 (AES-128)
        v_cb := C_TC_ICB;
        for i in 0 to 3 loop
          v_ks := aes_encrypt_block(pack_key(C_TC_KEY128, true), C_KEY_128, v_cb);
          check_equal(C_TC_PT64(i) xor v_ks, C_TC3_CT64(i), "Golden model failed NIST TC3 blk " & integer'image(i));
          v_cb := inc32(v_cb);
        end loop;
        -- TC10 (AES-192)
        v_cb := C_TC_ICB;
        for i in 0 to 3 loop
          v_ks := aes_encrypt_block(pack_key(C_TC_KEY192, true), C_KEY_192, v_cb);
          check_equal(mask_block(C_TC_PT60(i) xor v_ks, C_TC_KEEP60(i)), C_TC10_CT60(i),
                      "Golden model failed NIST TC10 blk " & integer'image(i));
          v_cb := inc32(v_cb);
        end loop;
        -- TC16 (AES-256)
        v_cb := C_TC_ICB;
        for i in 0 to 3 loop
          v_ks := aes_encrypt_block(C_TC_KEY256, C_KEY_256, v_cb);
          check_equal(mask_block(C_TC_PT60(i) xor v_ks, C_TC_KEEP60(i)), C_TC16_CT60(i),
                      "Golden model failed NIST TC16 blk " & integer'image(i));
          v_cb := inc32(v_cb);
        end loop;

      -------------------------------------------------------------------------
      elsif run("nist_aes128_tc2_single_block") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC2_KEY, C_KEY_128);
        v_one_d(0)  := C_TC2_PT;
        v_one_k(0)  := x"ffff";
        v_one_ct(0) := C_TC2_CT;
        push_packet_explicit(C_TC2_ICB, C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k, v_one_ct);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("nist_aes128_tc3_tc4_aad_partial") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY128, C_KEY_128);
        -- Back-to-back TC3 (64B, no AAD) + TC4 (20B partial AAD + 60B partial PT)
        push_packet_explicit(C_TC_ICB, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC_PT64, C_TC_KEEP64, C_TC3_CT64);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("nist_aes192_tc10") then
        -------------------------------------------------------------------------
        reset_dut;
        if (G_ENABLE_AES192) then
          load_key(C_TC_KEY192, C_KEY_192);
          push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC10_CT60);
          wait_all_done;
        else
          info("G_ENABLE_AES192=false: checking key_error_o assertion for AES-192");
          load_key(C_TC_KEY192, C_KEY_192, expect_error => true);
        end if;

      -------------------------------------------------------------------------
      elsif run("nist_aes256_tc16") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY256, C_KEY_256);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC16_CT60);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("invalid_key_type_error") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY256, C_KEY_INV, expect_error => true);

      -------------------------------------------------------------------------
      elsif run("encrypt_decrypt_involution") then
        -------------------------------------------------------------------------
        reset_dut;
        -- AES-128: feed TC4 ciphertext back in -> must recover TC4 plaintext
        load_key(C_TC_KEY128, C_KEY_128);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC4_CT60, C_TC_KEEP60, C_TC_PT60);
        wait_all_done;

        -- AES-256: feed TC16 ciphertext back in -> must recover TC16 plaintext
        load_key(C_TC_KEY256, C_KEY_256);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC16_CT60, C_TC_KEEP60, C_TC_PT60);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("counter_inc32_wraparound") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY128, C_KEY_128);
        -- Counter sequence: FFFFFFFE -> FFFFFFFF -> 00000000 -> 00000001 -> 00000002
        -- Upper 96 bits (CAFEBABEFACEDBADDECAF888) MUST NOT increment!
        v_icb := x"cafebabefacedbaddecaf888fffffffe";
        for i in 0 to 4 loop
          v_pt5(i) := std_logic_vector(to_unsigned(16#11223340# + i, 32))
                      & x"5566778899aabbccddeeff00";
          v_k5(i)  := x"ffff";
        end loop;
        v_k5(4) := x"ff00";
        push_packet_golden(pack_key(C_TC_KEY128, true), C_KEY_128, v_icb, C_EMPTY_DATA, C_EMPTY_KEEP, v_pt5, v_k5);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("aad_only_and_empty_frames") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY128, C_KEY_128);
        v_key256 := pack_key(C_TC_KEY128, true);

        -- 1. AAD-only full + partial (GMAC)
        push_packet_golden(v_key256, C_KEY_128, x"00000000000000000000000100000002",
                           C_TC_AAD, C_TC_AAD_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP);
        -- 2. AAD-only single partial beat
        v_one_d(0) := x"aabbcc00000000000000000000000000";
        v_one_k(0) := x"e000";
        push_packet_golden(v_key256, C_KEY_128, x"00000000000000000000000200000002",
                           v_one_d, v_one_k, C_EMPTY_DATA, C_EMPTY_KEEP);
        -- 3. Truly empty frame (keep=0x0000, last=1)
        push_packet_golden(v_key256, C_KEY_128, x"00000000000000000000000300000002",
                           C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP);
        -- 4. Payload followed by trailing empty last beat (keep=0x0000, last=1)
        v_one_d(0) := C_TC_PT64(0);
        v_one_k(0) := x"ffff";
        push_packet_golden(v_key256, C_KEY_128, C_TC_ICB,
                           C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k, append_empty_last => true);
        -- 5. Normal TC4 immediately after to confirm 1-ICB-per-packet stayed locked in sync
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("all_partial_byte_lengths") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY256, C_KEY_256);
        for n in 1 to 16 loop
          v_one_d(0) := x"0123456789abcdef1032547698badcfe";
          v_one_k(0) := make_keep(n);
          v_icb      := x"deadbeefcafebabe00000000" & std_logic_vector(to_unsigned(n, 32));
          push_packet_golden(C_TC_KEY256, C_KEY_256, v_icb, C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k);
        end loop;
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("icb_data_skew_and_backpressure") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY128, C_KEY_128);
        v_key256 := pack_key(C_TC_KEY128, true);

        -- A: Data arrives 20 cycles BEFORE ICB (DUT must hold off data until ICB arrives)
        set_stalls(0, 0, 0);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60,
                             icb_delay => 20, first_data_delay => 0);
        wait_all_done;

        -- B: ICB arrives 20 cycles BEFORE Data
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60,
                             icb_delay => 0, first_data_delay => 20);
        wait_all_done;

        -- C: Heavy simultaneous backpressure (70% stall on output, 40% on inputs)
        set_stalls(40, 40, 70);
        for p in 0 to 3 loop
          push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60);
        end loop;
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("back_to_back_and_rekeying") then
        -------------------------------------------------------------------------
        reset_dut;
        set_stalls(0, 0, 0);

        -- Burst 1: AES-128 zero-bubble back-to-back
        load_key(C_TC_KEY128, C_KEY_128);
        push_packet_explicit(C_TC_ICB, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC_PT64, C_TC_KEEP64, C_TC3_CT64);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60);
        wait_all_done(extra_idle_cycles => 1);

        -- Re-key to AES-256 without resetting DUT
        load_key(C_TC_KEY256, C_KEY_256);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC16_CT60);
        wait_all_done(extra_idle_cycles => 1);

        -- Re-key back to AES-128 (TC2)
        load_key(C_TC2_KEY, C_KEY_128);
        v_one_d(0)  := C_TC2_PT;
        v_one_k(0)  := x"ffff";
        v_one_ct(0) := C_TC2_CT;
        push_packet_explicit(C_TC2_ICB, C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k, v_one_ct);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("mid_packet_sync_reset") then
        -------------------------------------------------------------------------
        reset_dut;
        load_key(C_TC_KEY256, C_KEY_256);
        -- Force output stall so DUT stays busy mid-packet
        out_force_stall <= true;
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC16_CT60);

        -- Let DUT ingest AAD and enter AES rounds
        for i in 1 to 25 loop
          wait until rising_edge(clk);
        end loop;

        -- Assert synchronous reset mid-flight, then reload and verify clean operation
        reset_dut(cycles => 4);
        load_key(C_TC_KEY128, C_KEY_128);
        push_packet_explicit(C_TC_ICB, C_TC_AAD, C_TC_AAD_KEEP, C_TC_PT60, C_TC_KEEP60, C_TC4_CT60);
        wait_all_done;

      -------------------------------------------------------------------------
      elsif run("randomized_fuzz_stress") then
        -------------------------------------------------------------------------
        reset_dut;
        for pkt in 1 to 40 loop
          -- Re-key every 5 packets
          if (((pkt - 1) mod 5) = 0) then
            if (pkt > 1) then
              wait_all_done(extra_idle_cycles => 1);
            end if;
            if (G_ENABLE_AES192) then
              rand_int(0, 2, v_ksel, f_s1, f_s2);
            else
              rand_int(0, 1, v_ksel, f_s1, f_s2);
              if (v_ksel = 1) then
                v_ksel := 2;
              end if;
            end if;

            rand_slv128(v_key256(255 downto 128), f_s1, f_s2);
            rand_slv128(v_key256(127 downto 0), f_s1, f_s2);

            if (v_ksel = 0) then
              v_ktype := C_KEY_128;
              load_key(v_key256(255 downto 128), v_ktype);
            elsif (v_ksel = 1) then
              v_ktype := C_KEY_192;
              load_key(v_key256(255 downto 64), v_ktype);
            else
              v_ktype := C_KEY_256;
              load_key(v_key256, v_ktype);
            end if;
          end if;

          -- Random stall profile per packet
          rand_int(0, 40, v_icb_sp, f_s1, f_s2);
          rand_int(0, 40, v_dat_sp, f_s1, f_s2);
          rand_int(0, 60, v_out_sp, f_s1, f_s2);
          set_stalls(v_icb_sp, v_dat_sp, v_out_sp);

          -- Random ICB (25% bias near 32-bit counter rollover)
          rand_slv128(v_icb, f_s1, f_s2);
          rand_int(0, 3, v_roll, f_s1, f_s2);
          if (v_roll = 0) then
            v_icb(31 downto 0) := x"fffffffd";
          end if;

          rand_int(0, 4, v_n_aad, f_s1, f_s2);
          rand_int(0, 8, v_n_pt, f_s1, f_s2);

          for i in 0 to v_n_aad - 1 loop
            rand_slv128(v_aad_buf(i), f_s1, f_s2);
            if (i = v_n_aad - 1) then
              rand_int(1, 16, v_last_len, f_s1, f_s2);
              v_aad_kbuf(i) := make_keep(v_last_len);
            else
              v_aad_kbuf(i) := x"ffff";
            end if;
          end loop;

          for i in 0 to v_n_pt - 1 loop
            rand_slv128(v_pt_buf(i), f_s1, f_s2);
            if (i = v_n_pt - 1) then
              rand_int(1, 16, v_last_len, f_s1, f_s2);
              v_pt_kbuf(i) := make_keep(v_last_len);
            else
              v_pt_kbuf(i) := x"ffff";
            end if;
          end loop;

          if (v_n_aad = 0 and v_n_pt = 0) then
            push_packet_golden(v_key256, v_ktype, v_icb, C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP);
          elsif (v_n_aad = 0) then
            push_packet_golden(v_key256, v_ktype, v_icb,
                               C_EMPTY_DATA, C_EMPTY_KEEP, v_pt_buf(0 to v_n_pt - 1), v_pt_kbuf(0 to v_n_pt - 1));
          elsif (v_n_pt = 0) then
            push_packet_golden(v_key256, v_ktype, v_icb,
                               v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1), C_EMPTY_DATA, C_EMPTY_KEEP);
          else
            push_packet_golden(v_key256, v_ktype, v_icb,
                               v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1),
                               v_pt_buf(0 to v_n_pt - 1), v_pt_kbuf(0 to v_n_pt - 1));
          end if;
        end loop;
        wait_all_done;

      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 20 ms);
end architecture tb;
