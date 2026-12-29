library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;
  context vunit_lib.com_context;
use vunit_lib.axi_stream_pkg.all;
use vunit_lib.stream_master_pkg.all;
use vunit_lib.stream_slave_pkg.all;
use vunit_lib.sync_pkg.all;

library osvvm;
use osvvm.randompkg.all;

use work.aes_pkg.all;
use work.aes_funcs.all;

entity tb_aes_gcm is
  generic (
    RUNNER_CFG        : string;
    G_ENABLE_AES192   : boolean  := true;
    G_PIPELINED       : boolean  := false;
    G_AXIS_DATA_W     : positive := 128;
    G_AXIS_BIG_ENDIAN : boolean  := false;
    G_GHASH_RADIX     : positive := 16;
    G_IN_REG_TYPE     : natural  := 2;
    G_OUT_REG_TYPE    : natural  := 2;
    MASTER_STALL_PCT  : natural  := 0;
    SLAVE_STALL_PCT   : natural  := 0
  );
end entity tb_aes_gcm;

architecture tb of tb_aes_gcm is

  constant C_CLK_PERIOD : time     := 10 ns;
  constant C_KEEP_W     : positive := G_AXIS_DATA_W / 8;
  constant C_ID_W       : positive := 4;
  constant C_DEST_W     : positive := 4;
  constant C_USER_W     : positive := 1;

  type     byte_arr_t is array(natural range <>) of std_logic_vector(7 downto 0);
  constant C_EMPTY_BYTES : byte_arr_t(1 to 0) := (others => (others => '0'));

  ------------------------------------------------------------------------------
  -- Official NIST SP 800-38D Test Vectors (96-bit IV)
  ------------------------------------------------------------------------------
  -- TC1 & TC2 (AES-128, K = 0^128, IV = 0^96)
  constant C_TC12_KEY : std_logic_vector(255 downto 0) := (others => '0');
  constant C_TC12_IV  : std_logic_vector(95 downto 0)  := (others => '0');
  constant C_TC1_TAG  : std_logic_vector(127 downto 0) := x"58e2fccefa7e3061367f1d57a4e7455a";
  constant C_TC2_PT   : std_logic_vector(127 downto 0) := (others => '0');
  constant C_TC2_CT   : std_logic_vector(127 downto 0) := x"0388dace60b6a392f328c2b971b2fe78";
  constant C_TC2_TAG  : std_logic_vector(127 downto 0) := x"ab6e47d42cec13bdf53a67b21257bddf";

  -- Shared keys/IV/AAD/PT for TC3, TC4 (AES-128), TC10 (AES-192), TC16 (AES-256)
  constant C_KEY128 : std_logic_vector(255 downto 0) := x"feffe9928665731c6d6a8f9467308308" & (127 downto 0 => '0');
  constant C_KEY192 : std_logic_vector(255 downto 0) := x"feffe9928665731c6d6a8f9467308308feffe9928665731c" & (63 downto 0 => '0');
  constant C_KEY256 : std_logic_vector(255 downto 0) := x"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
  constant C_TC_IV  : std_logic_vector(95 downto 0)  := x"cafebabefacedbaddecaf888";

  constant C_TC_AAD20 : std_logic_vector(159 downto 0) := x"feedfacedeadbeeffeedfacedeadbeefabaddad2";
  constant C_TC_PT64  : std_logic_vector(511 downto 0) :=
                                                          x"d9313225f88406e5a55909c5aff5269a" &
                                                          x"86a7a9531534f7da2e4c303d8a318a72" &
                                                          x"1c3c0c95956809532fcf0e2449a6b525" &
                                                          x"b16aedf5aa0de657ba637b391aafd255";
  constant C_TC_PT60  : std_logic_vector(479 downto 0) := C_TC_PT64(511 downto 32);

  constant C_TC3_CT64 : std_logic_vector(511 downto 0) :=
                                                          x"42831ec2217774244b7221b784d0d49c" &
                                                          x"e3aa212f2c02a4e035c17e2329aca12e" &
                                                          x"21d514b25466931c7d8f6a5aac84aa05" &
                                                          x"1ba30b396a0aac973d58e091473f5985";
  constant C_TC3_TAG  : std_logic_vector(127 downto 0) := x"4d5c2af327cd64a62cf35abd2ba6fab4";

  constant C_TC4_CT60 : std_logic_vector(479 downto 0) := C_TC3_CT64(511 downto 32);
  constant C_TC4_TAG  : std_logic_vector(127 downto 0) := x"5bc94fbc3221a5db94fae95ae7121a47";

  constant C_TC10_CT60 : std_logic_vector(479 downto 0) :=
                                                           x"3980ca0b3c00e841eb06fac4872a2757" &
                                                           x"859e1ceaa6efd984628593b40ca1e19c" &
                                                           x"7d773d00c144c525ac619d18c84a3f47" &
                                                           x"18e2448b2fe324d9ccda2710";
  constant C_TC10_TAG  : std_logic_vector(127 downto 0) := x"2519498e80f1478f37ba55bd6d27618c";

  constant C_TC16_CT60 : std_logic_vector(479 downto 0) :=
                                                           x"522dc1f099567d07f47f37a32a84427d" &
                                                           x"643a8cdcbfe5c0c97598a2bd2555d1aa" &
                                                           x"8cb08e48590dbb3da7b08b1056828838" &
                                                           x"c5f61e6393ba7a0abcc9f662";
  constant C_TC16_TAG  : std_logic_vector(127 downto 0) := x"76fc6ece0f4e1768cddf8853bb2d551b";

  ------------------------------------------------------------------------------
  -- VUnit AXI4-Stream Verification Components
  ------------------------------------------------------------------------------
  constant C_MASTER_STALL : stall_config_t := new_stall_config(
                                                               stall_probability => real(MASTER_STALL_PCT) / 100.0,
                                                               min_stall_cycles  => 1,
                                                               max_stall_cycles  => 4
                                                             );

  constant C_SLAVE_STALL : stall_config_t := new_stall_config(
                                                              stall_probability => real(SLAVE_STALL_PCT) / 100.0,
                                                              min_stall_cycles  => 1,
                                                              max_stall_cycles  => 4
                                                            );

  constant C_DATA_MASTER : axi_stream_master_t := new_axi_stream_master(
                                                                        data_length  => G_AXIS_DATA_W,
                                                                        stall_config => C_MASTER_STALL,
                                                                        id_length    => C_ID_W,
                                                                        dest_length  => C_DEST_W,
                                                                        user_length  => C_USER_W
                                                                      );

  constant C_DATA_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                     data_length  => G_AXIS_DATA_W,
                                                                     stall_config => C_SLAVE_STALL,
                                                                     id_length    => C_ID_W,
                                                                     dest_length  => C_DEST_W,
                                                                     user_length  => C_USER_W
                                                                   );

  constant C_TAG_SLAVE : axi_stream_slave_t := new_axi_stream_slave(
                                                                    data_length  => 128,
                                                                    stall_config => C_SLAVE_STALL,
                                                                    id_length    => C_ID_W,
                                                                    dest_length  => C_DEST_W,
                                                                    user_length  => C_USER_W
                                                                  );

  constant C_S_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => G_AXIS_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 500
                                                                                        );

  constant C_M_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                          data_length => G_AXIS_DATA_W,
                                                                                          id_length   => C_ID_W,
                                                                                          dest_length => C_DEST_W,
                                                                                          user_length => C_USER_W,
                                                                                          max_waits   => 500
                                                                                        );

  constant C_TAG_CHECKER : axi_stream_protocol_checker_t := new_axi_stream_protocol_checker(
                                                                                            data_length => 128,
                                                                                            id_length   => C_ID_W,
                                                                                            dest_length => C_DEST_W,
                                                                                            user_length => C_USER_W,
                                                                                            max_waits   => 500
                                                                                          );

  ------------------------------------------------------------------------------
  -- DUT Signals
  ------------------------------------------------------------------------------
  signal aclk    : std_logic := '0';
  signal aresetn : std_logic := '0';

  signal key_i          : std_logic_vector(255 downto 0) := (others => '0');
  signal key_size_i     : std_logic_vector(1 downto 0)   := C_KT_AES128;
  signal key_valid_i    : std_logic                      := '0';
  signal key_ready_o    : std_logic;
  signal key_expanded_o : std_logic;
  signal key_error_o    : std_logic;

  signal s_axis_iv_tdata  : std_logic_vector(95 downto 0) := (others => '0');
  signal s_axis_iv_tuser  : std_logic_vector(0 downto 0)  := "0";
  signal s_axis_iv_tvalid : std_logic                     := '0';
  signal s_axis_iv_tready : std_logic;

  signal s_axis_exp_tag_tdata  : std_logic_vector(127 downto 0) := (others => '0');
  signal s_axis_exp_tag_tvalid : std_logic                      := '0';
  signal s_axis_exp_tag_tready : std_logic;

  signal s_axis_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal s_axis_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal s_axis_tstrb  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal s_axis_tvalid : std_logic;
  signal s_axis_tready : std_logic;
  signal s_axis_tlast  : std_logic;
  signal s_axis_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal s_axis_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal s_axis_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  signal m_axis_tdata  : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
  signal m_axis_tkeep  : std_logic_vector(C_KEEP_W - 1 downto 0);
  signal m_axis_tvalid : std_logic;
  signal m_axis_tready : std_logic;
  signal m_axis_tlast  : std_logic;
  signal m_axis_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal m_axis_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal m_axis_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  signal m_axis_tag_tdata  : std_logic_vector(127 downto 0);
  signal m_axis_tag_tvalid : std_logic;
  signal m_axis_tag_tready : std_logic;
  signal m_axis_tag_tlast  : std_logic;
  signal m_axis_tag_tid    : std_logic_vector(C_ID_W - 1 downto 0);
  signal m_axis_tag_tdest  : std_logic_vector(C_DEST_W - 1 downto 0);
  signal m_axis_tag_tuser  : std_logic_vector(C_USER_W - 1 downto 0);

  signal w_force_stall : std_logic := '0';
  signal w_vc_m_tvalid : std_logic;
  signal w_vc_m_tready : std_logic;

  -- Cycle & output beat monitor for line-rate throughput verification
  signal r_cycle_cnt  : natural   := 0;
  signal r_m_beat_cnt : natural   := 0;
  signal w_clear_cnt  : std_logic := '0';

  ------------------------------------------------------------------------------
  -- Pure-VHDL Golden Reference Model (FIPS-197 AES + NIST SP 800-38D GCM)
  ------------------------------------------------------------------------------
  function slv_to_bytes (
    vec : std_logic_vector
  ) return byte_arr_t is
    constant C_LEN  : natural                                   := vec'length / 8;
    variable v_norm : std_logic_vector(vec'length - 1 downto 0) := vec;
    variable v_res  : byte_arr_t(0 to C_LEN - 1);
  begin
    for i in 0 to C_LEN - 1 loop
      v_res(i) := v_norm(vec'length - 1 - 8 * i downto vec'length - 8 - 8 * i);
    end loop;
    return v_res;
  end function slv_to_bytes;

  function aes_encrypt_ref (
    key256 : std_logic_vector(255 downto 0);
    ksize  : std_logic_vector(1 downto 0);
    blk    : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    variable v_nr    : integer;
    variable v_nk    : integer;
    variable v_rks   : round_keys_w_arr_t;
    variable v_rk    : round_key_t;
    variable v_state : state_bytes_t;
  begin
    case ksize is
      when C_KT_AES128 =>
        v_nr := 10;
        v_nk := 4;
      when C_KT_AES192 =>
        v_nr := 12;
        v_nk := 6;
      when others =>
        v_nr := 14;
        v_nk := 8;
    end case;

    v_rks   := aes_key_expansion(slv_to_kw(key256), v_nr, v_nk);
    v_state := slv_to_stb(blk);

    v_rk    := (v_rks(0), v_rks(1), v_rks(2), v_rks(3));
    v_state := aes_add_round_key(v_state, rk_to_stb(v_rk));

    for r in 1 to v_nr loop
      v_state := aes_sub_bytes(v_state);
      v_state := aes_shift_rows(v_state);
      if (r < v_nr) then
        v_state := aes_mix_columns(v_state);
      end if;
      v_rk    := (v_rks(4 * r), v_rks(4 * r + 1), v_rks(4 * r + 2), v_rks(4 * r + 3));
      v_state := aes_add_round_key(v_state, rk_to_stb(v_rk));
    end loop;

    return stb_to_slv(v_state);
  end function aes_encrypt_ref;

  function gf128_mul_ref (
    x : std_logic_vector(127 downto 0);
    y : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
    constant C_R : std_logic_vector(127 downto 0) := x"e1000000000000000000000000000000";
    variable v_z : std_logic_vector(127 downto 0) := (others => '0');
    variable v_v : std_logic_vector(127 downto 0) := y;
  begin
    for i in 0 to 127 loop
      if (x(127 - i) = '1') then
        v_z := v_z xor v_v;
      end if;
      if (v_v(0) = '0') then
        v_v := '0' & v_v(127 downto 1);
      else
        v_v := ('0' & v_v(127 downto 1)) xor C_R;
      end if;
    end loop;
    return v_z;
  end function gf128_mul_ref;

  function inc32_ref (
    cb : std_logic_vector(127 downto 0)
  ) return std_logic_vector is
  begin
    return cb(127 downto 32) & std_logic_vector(unsigned(cb(31 downto 0)) + 1);
  end function inc32_ref;

  procedure gcm_golden_ref (
    constant c_key     : in  std_logic_vector(255 downto 0);
    constant c_ksize   : in  std_logic_vector(1 downto 0);
    constant c_iv      : in  std_logic_vector(95 downto 0);
    constant c_decrypt : in  boolean;
    constant c_aad     : in  byte_arr_t;
    constant c_in_pay  : in  byte_arr_t;
    variable v_out_pay : out byte_arr_t;
    variable v_tag     : out std_logic_vector(127 downto 0)
  ) is
    variable v_h       : std_logic_vector(127 downto 0);
    variable v_j0      : std_logic_vector(127 downto 0);
    variable v_ej0     : std_logic_vector(127 downto 0);
    variable v_cb      : std_logic_vector(127 downto 0);
    variable v_ks      : std_logic_vector(127 downto 0);
    variable v_y       : std_logic_vector(127 downto 0) := (others => '0');
    variable v_blk     : std_logic_vector(127 downto 0);
    variable v_ct_byte : std_logic_vector(7 downto 0);
    variable v_n_blks  : natural;
    variable v_idx     : natural;
    variable v_len_blk : std_logic_vector(127 downto 0);
  begin
    v_h   := aes_encrypt_ref(c_key, c_ksize, (127 downto 0 => '0'));
    v_j0  := c_iv & x"00000001";
    v_ej0 := aes_encrypt_ref(c_key, c_ksize, v_j0);
    v_cb  := inc32_ref(v_j0);

    -- Hash AAD blocks (zero-padded to 128-bit boundary)
    if (c_aad'length > 0) then
      v_n_blks := (c_aad'length + 15) / 16;
      for b in 0 to v_n_blks - 1 loop
        v_blk := (others => '0');
        for lane in 0 to 15 loop
          v_idx := b * 16 + lane;
          if (v_idx < c_aad'length) then
            v_blk(127 - 8 * lane downto 120 - 8 * lane) := c_aad(c_aad'low + v_idx);
          end if;
        end loop;
        v_y := gf128_mul_ref(v_y xor v_blk, v_h);
      end loop;
    end if;

    -- GCTR encrypt/decrypt payload and hash ciphertext blocks
    if (c_in_pay'length > 0) then
      v_n_blks := (c_in_pay'length + 15) / 16;
      for b in 0 to v_n_blks - 1 loop
        v_ks  := aes_encrypt_ref(c_key, c_ksize, v_cb);
        v_cb  := inc32_ref(v_cb);
        v_blk := (others => '0');
        for lane in 0 to 15 loop
          v_idx := b * 16 + lane;
          if (v_idx < c_in_pay'length) then
            v_out_pay(v_out_pay'low + v_idx) := c_in_pay(c_in_pay'low + v_idx) xor v_ks(127 - 8 * lane downto 120 - 8 * lane);
            if (c_decrypt) then
              v_ct_byte := c_in_pay(c_in_pay'low + v_idx);
            else
              v_ct_byte := v_out_pay(v_out_pay'low + v_idx);
            end if;
            v_blk(127 - 8 * lane downto 120 - 8 * lane) := v_ct_byte;
          end if;
        end loop;
        v_y := gf128_mul_ref(v_y xor v_blk, v_h);
      end loop;
    end if;

    v_len_blk := std_logic_vector(to_unsigned(c_aad'length * 8, 64)) &
                 std_logic_vector(to_unsigned(c_in_pay'length * 8, 64));
    v_y       := gf128_mul_ref(v_y xor v_len_blk, v_h);
    v_tag     := v_y xor v_ej0;
  end procedure gcm_golden_ref;

begin

  aclk <= not aclk after C_CLK_PERIOD / 2;

  m_axis_tready <= w_vc_m_tready and (not w_force_stall);
  w_vc_m_tvalid <= m_axis_tvalid and (not w_force_stall);

  u_dut : entity work.aes_gcm(rtl)
    generic map (
      G_ENABLE_AES192   => G_ENABLE_AES192,
      G_PIPELINED       => G_PIPELINED,
      G_AXIS_DATA_W     => G_AXIS_DATA_W,
      G_AXIS_BIG_ENDIAN => G_AXIS_BIG_ENDIAN,
      G_GHASH_RADIX     => G_GHASH_RADIX,
      G_VERIFY_TAG      => true,
      G_ID_EN           => true,
      G_ID_W            => C_ID_W,
      G_DEST_EN         => true,
      G_DEST_W          => C_DEST_W,
      G_IN_REG_TYPE     => G_IN_REG_TYPE,
      G_OUT_REG_TYPE    => G_OUT_REG_TYPE
    )
    port map (
      aclk                  => aclk,
      aresetn               => aresetn,
      zeroize_i             => '0',
      tag_len_i             => (others => '0'),
      key_i                 => key_i,
      key_size_i            => key_size_i,
      key_valid_i           => key_valid_i,
      key_ready_o           => key_ready_o,
      key_expanded_o        => key_expanded_o,
      key_error_o           => key_error_o,
      s_axis_iv_tdata       => s_axis_iv_tdata,
      s_axis_iv_tuser       => s_axis_iv_tuser,
      s_axis_iv_tvalid      => s_axis_iv_tvalid,
      s_axis_iv_tready      => s_axis_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => (others => '0'),
      s_axis_exp_tag_tdata  => s_axis_exp_tag_tdata,
      s_axis_exp_tag_tvalid => s_axis_exp_tag_tvalid,
      s_axis_exp_tag_tready => s_axis_exp_tag_tready,
      s_axis_tdata          => s_axis_tdata,
      s_axis_tkeep          => s_axis_tkeep,
      s_axis_tvalid         => s_axis_tvalid,
      s_axis_tready         => s_axis_tready,
      s_axis_tlast          => s_axis_tlast,
      s_axis_tid            => s_axis_tid,
      s_axis_tdest          => s_axis_tdest,
      s_axis_tuser          => s_axis_tuser,
      m_axis_tdata          => m_axis_tdata,
      m_axis_tkeep          => m_axis_tkeep,
      m_axis_tvalid         => m_axis_tvalid,
      m_axis_tready         => m_axis_tready,
      m_axis_tlast          => m_axis_tlast,
      m_axis_tid            => m_axis_tid,
      m_axis_tdest          => m_axis_tdest,
      m_axis_tuser          => m_axis_tuser,
      m_axis_tag_tdata      => m_axis_tag_tdata,
      m_axis_tag_tvalid     => m_axis_tag_tvalid,
      m_axis_tag_tready     => m_axis_tag_tready,
      m_axis_tag_tlast      => m_axis_tag_tlast,
      m_axis_tag_tid        => m_axis_tag_tid,
      m_axis_tag_tdest      => m_axis_tag_tdest,
      m_axis_tag_tuser      => m_axis_tag_tuser
    );

  u_data_master : entity vunit_lib.axi_stream_master(a)
    generic map (
      MASTER => C_DATA_MASTER
    )
    port map (
      aclk   => aclk,
      tvalid => s_axis_tvalid,
      tready => s_axis_tready,
      tdata  => s_axis_tdata,
      tlast  => s_axis_tlast,
      tkeep  => s_axis_tkeep,
      tstrb  => s_axis_tstrb,
      tid    => s_axis_tid,
      tdest  => s_axis_tdest,
      tuser  => s_axis_tuser
    );

  u_data_slave : entity vunit_lib.axi_stream_slave(a)
    generic map (
      SLAVE => C_DATA_SLAVE
    )
    port map (
      aclk   => aclk,
      tvalid => w_vc_m_tvalid,
      tready => w_vc_m_tready,
      tdata  => m_axis_tdata,
      tlast  => m_axis_tlast,
      tkeep  => m_axis_tkeep,
      tstrb  => m_axis_tkeep,
      tid    => m_axis_tid,
      tdest  => m_axis_tdest,
      tuser  => m_axis_tuser
    );

  u_tag_slave : entity vunit_lib.axi_stream_slave(a)
    generic map (
      SLAVE => C_TAG_SLAVE
    )
    port map (
      aclk   => aclk,
      tvalid => m_axis_tag_tvalid,
      tready => m_axis_tag_tready,
      tdata  => m_axis_tag_tdata,
      tlast  => m_axis_tag_tlast,
      tkeep  => (15 downto 0 => '1'),
      tstrb  => (15 downto 0 => '1'),
      tid    => m_axis_tag_tid,
      tdest  => m_axis_tag_tdest,
      tuser  => m_axis_tag_tuser
    );

  u_s_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_S_CHECKER
    )
    port map (
      aclk     => aclk,
      areset_n => aresetn,
      tvalid   => s_axis_tvalid,
      tready   => s_axis_tready or (not aresetn),
      tdata    => s_axis_tdata,
      tlast    => s_axis_tlast,
      tkeep    => s_axis_tkeep,
      tstrb    => s_axis_tstrb,
      tid      => s_axis_tid,
      tdest    => s_axis_tdest,
      tuser    => s_axis_tuser
    );

  u_m_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_M_CHECKER
    )
    port map (
      aclk     => aclk,
      areset_n => aresetn,
      tvalid   => m_axis_tvalid,
      tready   => m_axis_tready or (not aresetn),
      tdata    => m_axis_tdata,
      tlast    => m_axis_tlast,
      tkeep    => m_axis_tkeep,
      tstrb    => m_axis_tkeep,
      tid      => m_axis_tid,
      tdest    => m_axis_tdest,
      tuser    => m_axis_tuser
    );

  u_tag_checker : entity vunit_lib.axi_stream_protocol_checker(a)
    generic map (
      PROTOCOL_CHECKER => C_TAG_CHECKER
    )
    port map (
      aclk     => aclk,
      areset_n => aresetn,
      tvalid   => m_axis_tag_tvalid,
      tready   => m_axis_tag_tready or (not aresetn),
      tdata    => m_axis_tag_tdata,
      tlast    => m_axis_tag_tlast,
      tkeep    => (15 downto 0 => '1'),
      tstrb    => (15 downto 0 => '1'),
      tid      => m_axis_tag_tid,
      tdest    => m_axis_tag_tdest,
      tuser    => m_axis_tag_tuser
    );

  p_perf_mon : process (aclk) is
  begin
    if rising_edge(aclk) then
      if (aresetn = '0' or w_clear_cnt = '1') then
        r_cycle_cnt  <= 0;
        r_m_beat_cnt <= 0;
      else
        r_cycle_cnt <= r_cycle_cnt + 1;
        if (m_axis_tvalid = '1' and m_axis_tready = '1') then
          r_m_beat_cnt <= r_m_beat_cnt + 1;
        end if;
      end if;
    end if;
  end process p_perf_mon;

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_cycles : positive := 4
    ) is
    begin
      aresetn               <= '0';
      w_force_stall         <= '0';
      key_valid_i           <= '0';
      s_axis_iv_tvalid      <= '0';
      s_axis_exp_tag_tvalid <= '0';
      for i in 1 to c_cycles loop
        wait until rising_edge(aclk);
      end loop;
      aresetn <= '1';
      wait until rising_edge(aclk);
    end procedure apply_reset;

    procedure load_key (
      constant c_key     : std_logic_vector(255 downto 0);
      constant c_ksize   : std_logic_vector(1 downto 0);
      constant c_exp_err : boolean := false
    ) is
    begin
      key_i       <= c_key;
      key_size_i  <= c_ksize;
      key_valid_i <= '1';
      loop
        wait until rising_edge(aclk);
        exit when (key_ready_o = '1');
      end loop;
      key_valid_i <= '0';
      key_i       <= (others => '1');

      if (c_exp_err) then
        loop
          wait until rising_edge(aclk);
          exit when (key_error_o = '1');
        end loop;
        check_equal(key_error_o, '1', "Expected key_error_o='1'");
        wait until rising_edge(aclk);
      else
        loop
          wait until rising_edge(aclk);
          check_equal(key_error_o, '0', "Unexpected key_error_o during valid key load");
          exit when (key_expanded_o = '1');
        end loop;
      end if;
    end procedure load_key;

    -- Drive a full GCM packet (IV + AAD + Payload + optional expected tag) and verify
    -- output AAD, output Payload, computed Tag, TID/TDEST, and decrypt Tag match!
    procedure run_gcm_packet (
      constant c_iv           : std_logic_vector(95 downto 0);
      constant c_decrypt      : boolean;
      constant c_aad          : byte_arr_t;
      constant c_in_pay       : byte_arr_t;
      constant c_exp_pay      : byte_arr_t;
      constant c_exp_tag      : std_logic_vector(127 downto 0);
      constant c_feed_exp_tag : std_logic_vector(127 downto 0)          := (others => '0');
      constant c_exp_match    : std_logic                               := '0';
      constant c_late_tag     : boolean                                 := false;
      constant c_tid          : std_logic_vector(C_ID_W - 1 downto 0)   := x"1";
      constant c_tdest        : std_logic_vector(C_DEST_W - 1 downto 0) := x"2"
    ) is
      variable v_beat_d    : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
      variable v_beat_k    : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_beat_last : std_logic;
      variable v_n_beats   : natural;
      variable v_idx       : natural;

      variable v_rx_aad     : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_rx_pay     : byte_arr_t(0 to 127) := (others => (others => '0'));
      variable v_rx_aad_cnt : natural              := 0;
      variable v_rx_pay_cnt : natural              := 0;

      variable v_got_d    : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
      variable v_got_last : std_logic;
      variable v_got_keep : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_got_strb : std_logic_vector(C_KEEP_W - 1 downto 0);
      variable v_got_id   : std_logic_vector(C_ID_W - 1 downto 0);
      variable v_got_dest : std_logic_vector(C_DEST_W - 1 downto 0);
      variable v_got_user : std_logic_vector(C_USER_W - 1 downto 0);
      variable v_done     : boolean := false;
      variable v_seen_pay : boolean := false;

      variable v_tag_d    : std_logic_vector(127 downto 0);
      variable v_tag_last : std_logic;
      variable v_tag_keep : std_logic_vector(15 downto 0);
      variable v_tag_strb : std_logic_vector(15 downto 0);
      variable v_tag_id   : std_logic_vector(C_ID_W - 1 downto 0);
      variable v_tag_dest : std_logic_vector(C_DEST_W - 1 downto 0);
      variable v_tag_user : std_logic_vector(C_USER_W - 1 downto 0);
    begin
      -- 1. Send 96-bit IV + mode on s_axis_iv
      s_axis_iv_tdata  <= c_iv;
      s_axis_iv_tuser  <= "1" when c_decrypt else "0";
      s_axis_iv_tvalid <= '1';
      loop
        wait until rising_edge(aclk);
        exit when (s_axis_iv_tready = '1');
      end loop;
      s_axis_iv_tvalid <= '0';

      -- 2. Queue input AAD & Payload beats into VUnit AXI-Stream Master
      if (c_aad'length = 0 and c_in_pay'length = 0) then
        push_axi_stream(
          net        => net,
          axi_stream => C_DATA_MASTER,
          tdata      => (G_AXIS_DATA_W - 1 downto 0 => '0'),
          tlast      => '1',
          tkeep      => (C_KEEP_W - 1 downto 0 => '0'),
          tstrb      => (C_KEEP_W - 1 downto 0 => '0'),
          tid        => c_tid,
          tdest      => c_tdest,
          tuser      => "0"
        );
      else
        if (c_aad'length > 0) then
          v_n_beats := (c_aad'length + C_KEEP_W - 1) / C_KEEP_W;
          for b in 0 to v_n_beats - 1 loop
            v_beat_d := (others => '0');
            v_beat_k := (others => '0');
            for lane in 0 to C_KEEP_W - 1 loop
              v_idx := b * C_KEEP_W + lane;
              if (v_idx < c_aad'length) then
                if (G_AXIS_BIG_ENDIAN) then
                  v_beat_d(G_AXIS_DATA_W - 1 - 8 * lane downto G_AXIS_DATA_W - 8 - 8 * lane) := c_aad(c_aad'low + v_idx);
                  v_beat_k(C_KEEP_W - 1 - lane)                                              := '1';
                else
                  v_beat_d(8 * lane + 7 downto 8 * lane) := c_aad(c_aad'low + v_idx);
                  v_beat_k(lane)                         := '1';
                end if;
              end if;
            end loop;
            v_beat_last := '1' when ((b = v_n_beats - 1) and (c_in_pay'length = 0)) else '0';
            push_axi_stream(
                            net        => net,
                            axi_stream => C_DATA_MASTER,
                            tdata      => v_beat_d,
                            tlast      => v_beat_last,
                            tkeep      => v_beat_k,
                            tstrb      => v_beat_k,
                            tid        => c_tid,
                            tdest      => c_tdest,
                            tuser      => "1"
                          );
          end loop;
        end if;

        if (c_in_pay'length > 0) then
          v_n_beats := (c_in_pay'length + C_KEEP_W - 1) / C_KEEP_W;
          for b in 0 to v_n_beats - 1 loop
            v_beat_d := (others => '0');
            v_beat_k := (others => '0');
            for lane in 0 to C_KEEP_W - 1 loop
              v_idx := b * C_KEEP_W + lane;
              if (v_idx < c_in_pay'length) then
                if (G_AXIS_BIG_ENDIAN) then
                  v_beat_d(G_AXIS_DATA_W - 1 - 8 * lane downto G_AXIS_DATA_W - 8 - 8 * lane) := c_in_pay(c_in_pay'low + v_idx);
                  v_beat_k(C_KEEP_W - 1 - lane)                                              := '1';
                else
                  v_beat_d(8 * lane + 7 downto 8 * lane) := c_in_pay(c_in_pay'low + v_idx);
                  v_beat_k(lane)                         := '1';
                end if;
              end if;
            end loop;
            v_beat_last := '1' when (b = v_n_beats - 1) else '0';
            push_axi_stream(
                            net        => net,
                            axi_stream => C_DATA_MASTER,
                            tdata      => v_beat_d,
                            tlast      => v_beat_last,
                            tkeep      => v_beat_k,
                            tstrb      => v_beat_k,
                            tid        => c_tid,
                            tdest      => c_tdest,
                            tuser      => "0"
                          );
          end loop;
        end if;
      end if;

      -- 3a. Early expected-tag arrival (before draining output stream)
      if (c_decrypt and (not c_late_tag)) then
        s_axis_exp_tag_tdata  <= c_feed_exp_tag;
        s_axis_exp_tag_tvalid <= '1';
        loop
          wait until rising_edge(aclk);
          exit when (s_axis_exp_tag_tready = '1');
        end loop;
        s_axis_exp_tag_tvalid <= '0';
      end if;

      -- 4. Pop all output data beats until TLAST
      while not v_done loop
        pop_axi_stream(
                       net        => net,
                       axi_stream => C_DATA_SLAVE,
                       tdata      => v_got_d,
                       tlast      => v_got_last,
                       tkeep      => v_got_keep,
                       tstrb      => v_got_strb,
                       tid        => v_got_id,
                       tdest      => v_got_dest,
                       tuser      => v_got_user
                     );

        check_equal(v_got_id, c_tid, "Output data TID mismatch");
        check_equal(v_got_dest, c_tdest, "Output data TDEST mismatch");

        if (v_got_user = "1") then
          check(not v_seen_pay, "AAD beat emitted after payload beat");
          for lane in 0 to C_KEEP_W - 1 loop
            if (G_AXIS_BIG_ENDIAN) then
              if (v_got_keep(C_KEEP_W - 1 - lane) = '1') then
                v_rx_aad(v_rx_aad_cnt) := v_got_d(G_AXIS_DATA_W - 1 - 8 * lane downto G_AXIS_DATA_W - 8 - 8 * lane);
                v_rx_aad_cnt           := v_rx_aad_cnt + 1;
              end if;
            else
              if (v_got_keep(lane) = '1') then
                v_rx_aad(v_rx_aad_cnt) := v_got_d(8 * lane + 7 downto 8 * lane);
                v_rx_aad_cnt           := v_rx_aad_cnt + 1;
              end if;
            end if;
          end loop;
        else
          if (v_got_keep /= (C_KEEP_W - 1 downto 0 => '0')) then
            v_seen_pay := true;
          end if;
          for lane in 0 to C_KEEP_W - 1 loop
            if (G_AXIS_BIG_ENDIAN) then
              if (v_got_keep(C_KEEP_W - 1 - lane) = '1') then
                v_rx_pay(v_rx_pay_cnt) := v_got_d(G_AXIS_DATA_W - 1 - 8 * lane downto G_AXIS_DATA_W - 8 - 8 * lane);
                v_rx_pay_cnt           := v_rx_pay_cnt + 1;
              end if;
            else
              if (v_got_keep(lane) = '1') then
                v_rx_pay(v_rx_pay_cnt) := v_got_d(8 * lane + 7 downto 8 * lane);
                v_rx_pay_cnt           := v_rx_pay_cnt + 1;
              end if;
            end if;
          end loop;
        end if;

        if (v_got_last = '1') then
          v_done := true;
        end if;
      end loop;

      -- 3b. Late expected-tag arrival (after all ciphertext/plaintext beats drained)
      if (c_decrypt and c_late_tag) then
        for i in 1 to 10 loop
          wait until rising_edge(aclk);
        end loop;
        s_axis_exp_tag_tdata  <= c_feed_exp_tag;
        s_axis_exp_tag_tvalid <= '1';
        loop
          wait until rising_edge(aclk);
          exit when (s_axis_exp_tag_tready = '1');
        end loop;
        s_axis_exp_tag_tvalid <= '0';
      end if;

      -- 5. Pop authentication tag beat
      pop_axi_stream(
                     net        => net,
                     axi_stream => C_TAG_SLAVE,
                     tdata      => v_tag_d,
                     tlast      => v_tag_last,
                     tkeep      => v_tag_keep,
                     tstrb      => v_tag_strb,
                     tid        => v_tag_id,
                     tdest      => v_tag_dest,
                     tuser      => v_tag_user
                   );

      check_equal(v_rx_aad_cnt, c_aad'length, "AAD byte count mismatch");
      check_equal(v_rx_pay_cnt, c_exp_pay'length, "Payload byte count mismatch");
      for i in 0 to c_aad'length - 1 loop
        check_equal(v_rx_aad(i), c_aad(c_aad'low + i), "AAD byte mismatch at index " & integer'image(i));
      end loop;
      for i in 0 to c_exp_pay'length - 1 loop
        check_equal(v_rx_pay(i), c_exp_pay(c_exp_pay'low + i), "Payload byte mismatch at index " & integer'image(i));
      end loop;

      check_equal(v_tag_d, c_exp_tag, "Authentication tag mismatch");
      check_equal(v_tag_last, '1', "m_axis_tag_tlast must always be '1'");
      check_equal(v_tag_id, c_tid, "Tag TID mismatch");
      check_equal(v_tag_dest, c_tdest, "Tag TDEST mismatch");
      check_equal(v_tag_user(0), c_exp_match, "Tag verification match flag mismatch");
    end procedure run_gcm_packet;

    variable v_aad20    : byte_arr_t(0 to 19);
    variable v_pt64     : byte_arr_t(0 to 63);
    variable v_pt60     : byte_arr_t(0 to 59);
    variable v_ct64     : byte_arr_t(0 to 63);
    variable v_ct60     : byte_arr_t(0 to 59);
    variable v_bad_ct60 : byte_arr_t(0 to 59);
    variable v_pt16     : byte_arr_t(0 to 15);
    variable v_ct16     : byte_arr_t(0 to 15);
    variable v_out64    : byte_arr_t(0 to 63);
    variable v_out60    : byte_arr_t(0 to 59);
    variable v_out16    : byte_arr_t(0 to 15);
    variable v_out0     : byte_arr_t(1 to 0);
    variable v_ref_tag  : std_logic_vector(127 downto 0);

    variable v_aad_buf  : byte_arr_t(0 to 63);
    variable v_in_buf   : byte_arr_t(0 to 95);
    variable v_exp_buf  : byte_arr_t(0 to 95);
    variable v_key256   : std_logic_vector(255 downto 0);
    variable v_ksize    : std_logic_vector(1 downto 0);
    variable v_iv       : std_logic_vector(95 downto 0);
    variable v_tid      : std_logic_vector(C_ID_W - 1 downto 0);
    variable v_tdest    : std_logic_vector(C_DEST_W - 1 downto 0);
    variable v_dec      : boolean;
    variable v_corrupt  : boolean;
    variable v_feed_tag : std_logic_vector(127 downto 0);
    variable v_exp_m    : std_logic;
    variable v_aad_len  : natural;
    variable v_pay_len  : natural;
    variable v_ksel     : natural;
    variable v_start_c  : natural;
    variable v_elapsed  : natural;
    variable v_pt512    : byte_arr_t(0 to 511);
    variable v_ct512    : byte_arr_t(0 to 511);
    variable v_beat_d   : std_logic_vector(G_AXIS_DATA_W - 1 downto 0);
    variable v_tag_d    : std_logic_vector(127 downto 0);
    variable v_tag_last : std_logic;
    variable v_tag_keep : std_logic_vector(15 downto 0);
    variable v_tag_strb : std_logic_vector(15 downto 0);
    variable v_tag_id   : std_logic_vector(C_ID_W - 1 downto 0);
    variable v_tag_dest : std_logic_vector(C_DEST_W - 1 downto 0);
    variable v_tag_user : std_logic_vector(C_USER_W - 1 downto 0);

    type     nat_arr_t is array(natural range <>) of natural;
    constant C_TEST_AAD_LENS : nat_arr_t(0 to 4) := (0, 1, 5, 19, 32);
    constant C_TEST_PAY_LENS : nat_arr_t(0 to 7) := (1, 3, 15, 16, 17, 31, 33, 60);
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    v_aad20 := slv_to_bytes(C_TC_AAD20);
    v_pt64  := slv_to_bytes(C_TC_PT64);
    v_pt60  := slv_to_bytes(C_TC_PT60);
    v_ct64  := slv_to_bytes(C_TC3_CT64);
    v_ct60  := slv_to_bytes(C_TC4_CT60);
    v_pt16  := slv_to_bytes(C_TC2_PT);
    v_ct16  := slv_to_bytes(C_TC2_CT);

    while test_suite loop
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. Pure-VHDL Golden Model Self-Check against Official NIST Vectors
      --------------------------------------------------------------------------
      if run("test_golden_model_self_check") then
        gcm_golden_ref(C_TC12_KEY, C_KT_AES128, C_TC12_IV, false, C_EMPTY_BYTES, C_EMPTY_BYTES, v_out0, v_ref_tag);
        check_equal(v_ref_tag, C_TC1_TAG, "Golden TC1 tag");

        gcm_golden_ref(C_TC12_KEY, C_KT_AES128, C_TC12_IV, false, C_EMPTY_BYTES, v_pt16, v_out16, v_ref_tag);
        check_equal(v_ref_tag, C_TC2_TAG, "Golden TC2 tag");

        gcm_golden_ref(C_KEY128, C_KT_AES128, C_TC_IV, false, C_EMPTY_BYTES, v_pt64, v_out64, v_ref_tag);
        check_equal(v_ref_tag, C_TC3_TAG, "Golden TC3 tag");

        gcm_golden_ref(C_KEY128, C_KT_AES128, C_TC_IV, false, v_aad20, v_pt60, v_out60, v_ref_tag);
        check_equal(v_ref_tag, C_TC4_TAG, "Golden TC4 tag");

        gcm_golden_ref(C_KEY192, C_KT_AES192, C_TC_IV, false, v_aad20, v_pt60, v_out60, v_ref_tag);
        check_equal(v_ref_tag, C_TC10_TAG, "Golden TC10 tag");

        gcm_golden_ref(C_KEY256, C_KT_AES256, C_TC_IV, false, v_aad20, v_pt60, v_out60, v_ref_tag);
        check_equal(v_ref_tag, C_TC16_TAG, "Golden TC16 tag");

      --------------------------------------------------------------------------
      -- 2. NIST TC1 (empty 0-byte frame) & TC2 (16B block) Encrypt + Decrypt
      --------------------------------------------------------------------------
      elsif run("test_nist_tc1_tc2_aes128") then
        load_key(C_TC12_KEY, C_KT_AES128);

        -- TC1 encrypt, decrypt (valid tag), decrypt (1-bit flipped tag)
        run_gcm_packet(C_TC12_IV, false, C_EMPTY_BYTES, C_EMPTY_BYTES, C_EMPTY_BYTES, C_TC1_TAG, c_tid => x"1", c_tdest => x"1");
        run_gcm_packet(C_TC12_IV, true, C_EMPTY_BYTES, C_EMPTY_BYTES, C_EMPTY_BYTES, C_TC1_TAG,
                       c_feed_exp_tag => C_TC1_TAG, c_exp_match => '1', c_tid => x"2", c_tdest => x"2");
        run_gcm_packet(C_TC12_IV, true, C_EMPTY_BYTES, C_EMPTY_BYTES, C_EMPTY_BYTES, C_TC1_TAG,
                       c_feed_exp_tag => C_TC1_TAG xor x"00000000000000000000000000000001", c_exp_match => '0',
                       c_tid          => x"3", c_tdest => x"3");

        -- TC2 encrypt, decrypt (valid tag)
        run_gcm_packet(C_TC12_IV, false, C_EMPTY_BYTES, v_pt16, v_ct16, C_TC2_TAG, c_tid => x"4", c_tdest => x"5");
        run_gcm_packet(C_TC12_IV, true, C_EMPTY_BYTES, v_ct16, v_pt16, C_TC2_TAG,
                       c_feed_exp_tag => C_TC2_TAG, c_exp_match => '1', c_tid => x"5", c_tdest => x"6");

      --------------------------------------------------------------------------
      -- 3. NIST TC3 (64B) & TC4 (20B AAD + 60B PT) Encrypt, Decrypt, Tamper Detect
      --------------------------------------------------------------------------
      elsif run("test_nist_tc3_tc4_encrypt_decrypt") then
        load_key(C_KEY128, C_KT_AES128);

        -- TC3 encrypt & decrypt
        run_gcm_packet(C_TC_IV, false, C_EMPTY_BYTES, v_pt64, v_ct64, C_TC3_TAG, c_tid => x"1", c_tdest => x"A");
        run_gcm_packet(C_TC_IV, true, C_EMPTY_BYTES, v_ct64, v_pt64, C_TC3_TAG,
                       c_feed_exp_tag => C_TC3_TAG, c_exp_match => '1', c_tid => x"2", c_tdest => x"B");

        -- TC4 encrypt & decrypt
        run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC4_TAG, c_tid => x"3", c_tdest => x"C");
        run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC4_TAG,
                       c_feed_exp_tag => C_TC4_TAG, c_exp_match => '1', c_tid => x"4", c_tdest => x"D");

        -- Tamper 1 bit in TC4 ciphertext -> decrypt MUST fail tag verification (match = '0')
        v_bad_ct60     := v_ct60;
        v_bad_ct60(37) := v_bad_ct60(37) xor x"04";
        gcm_golden_ref(C_KEY128, C_KT_AES128, C_TC_IV, true, v_aad20, v_bad_ct60, v_out60, v_ref_tag);
        run_gcm_packet(C_TC_IV, true, v_aad20, v_bad_ct60, v_out60, v_ref_tag,
                       c_feed_exp_tag => C_TC4_TAG, c_exp_match => '0', c_tid => x"5", c_tdest => x"E");

      --------------------------------------------------------------------------
      -- 4. NIST AES-192 TC10 (or disabled AES-192 error check)
      --------------------------------------------------------------------------
      elsif run("test_nist_aes192_tc10") then
        if (G_ENABLE_AES192) then
          load_key(C_KEY192, C_KT_AES192);
          v_ct60 := slv_to_bytes(C_TC10_CT60);
          run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC10_TAG, c_tid => x"6", c_tdest => x"7");
          run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC10_TAG,
                         c_feed_exp_tag => C_TC10_TAG, c_exp_match => '1', c_tid => x"7", c_tdest => x"8");
        else
          load_key(C_KEY192, C_KT_AES192, c_exp_err => true);
        end if;

      --------------------------------------------------------------------------
      -- 5. NIST AES-256 TC16 Encrypt & Decrypt
      --------------------------------------------------------------------------
      elsif run("test_nist_aes256_tc16") then
        load_key(C_KEY256, C_KT_AES256);
        v_ct60 := slv_to_bytes(C_TC16_CT60);
        run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC16_TAG, c_tid => x"8", c_tdest => x"9");
        run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC16_TAG,
                       c_feed_exp_tag => C_TC16_TAG, c_exp_match => '1', c_tid => x"9", c_tdest => x"A");

      --------------------------------------------------------------------------
      -- 6. GMAC (AAD-only) & Cross-Alignment Partial Lengths Across Gearboxes
      --------------------------------------------------------------------------
      elsif run("test_gmac_and_partial_alignments") then
        load_key(C_KEY128, C_KT_AES128);

        -- AAD-only GMAC packets (1, 5, 19, 32 bytes)
        for ai in 1 to C_TEST_AAD_LENS'high loop
          v_aad_len := C_TEST_AAD_LENS(ai);
          for b in 0 to v_aad_len - 1 loop
            v_aad_buf(b) := v_rnd.RandSlv(8);
          end loop;
          v_iv := v_rnd.RandSlv(96);
          gcm_golden_ref(C_KEY128, C_KT_AES128, v_iv, false, v_aad_buf(0 to v_aad_len - 1), C_EMPTY_BYTES, v_out0, v_ref_tag);
          run_gcm_packet(v_iv, false, v_aad_buf(0 to v_aad_len - 1), C_EMPTY_BYTES, C_EMPTY_BYTES, v_ref_tag,
                         c_tid => x"A", c_tdest => x"1");
          run_gcm_packet(v_iv, true, v_aad_buf(0 to v_aad_len - 1), C_EMPTY_BYTES, C_EMPTY_BYTES, v_ref_tag,
                         c_feed_exp_tag => v_ref_tag, c_exp_match => '1', c_tid => x"B", c_tdest => x"2");
        end loop;

        -- Sweep tricky AAD x Payload byte alignments
        for ai in C_TEST_AAD_LENS'range loop
          v_aad_len := C_TEST_AAD_LENS(ai);
          v_pay_len := C_TEST_PAY_LENS(ai mod C_TEST_PAY_LENS'length);
          for b in 0 to v_aad_len - 1 loop
            v_aad_buf(b) := v_rnd.RandSlv(8);
          end loop;
          for b in 0 to v_pay_len - 1 loop
            v_in_buf(b) := v_rnd.RandSlv(8);
          end loop;
          v_iv := v_rnd.RandSlv(96);

          if (v_aad_len = 0) then
            gcm_golden_ref(C_KEY128, C_KT_AES128, v_iv, false, C_EMPTY_BYTES,
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag);
            run_gcm_packet(v_iv, false, C_EMPTY_BYTES,
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag,
                           c_tid => x"C", c_tdest => x"3");
          else
            gcm_golden_ref(C_KEY128, C_KT_AES128, v_iv, false, v_aad_buf(0 to v_aad_len - 1),
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag);
            run_gcm_packet(v_iv, false, v_aad_buf(0 to v_aad_len - 1),
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag,
                           c_tid => x"D", c_tdest => x"4");
          end if;
        end loop;

      --------------------------------------------------------------------------
      -- 7. Early vs. Late Expected-Tag Arrival on Decrypt
      --------------------------------------------------------------------------
      elsif run("test_early_and_late_expected_tag") then
        load_key(C_KEY128, C_KT_AES128);
        -- Early tag arrival (header style)
        run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC4_TAG,
                       c_feed_exp_tag => C_TC4_TAG, c_exp_match => '1', c_late_tag => false, c_tid => x"1", c_tdest => x"2");
        -- Late tag arrival (trailer style, arrives 10 cycles after last ciphertext beat drained)
        run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC4_TAG,
                       c_feed_exp_tag => C_TC4_TAG, c_exp_match => '1', c_late_tag => true, c_tid => x"3", c_tdest => x"4");
        -- Late tag arrival with mismatch
        run_gcm_packet(C_TC_IV, true, v_aad20, v_ct60, v_pt60, C_TC4_TAG,
                       c_feed_exp_tag => C_TC4_TAG xor x"80000000000000000000000000000000", c_exp_match => '0',
                       c_late_tag     => true, c_tid => x"5", c_tdest => x"6");

      --------------------------------------------------------------------------
      -- 8. Runtime Re-Keying & Invalid Key Error Preservation
      --------------------------------------------------------------------------
      elsif run("test_rekey_and_invalid_key_preservation") then
        load_key(C_KEY128, C_KT_AES128);
        run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC4_TAG, c_tid => x"1", c_tdest => x"1");

        -- Issue invalid key_size = "11": must flag error AND preserve existing AES-128 key + H!
        load_key(C_KEY256, C_KT_ERR, c_exp_err => true);
        run_gcm_packet(C_TC_IV, false, C_EMPTY_BYTES, v_pt64, v_ct64, C_TC3_TAG, c_tid => x"2", c_tdest => x"2");

        -- Now validly re-key to AES-256 and encrypt TC16
        load_key(C_KEY256, C_KT_AES256);
        v_ct60 := slv_to_bytes(C_TC16_CT60);
        run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC16_TAG, c_tid => x"3", c_tdest => x"3");

      --------------------------------------------------------------------------
      -- 9. Mid-Packet Active-Low Reset & Clean Recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_packet_reset_recovery") then
        load_key(C_KEY256, C_KT_AES256);
        w_force_stall    <= '1';
        s_axis_iv_tdata  <= C_TC_IV;
        s_axis_iv_tuser  <= "0";
        s_axis_iv_tvalid <= '1';
        wait until rising_edge(aclk) and s_axis_iv_tready = '1';
        s_axis_iv_tvalid <= '0';

        -- Push a few beats of an incomplete burst on TID x"E" while stalled
        for b in 0 to 2 loop
          push_axi_stream(
            net        => net,
            axi_stream => C_DATA_MASTER,
            tdata      => v_rnd.RandSlv(G_AXIS_DATA_W),
            tlast      => '0',
            tkeep      => (C_KEEP_W - 1 downto 0 => '1'),
            tstrb      => (C_KEEP_W - 1 downto 0 => '1'),
            tid        => x"E",
            tdest      => x"E",
            tuser      => "0"
          );
        end loop;

        wait_until_idle(net, as_sync(C_DATA_MASTER));
        for i in 1 to 25 loop
          wait until rising_edge(aclk);
        end loop;

        -- Assert active-low reset mid-flight, then reload AES-128 and run TC4 on same TID x"E"
        apply_reset(4);
        check_equal(m_axis_tvalid, '0', "m_axis_tvalid must be 0 after reset");
        check_equal(m_axis_tag_tvalid, '0', "m_axis_tag_tvalid must be 0 after reset");
        check_equal(key_expanded_o, '0', "key_expanded_o must be 0 after reset");

        load_key(C_KEY128, C_KT_AES128);
        v_ct60 := slv_to_bytes(C_TC4_CT60);
        run_gcm_packet(C_TC_IV, false, v_aad20, v_pt60, v_ct60, C_TC4_TAG, c_tid => x"E", c_tdest => x"E");

      --------------------------------------------------------------------------
      -- 10. Randomized Encrypt/Decrypt Multi-Key Fuzz Stress
      --------------------------------------------------------------------------
      elsif run("test_randomized_fuzz_encrypt_decrypt") then
        for pkt in 1 to 24 loop
          -- Re-key every 4 packets
          if (((pkt - 1) mod 4) = 0) then
            if (G_ENABLE_AES192) then
              v_ksel := v_rnd.RandInt(0, 2);
            else
              v_ksel := v_rnd.RandInt(0, 1);
              if (v_ksel = 1) then
                v_ksel := 2;
              end if;
            end if;
            v_key256 := v_rnd.RandSlv(256);
            if (v_ksel = 0) then
              v_ksize := C_KT_AES128;
            elsif (v_ksel = 1) then
              v_ksize := C_KT_AES192;
            else
              v_ksize := C_KT_AES256;
            end if;
            load_key(v_key256, v_ksize);
          end if;

          v_iv      := v_rnd.RandSlv(96);
          v_dec     := (v_rnd.RandInt(0, 1) = 1);
          v_corrupt := v_dec and (v_rnd.RandInt(0, 2) = 0);
          v_aad_len := v_rnd.RandInt(0, 49);
          v_pay_len := v_rnd.RandInt(0, 81);
          v_tid     := v_rnd.RandSlv(C_ID_W);
          v_tdest   := v_rnd.RandSlv(C_DEST_W);

          for b in 0 to v_aad_len - 1 loop
            v_aad_buf(b) := v_rnd.RandSlv(8);
          end loop;
          for b in 0 to v_pay_len - 1 loop
            v_in_buf(b) := v_rnd.RandSlv(8);
          end loop;

          if (v_aad_len = 0 and v_pay_len = 0) then
            gcm_golden_ref(v_key256, v_ksize, v_iv, v_dec, C_EMPTY_BYTES, C_EMPTY_BYTES, v_out0, v_ref_tag);
          elsif (v_aad_len = 0) then
            gcm_golden_ref(v_key256, v_ksize, v_iv, v_dec, C_EMPTY_BYTES,
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag);
          elsif (v_pay_len = 0) then
            gcm_golden_ref(v_key256, v_ksize, v_iv, v_dec, v_aad_buf(0 to v_aad_len - 1), C_EMPTY_BYTES, v_out0, v_ref_tag);
          else
            gcm_golden_ref(v_key256, v_ksize, v_iv, v_dec, v_aad_buf(0 to v_aad_len - 1),
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag);
          end if;

          if (v_dec) then
            if (v_corrupt) then
              v_feed_tag := v_ref_tag xor std_logic_vector(shift_left(to_unsigned(1, 128), v_rnd.RandInt(0, 127)));
              v_exp_m    := '0';
            else
              v_feed_tag := v_ref_tag;
              v_exp_m    := '1';
            end if;
          else
            v_feed_tag := (others => '0');
            v_exp_m    := '0';
          end if;

          if (v_aad_len = 0 and v_pay_len = 0) then
            run_gcm_packet(v_iv, v_dec, C_EMPTY_BYTES, C_EMPTY_BYTES, C_EMPTY_BYTES, v_ref_tag,
                           c_feed_exp_tag => v_feed_tag, c_exp_match => v_exp_m,
                           c_late_tag     => (v_rnd.RandInt(0, 1) = 1), c_tid => v_tid, c_tdest => v_tdest);
          elsif (v_aad_len = 0) then
            run_gcm_packet(v_iv, v_dec, C_EMPTY_BYTES,
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag,
                           c_feed_exp_tag => v_feed_tag, c_exp_match => v_exp_m,
                           c_late_tag     => (v_rnd.RandInt(0, 1) = 1), c_tid => v_tid, c_tdest => v_tdest);
          elsif (v_pay_len = 0) then
            run_gcm_packet(v_iv, v_dec, v_aad_buf(0 to v_aad_len - 1), C_EMPTY_BYTES, C_EMPTY_BYTES, v_ref_tag,
                           c_feed_exp_tag => v_feed_tag, c_exp_match => v_exp_m,
                           c_late_tag     => (v_rnd.RandInt(0, 1) = 1), c_tid => v_tid, c_tdest => v_tdest);
          else
            run_gcm_packet(v_iv, v_dec, v_aad_buf(0 to v_aad_len - 1),
                           v_in_buf(0 to v_pay_len - 1), v_exp_buf(0 to v_pay_len - 1), v_ref_tag,
                           c_feed_exp_tag => v_feed_tag, c_exp_match => v_exp_m,
                           c_late_tag     => (v_rnd.RandInt(0, 1) = 1), c_tid => v_tid, c_tdest => v_tdest);
          end if;
        end loop;

      --------------------------------------------------------------------------
      -- 11. Full Line-Rate 128-Bit/Cycle Streaming Throughput Check (Pipelined + Radix-128)
      --------------------------------------------------------------------------
      elsif run("test_pipelined_line_rate_throughput") then
        if (G_PIPELINED and G_AXIS_DATA_W = 128 and G_GHASH_RADIX = 128
            and MASTER_STALL_PCT = 0 and SLAVE_STALL_PCT = 0) then
          load_key(C_KEY256, C_KT_AES256);

          -- Prepare 32 consecutive 128-bit blocks (512 bytes)
          for i in 0 to 511 loop
            v_pt512(i) := v_rnd.RandSlv(8);
          end loop;
          gcm_golden_ref(C_KEY256, C_KT_AES256, C_TC_IV, false, C_EMPTY_BYTES, v_pt512, v_ct512, v_ref_tag);

          -- Measure Encrypt 32-beat streaming throughput
          w_clear_cnt <= '1';
          wait until rising_edge(aclk);
          w_clear_cnt <= '0';

          s_axis_iv_tdata  <= C_TC_IV;
          s_axis_iv_tuser  <= "0";
          s_axis_iv_tvalid <= '1';
          wait until rising_edge(aclk) and s_axis_iv_tready = '1';
          s_axis_iv_tvalid <= '0';

          for b in 0 to 31 loop
            if (b = 31) then
              v_tag_last := '1';
            else
              v_tag_last := '0';
            end if;
            for lane in 0 to 15 loop
              if (G_AXIS_BIG_ENDIAN) then
                v_beat_d(127 - 8 * lane downto 120 - 8 * lane) := v_pt512(b * 16 + lane);
              else
                v_beat_d(8 * lane + 7 downto 8 * lane) := v_pt512(b * 16 + lane);
              end if;
            end loop;
            push_axi_stream(
              net        => net,
              axi_stream => C_DATA_MASTER,
              tdata      => v_beat_d,
              tlast      => v_tag_last,
              tkeep      => (15 downto 0 => '1'),
              tstrb      => (15 downto 0 => '1'),
              tid        => x"1",
              tdest      => x"2",
              tuser      => "0"
            );

            for lane in 0 to 15 loop
              if (G_AXIS_BIG_ENDIAN) then
                v_beat_d(127 - 8 * lane downto 120 - 8 * lane) := v_ct512(b * 16 + lane);
              else
                v_beat_d(8 * lane + 7 downto 8 * lane) := v_ct512(b * 16 + lane);
              end if;
            end loop;
            check_axi_stream(
              net        => net,
              axi_stream => C_DATA_SLAVE,
              expected   => v_beat_d,
              tlast      => v_tag_last,
              tkeep      => (15 downto 0 => '1'),
              tstrb      => (15 downto 0 => '1'),
              tid        => x"1",
              tdest      => x"2",
              tuser      => "0",
              blocking   => false
            );
          end loop;

          wait until rising_edge(aclk) and r_m_beat_cnt = 1;
          v_start_c := r_cycle_cnt;
          wait until rising_edge(aclk) and r_m_beat_cnt = 32;
          v_elapsed := r_cycle_cnt - v_start_c;

          pop_axi_stream(
                         net        => net,
                         axi_stream => C_TAG_SLAVE,
                         tdata      => v_tag_d,
                         tlast      => v_tag_last,
                         tkeep      => v_tag_keep,
                         tstrb      => v_tag_strb,
                         tid        => v_tag_id,
                         tdest      => v_tag_dest,
                         tuser      => v_tag_user
                       );
          check_equal(v_tag_d, v_ref_tag, "Line-rate 512B AES-256-GCM tag mismatch");
          -- 32 beats at 100% line rate = 31 cycles between beat 1 and beat 32 (0 bubbles!)
          check_equal(v_elapsed, 31, "Expected 0 bubble cycles (strict 128 bits/cycle AES-GCM line rate)");
        else
          info("Skipping strict 128b/cycle line-rate check for non-line-rate config.");
        end if;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 20 ms);

end architecture tb;
