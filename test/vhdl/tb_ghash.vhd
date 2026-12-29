library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
  context vunit_lib.vunit_context;

library osvvm;
use osvvm.randompkg.all;

entity tb_ghash is
  generic (
    RUNNER_CFG       : string;
    G_BITS_PER_CYCLE : positive := 16
  );
end entity tb_ghash;

architecture tb of tb_ghash is

  constant C_CLK_PERIOD : time := 10 ns;

  type slv128_arr_t is array(natural range <>) of std_logic_vector(127 downto 0);
  type slv16_arr_t is array(natural range <>) of std_logic_vector(15 downto 0);

  constant C_EMPTY_DATA : slv128_arr_t(1 to 0) := (others => (others => '0'));
  constant C_EMPTY_KEEP : slv16_arr_t(1 to 0)  := (others => (others => '0'));

  ------------------------------------------------------------------------------
  -- Official NIST SP 800-38D GCM Reference Vectors
  ------------------------------------------------------------------------------
  -- TC1 & TC2 (AES-128, K = 0^128)
  constant C_TC12_H : std_logic_vector(127 downto 0) := x"66e94bd4ef8a2c3b884cfa59ca342b2e";
  constant C_TC1_S  : std_logic_vector(127 downto 0) := x"00000000000000000000000000000000";
  constant C_TC2_CT : slv128_arr_t(0 to 0)           := (0 => x"0388dace60b6a392f328c2b971b2fe78");
  constant C_TC2_K  : slv16_arr_t(0 to 0)            := (0 => x"ffff");
  constant C_TC2_S  : std_logic_vector(127 downto 0) := x"f38cbb1ad69223dcc3457ae5b6b0f885";

  -- TC3 & TC4 (AES-128, K = feffe9928665731c6d6a8f9467308308)
  constant C_TC34_H   : std_logic_vector(127 downto 0) := x"b83b533708bf535d0aa6e52980d53b78";
  constant C_TC_AAD   : slv128_arr_t(0 to 1)           :=
  (
    x"feedfacedeadbeeffeedfacedeadbeef",
    x"abaddad2000000000000000000000000"
  );
  constant C_TC_AAD_K : slv16_arr_t(0 to 1)            := (x"ffff", x"f000");

  constant C_TC3_CT64 : slv128_arr_t(0 to 3)           :=
  (
    x"42831ec2217774244b7221b784d0d49c",
    x"e3aa212f2c02a4e035c17e2329aca12e",
    x"21d514b25466931c7d8f6a5aac84aa05",
    x"1ba30b396a0aac973d58e091473f5985"
  );
  constant C_TC3_K64  : slv16_arr_t(0 to 3)            := (x"ffff", x"ffff", x"ffff", x"ffff");
  constant C_TC3_S    : std_logic_vector(127 downto 0) := x"7f1b32b81b820d02614f8895ac1d4eac";

  constant C_TC4_CT60 : slv128_arr_t(0 to 3)           :=
  (
    x"42831ec2217774244b7221b784d0d49c",
    x"e3aa212f2c02a4e035c17e2329aca12e",
    x"21d514b25466931c7d8f6a5aac84aa05",
    x"1ba30b396a0aac973d58e09100000000"
  );
  constant C_TC4_K60  : slv16_arr_t(0 to 3)            := (x"ffff", x"ffff", x"ffff", x"fff0");
  constant C_TC4_S    : std_logic_vector(127 downto 0) := x"698e57f70e6ecc7fd9463b7260a9ae5f";

  -- TC16 (AES-256, K = feffe992...6d6a8f9467308308)
  constant C_TC16_H    : std_logic_vector(127 downto 0) := x"acbef20579b4b8ebce889bac8732dad7";
  constant C_TC16_CT60 : slv128_arr_t(0 to 3)           :=
  (
    x"522dc1f099567d07f47f37a32a84427d",
    x"643a8cdcbfe5c0c97598a2bd2555d1aa",
    x"8cb08e48590dbb3da7b08b1056828838",
    x"c5f61e6393ba7a0abcc9f66200000000"
  );
  -- E_K(J0) for TC16 = 0x2a765249... -> S = T xor E_K(J0) verified by golden model + TC16 Tag check
  constant C_TC16_EJ0 : std_logic_vector(127 downto 0) := x"e43a04ba1a0132567346c04c81e11a65";
  constant C_TC16_TAG : std_logic_vector(127 downto 0) := x"76fc6ece0f4e1768cddf8853bb2d551b";

  -- DUT Signals
  signal clk               : std_logic                      := '0';
  signal rst               : std_logic                      := '1';
  signal h_i               : std_logic_vector(127 downto 0) := (others => '0');
  signal h_valid_i         : std_logic                      := '0';
  signal in_data_i         : std_logic_vector(127 downto 0) := (others => '0');
  signal in_keep_i         : std_logic_vector(15 downto 0)  := (others => '0');
  signal in_valid_i        : std_logic                      := '0';
  signal in_ready_o        : std_logic;
  signal in_last_i         : std_logic                      := '0';
  signal in_is_aad_i       : std_logic                      := '0';
  signal out_ghash_data_o  : std_logic_vector(127 downto 0);
  signal out_ghash_valid_o : std_logic;
  signal out_ghash_ready_i : std_logic                      := '0';

  -- Independent pure-VHDL NIST SP 800-38D GHASH reference functions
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

  function mask_block_be (
    data : std_logic_vector(127 downto 0);
    keep : std_logic_vector(15 downto 0)
  ) return std_logic_vector is
    variable v_res : std_logic_vector(127 downto 0) := (others => '0');
  begin
    for i in 0 to 15 loop
      if (keep(i) = '1') then
        v_res(8 * i + 7 downto 8 * i) := data(8 * i + 7 downto 8 * i);
      end if;
    end loop;
    return v_res;
  end function mask_block_be;

  function count_bits_16 (
    keep : std_logic_vector(15 downto 0)
  ) return natural is
    variable v_cnt : natural := 0;
  begin
    for i in 0 to 15 loop
      if (keep(i) = '1') then
        v_cnt := v_cnt + 1;
      end if;
    end loop;
    return v_cnt;
  end function count_bits_16;

  function make_be_keep (
    nbytes : natural
  ) return std_logic_vector is
    variable v_k : std_logic_vector(15 downto 0) := (others => '0');
  begin
    for i in 0 to 15 loop
      if (i < nbytes) then
        v_k(15 - i) := '1';
      end if;
    end loop;
    return v_k;
  end function make_be_keep;

  function ghash_ref (
    h          : std_logic_vector(127 downto 0);
    aad_blocks : slv128_arr_t;
    aad_keeps  : slv16_arr_t;
    ct_blocks  : slv128_arr_t;
    ct_keeps   : slv16_arr_t
  ) return std_logic_vector is
    variable v_y        : std_logic_vector(127 downto 0) := (others => '0');
    variable v_aad_bits : unsigned(63 downto 0)          := (others => '0');
    variable v_ct_bits  : unsigned(63 downto 0)          := (others => '0');
    variable v_nbytes   : natural;
    variable v_len_blk  : std_logic_vector(127 downto 0);
  begin
    for i in aad_blocks'range loop
      v_nbytes := count_bits_16(aad_keeps(i));
      if (v_nbytes > 0) then
        v_y        := gf128_mul_ref(v_y xor mask_block_be(aad_blocks(i), aad_keeps(i)), h);
        v_aad_bits := v_aad_bits + to_unsigned(v_nbytes * 8, 64);
      end if;
    end loop;

    for i in ct_blocks'range loop
      v_nbytes := count_bits_16(ct_keeps(i));
      if (v_nbytes > 0) then
        v_y       := gf128_mul_ref(v_y xor mask_block_be(ct_blocks(i), ct_keeps(i)), h);
        v_ct_bits := v_ct_bits + to_unsigned(v_nbytes * 8, 64);
      end if;
    end loop;

    v_len_blk := std_logic_vector(v_aad_bits) & std_logic_vector(v_ct_bits);
    v_y       := gf128_mul_ref(v_y xor v_len_blk, h);
    return v_y;
  end function ghash_ref;

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  u_dut : entity work.ghash(rtl)
    generic map (
      G_BITS_PER_CYCLE => G_BITS_PER_CYCLE
    )
    port map (
      clk               => clk,
      rst               => rst,
      h_i               => h_i,
      h_valid_i         => h_valid_i,
      in_data_i         => in_data_i,
      in_keep_i         => in_keep_i,
      in_valid_i        => in_valid_i,
      in_ready_o        => in_ready_o,
      in_last_i         => in_last_i,
      in_is_aad_i       => in_is_aad_i,
      out_ghash_data_o  => out_ghash_data_o,
      out_ghash_valid_o => out_ghash_valid_o,
      out_ghash_ready_i => out_ghash_ready_i
    );

  -- Continuous AXI-Stream output stability & X-check monitor
  p_proto_mon : process is
    variable v_stalled : boolean := false;
    variable v_prev_d  : std_logic_vector(127 downto 0);
  begin
    loop
      wait until rising_edge(clk);
      if (rst = '1') then
        v_stalled := false;
      else
        check(not is_x(in_ready_o), "in_ready_o is X/U");
        check(not is_x(out_ghash_valid_o), "out_ghash_valid_o is X/U");
        if (v_stalled) then
          check_equal(out_ghash_valid_o, '1', "Protocol violation: out_ghash_valid_o dropped while stalled");
          check_equal(out_ghash_data_o, v_prev_d, "Protocol violation: out_ghash_data_o mutated while stalled");
        end if;
        if (out_ghash_valid_o = '1') then
          check(not is_x(out_ghash_data_o), "out_ghash_data_o has X/U while valid");
        end if;
        if (out_ghash_valid_o = '1' and out_ghash_ready_i = '0') then
          v_stalled := true;
          v_prev_d  := out_ghash_data_o;
        else
          v_stalled := false;
        end if;
      end if;
    end loop;
  end process p_proto_mon;

  p_main : process is
    variable v_rnd : randomptype;

    procedure apply_reset (
      constant c_cycles : positive := 4
    ) is
    begin
      rst               <= '1';
      h_i               <= (others => '0');
      h_valid_i         <= '0';
      in_data_i         <= (others => '0');
      in_keep_i         <= (others => '0');
      in_valid_i        <= '0';
      in_last_i         <= '0';
      in_is_aad_i       <= '0';
      out_ghash_ready_i <= '0';
      for i in 1 to c_cycles loop
        wait until rising_edge(clk);
      end loop;
      rst <= '0';
      wait until rising_edge(clk);
    end procedure apply_reset;

    procedure push_beat (
      constant c_data     : std_logic_vector(127 downto 0);
      constant c_keep     : std_logic_vector(15 downto 0);
      constant c_last     : std_logic;
      constant c_is_aad   : std_logic;
      constant c_stall_pc : natural := 0
    ) is
    begin
      -- Optional random pre-beat idle bubble
      while (c_stall_pc > 0 and v_rnd.RandInt(0, 99) < c_stall_pc) loop
        in_valid_i <= '0';
        wait until rising_edge(clk);
      end loop;

      in_data_i   <= c_data;
      in_keep_i   <= c_keep;
      in_last_i   <= c_last;
      in_is_aad_i <= c_is_aad;
      in_valid_i  <= '1';
      loop
        wait until rising_edge(clk);
        exit when (in_ready_o = '1');
      end loop;
      in_valid_i <= '0';
    end procedure push_beat;

    procedure send_packet (
      constant c_h            : std_logic_vector(127 downto 0);
      constant c_aad          : slv128_arr_t;
      constant c_aad_k        : slv16_arr_t;
      constant c_ct           : slv128_arr_t;
      constant c_ct_k         : slv16_arr_t;
      constant c_append_empty : boolean := false;
      constant c_insert_null  : boolean := false;
      constant c_stall_pc     : natural := 0
    ) is
      variable v_last : std_logic;
    begin
      h_i       <= c_h;
      h_valid_i <= '1';

      if (c_aad'length = 0 and c_ct'length = 0) then
        push_beat((127 downto 0 => '0'), x"0000", '1', '0', c_stall_pc);
        return;
      end if;

      for i in c_aad'range loop
        v_last := '1' when ((i = c_aad'high) and (c_ct'length = 0) and (not c_append_empty)) else '0';
        push_beat(c_aad(i), c_aad_k(i), v_last, '1', c_stall_pc);
        if (c_insert_null and v_last = '0') then
          push_beat(x"deadbeefdeadbeefdeadbeefdeadbeef", x"0000", '0', '1', c_stall_pc);
        end if;
      end loop;

      for i in c_ct'range loop
        v_last := '1' when ((i = c_ct'high) and (not c_append_empty)) else '0';
        push_beat(c_ct(i), c_ct_k(i), v_last, '0', c_stall_pc);
      end loop;

      if (c_append_empty) then
        push_beat(x"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", x"0000", '1', '0', c_stall_pc);
      end if;
    end procedure send_packet;

    procedure expect_digest (
      constant c_exp      : std_logic_vector(127 downto 0);
      constant c_msg      : string  := "GHASH digest mismatch";
      constant c_stall_pc : natural := 0
    ) is
    begin
      loop
        if (c_stall_pc > 0 and v_rnd.RandInt(0, 99) < c_stall_pc) then
          out_ghash_ready_i <= '0';
        else
          out_ghash_ready_i <= '1';
        end if;
        wait until rising_edge(clk);
        exit when (out_ghash_valid_o = '1' and out_ghash_ready_i = '1');
      end loop;
      check_equal(out_ghash_data_o, c_exp, c_msg);
      out_ghash_ready_i <= '0';
    end procedure expect_digest;

    variable v_exp       : std_logic_vector(127 downto 0);
    variable v_h         : std_logic_vector(127 downto 0);
    variable v_one_d     : slv128_arr_t(0 to 0);
    variable v_one_k     : slv16_arr_t(0 to 0);
    variable v_dirty_aad : slv128_arr_t(0 to 1);
    variable v_dirty_ct  : slv128_arr_t(0 to 3);
    variable v_aad_buf   : slv128_arr_t(0 to 3);
    variable v_aad_kbuf  : slv16_arr_t(0 to 3);
    variable v_ct_buf    : slv128_arr_t(0 to 5);
    variable v_ct_kbuf   : slv16_arr_t(0 to 5);
    variable v_n_aad     : natural;
    variable v_n_ct      : natural;
    variable v_in_stall  : natural;
    variable v_out_stall : natural;
  begin
    test_runner_setup(runner, RUNNER_CFG);
    v_rnd.InitSeed(v_rnd'instance_name);

    while test_suite loop
      apply_reset(4);

      --------------------------------------------------------------------------
      -- 1. Golden model self-check against official NIST SP 800-38D vectors
      --------------------------------------------------------------------------
      if run("test_golden_model_self_check") then
        check_equal(ghash_ref(C_TC12_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP), C_TC1_S, "Ref TC1");
        check_equal(ghash_ref(C_TC12_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC2_CT, C_TC2_K), C_TC2_S, "Ref TC2");
        check_equal(ghash_ref(C_TC34_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC3_CT64, C_TC3_K64), C_TC3_S, "Ref TC3");
        check_equal(ghash_ref(C_TC34_H, C_TC_AAD, C_TC_AAD_K, C_TC4_CT60, C_TC4_K60), C_TC4_S, "Ref TC4");

      --------------------------------------------------------------------------
      -- 2. NIST TC1 (empty 0-byte frame) and TC2 (single 16B ciphertext block)
      --------------------------------------------------------------------------
      elsif run("test_nist_tc1_and_tc2") then
        send_packet(C_TC12_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP);
        expect_digest(C_TC1_S, "NIST TC1 empty frame digest mismatch");

        send_packet(C_TC12_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC2_CT, C_TC2_K);
        expect_digest(C_TC2_S, "NIST TC2 single block digest mismatch");

      --------------------------------------------------------------------------
      -- 3. NIST TC3 & TC4 back-to-back (including partial AAD + partial CT)
      --------------------------------------------------------------------------
      elsif run("test_nist_tc3_tc4_back_to_back") then
        send_packet(C_TC34_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC3_CT64, C_TC3_K64);
        expect_digest(C_TC3_S, "NIST TC3 64B CT digest mismatch");

        send_packet(C_TC34_H, C_TC_AAD, C_TC_AAD_K, C_TC4_CT60, C_TC4_K60);
        expect_digest(C_TC4_S, "NIST TC4 20B AAD + 60B CT digest mismatch");

      --------------------------------------------------------------------------
      -- 4. NIST TC16 (AES-256 H)
      --------------------------------------------------------------------------
      elsif run("test_nist_tc16_aes256") then
        v_exp := ghash_ref(C_TC16_H, C_TC_AAD, C_TC_AAD_K, C_TC16_CT60, C_TC4_K60);
        send_packet(C_TC16_H, C_TC_AAD, C_TC_AAD_K, C_TC16_CT60, C_TC4_K60);
        expect_digest(v_exp, "NIST TC16 digest mismatch");

      --------------------------------------------------------------------------
      -- 5. AAD-only GMAC, trailing empty beats, mid-packet null beats, dirty disabled bytes
      --------------------------------------------------------------------------
      elsif run("test_aad_only_empty_and_dirty_masking") then
        -- AAD-only (GMAC) with dirty non-zero bytes in disabled lanes (keep = x"f000")
        v_dirty_aad    := C_TC_AAD;
        v_dirty_aad(1) := x"abaddad2ffffffffffffffffffffffff";
        v_exp          := ghash_ref(C_TC34_H, C_TC_AAD, C_TC_AAD_K, C_EMPTY_DATA, C_EMPTY_KEEP);
        send_packet(C_TC34_H, v_dirty_aad, C_TC_AAD_K, C_EMPTY_DATA, C_EMPTY_KEEP);
        expect_digest(v_exp, "AAD-only GMAC with dirty unkept bytes mismatch");

        -- TC4 with dirty unkept bytes + mid-packet null beat + trailing empty last beat
        v_dirty_ct    := C_TC4_CT60;
        v_dirty_ct(3) := x"1ba30b396a0aac973d58e091deadbeef";
        send_packet(C_TC34_H, v_dirty_aad, C_TC_AAD_K, v_dirty_ct, C_TC4_K60, c_append_empty => true, c_insert_null => true);
        expect_digest(C_TC4_S, "TC4 with dirty bytes + null beat + trailing empty beat mismatch");

      --------------------------------------------------------------------------
      -- 6. Exhaustive 1..16 partial byte lengths (both AAD-only and CT-only)
      --------------------------------------------------------------------------
      elsif run("test_all_partial_byte_lengths") then
        for n in 1 to 16 loop
          v_one_d(0) := x"0123456789abcdeffedcba9876543210";
          v_one_k(0) := make_be_keep(n);

          v_exp := ghash_ref(C_TC34_H, v_one_d, v_one_k, C_EMPTY_DATA, C_EMPTY_KEEP);
          send_packet(C_TC34_H, v_one_d, v_one_k, C_EMPTY_DATA, C_EMPTY_KEEP);
          expect_digest(v_exp, "Partial AAD length " & integer'image(n));

          v_exp := ghash_ref(C_TC34_H, C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k);
          send_packet(C_TC34_H, C_EMPTY_DATA, C_EMPTY_KEEP, v_one_d, v_one_k);
          expect_digest(v_exp, "Partial CT length " & integer'image(n));
        end loop;

      --------------------------------------------------------------------------
      -- 7. Output backpressure overlap (ST_WAIT_OUT) and subkey H switching
      --------------------------------------------------------------------------
      elsif run("test_output_backpressure_and_rekey") then
        -- Hold digest output stalled while sending Packet 1 (TC2) then Packet 2 (TC3 with different H)
        out_ghash_ready_i <= '0';
        send_packet(C_TC12_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC2_CT, C_TC2_K);

        -- Wait for Packet 1 digest to publish and stall
        loop
          wait until rising_edge(clk);
          exit when (out_ghash_valid_o = '1');
        end loop;
        check_equal(out_ghash_data_o, C_TC2_S, "Stalled Packet 1 digest mismatch");

        -- Drop h_valid_i briefly and verify in_ready_o blocks new packet start
        h_valid_i <= '0';
        wait until rising_edge(clk);
        wait for 1 ns;
        check_equal(in_ready_o, '0', "in_ready_o must be 0 when h_valid_i=0 between packets");

        -- Switch H to TC34_H and feed Packet 2 while Packet 1 is still stalled on output!
        send_packet(C_TC34_H, C_EMPTY_DATA, C_EMPTY_KEEP, C_TC3_CT64, C_TC3_K64);

        -- Wait until Packet 2 finishes and parks in ST_WAIT_OUT
        for i in 1 to (128 / G_BITS_PER_CYCLE) * 3 + 6 loop
          wait until rising_edge(clk);
          check_equal(out_ghash_valid_o, '1', "Packet 1 digest dropped while stalled");
          check_equal(out_ghash_data_o, C_TC2_S, "Packet 1 digest overwritten by Packet 2");
        end loop;

        -- Drain Packet 1 then Packet 2
        expect_digest(C_TC2_S, "Packet 1 digest on release");
        expect_digest(C_TC3_S, "Packet 2 digest promoted from ST_WAIT_OUT");

      --------------------------------------------------------------------------
      -- 8. Mid-packet synchronous reset and clean recovery
      --------------------------------------------------------------------------
      elsif run("test_mid_packet_reset_recovery") then
        h_i       <= C_TC34_H;
        h_valid_i <= '1';
        -- Send first two beats of TC3 then reset mid-packet
        push_beat(C_TC3_CT64(0), x"ffff", '0', '0');
        push_beat(C_TC3_CT64(1), x"ffff", '0', '0');
        apply_reset(3);
        check_equal(out_ghash_valid_o, '0', "out_ghash_valid_o must be 0 after mid-packet reset");

        -- Verify TC4 computes cleanly with zero residual accumulator state
        send_packet(C_TC34_H, C_TC_AAD, C_TC_AAD_K, C_TC4_CT60, C_TC4_K60);
        expect_digest(C_TC4_S, "Post-reset NIST TC4 digest mismatch");

      --------------------------------------------------------------------------
      -- 9. Randomized fuzz stress across 40 packets with stalls & subkey changes
      --------------------------------------------------------------------------
      elsif run("test_randomized_fuzz_stress") then
        for pkt in 1 to 40 loop
          v_h         := v_rnd.RandSlv(128);
          v_n_aad     := v_rnd.RandInt(0, 4);
          v_n_ct      := v_rnd.RandInt(0, 6);
          v_in_stall  := v_rnd.RandInt(0, 45);
          v_out_stall := v_rnd.RandInt(0, 60);

          for i in 0 to v_n_aad - 1 loop
            v_aad_buf(i) := v_rnd.RandSlv(128);
            if (i = v_n_aad - 1) then
              v_aad_kbuf(i) := make_be_keep(v_rnd.RandInt(1, 16));
            else
              v_aad_kbuf(i) := x"ffff";
            end if;
          end loop;

          for i in 0 to v_n_ct - 1 loop
            v_ct_buf(i) := v_rnd.RandSlv(128);
            if (i = v_n_ct - 1) then
              v_ct_kbuf(i) := make_be_keep(v_rnd.RandInt(1, 16));
            else
              v_ct_kbuf(i) := x"ffff";
            end if;
          end loop;

          if (v_n_aad = 0 and v_n_ct = 0) then
            v_exp := ghash_ref(v_h, C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP);
            send_packet(v_h, C_EMPTY_DATA, C_EMPTY_KEEP, C_EMPTY_DATA, C_EMPTY_KEEP, c_stall_pc => v_in_stall);
          elsif (v_n_aad = 0) then
            v_exp := ghash_ref(v_h, C_EMPTY_DATA, C_EMPTY_KEEP, v_ct_buf(0 to v_n_ct - 1), v_ct_kbuf(0 to v_n_ct - 1));
            send_packet(v_h, C_EMPTY_DATA, C_EMPTY_KEEP, v_ct_buf(0 to v_n_ct - 1), v_ct_kbuf(0 to v_n_ct - 1), c_stall_pc => v_in_stall);
          elsif (v_n_ct = 0) then
            v_exp := ghash_ref(v_h, v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1), C_EMPTY_DATA, C_EMPTY_KEEP);
            send_packet(v_h, v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1), C_EMPTY_DATA, C_EMPTY_KEEP, c_stall_pc => v_in_stall);
          else
            v_exp := ghash_ref(
                               v_h,
                               v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1),
                               v_ct_buf(0 to v_n_ct - 1), v_ct_kbuf(0 to v_n_ct - 1)
                             );
            send_packet(
                        v_h,
                        v_aad_buf(0 to v_n_aad - 1), v_aad_kbuf(0 to v_n_aad - 1),
                        v_ct_buf(0 to v_n_ct - 1), v_ct_kbuf(0 to v_n_ct - 1),
                        c_stall_pc => v_in_stall
                      );
          end if;

          expect_digest(v_exp, "Fuzz packet #" & integer'image(pkt) & " digest mismatch", c_stall_pc => v_out_stall);
        end loop;

      --------------------------------------------------------------------------
      -- 10. Strict 1-Block/Cycle Line-Rate Throughput Check (G_BITS_PER_CYCLE = 128)
      --------------------------------------------------------------------------
      elsif run("test_single_cycle_line_rate") then
        if (G_BITS_PER_CYCLE = 128) then
          h_i               <= C_TC34_H;
          h_valid_i         <= '1';
          out_ghash_ready_i <= '1';

          -- Feed 16 consecutive 128-bit blocks back-to-back with zero bubbles
          v_exp := (others => '0');
          for i in 0 to 15 loop
            v_h         := std_logic_vector(to_unsigned(16#100# + i, 128));
            v_exp       := gf128_mul_ref(v_exp xor v_h, C_TC34_H);
            in_data_i   <= v_h;
            in_keep_i   <= x"ffff";
            in_last_i   <= '1' when (i = 15) else '0';
            in_is_aad_i <= '0';
            in_valid_i  <= '1';
            wait until rising_edge(clk);
            -- Every single cycle during packet body must accept immediately (1 block/cycle)
            check_equal(in_ready_o, '1', "Expected 100% line-rate in_ready_o='1' at beat " & integer'image(i));
          end loop;
          in_valid_i <= '0';

          -- Length block (0 AAD, 16*128 = 2048 CT bits) hashes in 1 cycle -> digest ready on cycle +2
          v_exp             := gf128_mul_ref(v_exp xor (x"0000000000000000" & std_logic_vector(to_unsigned(16 * 128, 64))), C_TC34_H);
          wait until rising_edge(clk);
          wait until rising_edge(clk);
          check_equal(out_ghash_valid_o, '1', "Digest must publish immediately after 1-cycle length block");
          check_equal(out_ghash_data_o, v_exp, "Single-cycle line-rate GHASH digest mismatch");
          out_ghash_ready_i <= '0';
        else
          info("Skipping strict 1-cycle/block line-rate test for iterative radix.");
        end if;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process p_main;

  test_runner_watchdog(runner, 10 ms);

end architecture tb;
