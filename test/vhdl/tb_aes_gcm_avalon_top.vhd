--! @file tb_aes_gcm_avalon_top.vhd
--! @brief VUnit testbench verifying Intel Avalon-MM 1-hop CSR access and NIST TC4 on `aes_gcm_avalon_top`.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

library vunit_lib;
context vunit_lib.vunit_context;

entity tb_aes_gcm_avalon_top is
  generic (
    RUNNER_CFG : string
  );
end entity tb_aes_gcm_avalon_top;

architecture tb of tb_aes_gcm_avalon_top is

  constant C_CLK_PERIOD : time := 10 ns;

  constant C_REG_VERSION    : std_logic_vector(7 downto 0) := x"00";
  constant C_REG_CTRL       : std_logic_vector(7 downto 0) := x"08";
  constant C_REG_CMD        : std_logic_vector(7 downto 0) := x"0c";
  constant C_REG_IRQ_STATUS : std_logic_vector(7 downto 0) := x"14";
  constant C_REG_KEY_0      : std_logic_vector(7 downto 0) := x"20";
  constant C_REG_KEY_1      : std_logic_vector(7 downto 0) := x"24";
  constant C_REG_KEY_2      : std_logic_vector(7 downto 0) := x"28";
  constant C_REG_KEY_3      : std_logic_vector(7 downto 0) := x"2c";
  constant C_REG_IV_0       : std_logic_vector(7 downto 0) := x"40";

  constant C_IV_96   : std_logic_vector(95 downto 0)  := x"cafebabefacedbaddecaf888";
  constant C_TAG_128 : std_logic_vector(127 downto 0) := x"5bc94fbc3221a5db94fae95ae7121a47";

  type t_blk_arr is array(0 to 5) of std_logic_vector(127 downto 0);
  type t_keep_arr is array(0 to 5) of std_logic_vector(15 downto 0);

  constant C_KEEP : t_keep_arr               := (x"ffff", x"f000", x"ffff", x"ffff", x"ffff", x"fff0");
  constant C_AAD  : std_logic_vector(0 to 5) := "110000";
  constant C_PT   : t_blk_arr                :=
  (
    x"feedfacedeadbeeffeedfacedeadbeef",
    x"abaddad2000000000000000000000000",
    x"d9313225f88406e5a55909c5aff5269a",
    x"86a7a9531534f7da2e4c303d8a318a72",
    x"1c3c0c95956809532fcf0e2449a6b525",
    x"b16aedf5aa0de657ba637b3900000000"
  );
  constant C_CT   : t_blk_arr                :=
  (
    x"feedfacedeadbeeffeedfacedeadbeef",
    x"abaddad2000000000000000000000000",
    x"42831ec2217774244b7221b784d0d49c",
    x"e3aa212f2c02a4e035c17e2329aca12e",
    x"21d514b25466931c7d8f6a5aac84aa05",
    x"1ba30b396a0aac973d58e09100000000"
  );

  signal clk               : std_logic                     := '0';
  signal rst_n             : std_logic                     := '0';
  signal avm_read          : std_logic                     := '0';
  signal avm_write         : std_logic                     := '0';
  signal avm_addr          : std_logic_vector(7 downto 0)  := (others => '0');
  signal avm_writedata     : std_logic_vector(31 downto 0) := (others => '0');
  signal avm_byteenable    : std_logic_vector(3 downto 0)  := x"f";
  signal avm_waitrequest   : std_logic;
  signal avm_readdata      : std_logic_vector(31 downto 0);
  signal avm_readdatavalid : std_logic;
  signal avm_response      : std_logic_vector(1 downto 0);

  signal s_iv_tdata   : std_logic_vector(95 downto 0)  := (others => '0');
  signal s_iv_tuser   : std_logic_vector(0 downto 0)   := "0";
  signal s_iv_tvalid  : std_logic                      := '0';
  signal s_iv_tready  : std_logic;
  signal s_exp_tdata  : std_logic_vector(127 downto 0) := (others => '0');
  signal s_exp_tvalid : std_logic                      := '0';
  signal s_exp_tready : std_logic;
  signal s_tdata      : std_logic_vector(127 downto 0) := (others => '0');
  signal s_tkeep      : std_logic_vector(15 downto 0)  := (others => '0');
  signal s_tvalid     : std_logic                      := '0';
  signal s_tready     : std_logic;
  signal s_tlast      : std_logic                      := '0';
  signal s_tuser      : std_logic_vector(0 downto 0)   := "0";
  signal m_tdata      : std_logic_vector(127 downto 0);
  signal m_tkeep      : std_logic_vector(15 downto 0);
  signal m_tvalid     : std_logic;
  signal m_tready     : std_logic                      := '1';
  signal m_tlast      : std_logic;
  signal m_tag_tdata  : std_logic_vector(127 downto 0);
  signal m_tag_tvalid : std_logic;
  signal m_tag_tready : std_logic                      := '1';
  signal m_tag_tuser  : std_logic_vector(0 downto 0);

begin

  clk <= not clk after C_CLK_PERIOD / 2;

  u_dut : entity work.aes_gcm_avalon_top(rtl)
    generic map (
      G_ENABLE_AES192   => true,
      G_PIPELINED       => false,
      G_AXIS_DATA_W     => 128,
      G_AXIS_BIG_ENDIAN => true,
      G_GHASH_RADIX     => 16,
      G_VERIFY_TAG      => true
    )
    port map (
      aclk                  => clk,
      aresetn               => rst_n,
      irq_o                 => open,
      avm_read_i            => avm_read,
      avm_write_i           => avm_write,
      avm_addr_i            => avm_addr,
      avm_writedata_i       => avm_writedata,
      avm_byteenable_i      => avm_byteenable,
      avm_waitrequest_o     => avm_waitrequest,
      avm_readdata_o        => avm_readdata,
      avm_readdatavalid_o   => avm_readdatavalid,
      avm_response_o        => avm_response,
      s_axis_iv_tdata       => s_iv_tdata,
      s_axis_iv_tuser       => s_iv_tuser,
      s_axis_iv_tvalid      => s_iv_tvalid,
      s_axis_iv_tready      => s_iv_tready,
      s_axis_arb_iv_tdata   => (others => '0'),
      s_axis_arb_iv_tkeep   => (others => '0'),
      s_axis_arb_iv_tvalid  => '0',
      s_axis_arb_iv_tready  => open,
      s_axis_arb_iv_tlast   => '0',
      s_axis_arb_iv_tuser   => "0",
      s_axis_exp_tag_tdata  => s_exp_tdata,
      s_axis_exp_tag_tvalid => s_exp_tvalid,
      s_axis_exp_tag_tready => s_exp_tready,
      s_axis_tdata          => s_tdata,
      s_axis_tkeep          => s_tkeep,
      s_axis_tvalid         => s_tvalid,
      s_axis_tready         => s_tready,
      s_axis_tlast          => s_tlast,
      s_axis_tid            => "0",
      s_axis_tdest          => "0",
      s_axis_tuser          => s_tuser,
      m_axis_tdata          => m_tdata,
      m_axis_tkeep          => m_tkeep,
      m_axis_tvalid         => m_tvalid,
      m_axis_tready         => m_tready,
      m_axis_tlast          => m_tlast,
      m_axis_tid            => open,
      m_axis_tdest          => open,
      m_axis_tuser          => open,
      m_axis_tag_tdata      => m_tag_tdata,
      m_axis_tag_tvalid     => m_tag_tvalid,
      m_axis_tag_tready     => m_tag_tready,
      m_axis_tag_tlast      => open,
      m_axis_tag_tid        => open,
      m_axis_tag_tdest      => open,
      m_axis_tag_tuser      => m_tag_tuser
    );

  main : process is

    procedure avm_wr (
      constant c_addr : in std_logic_vector(7 downto 0);
      constant c_data : in std_logic_vector(31 downto 0);
      constant c_be   : in std_logic_vector(3 downto 0) := x"f"
    ) is
    begin
      avm_addr       <= c_addr;
      avm_writedata  <= c_data;
      avm_byteenable <= c_be;
      avm_write      <= '1';
      loop
        wait until rising_edge(clk);
        exit when avm_waitrequest = '0';
      end loop;
      avm_write <= '0';
      wait until rising_edge(clk);
    end procedure avm_wr;

    procedure avm_rd (
      constant c_addr : in  std_logic_vector(7 downto 0);
      variable v_data : out std_logic_vector(31 downto 0)
    ) is
    begin
      avm_addr       <= c_addr;
      avm_byteenable <= x"f";
      avm_read       <= '1';
      loop
        wait until rising_edge(clk);
        exit when avm_waitrequest = '0';
      end loop;
      avm_read <= '0';
      while avm_readdatavalid = '0' loop
        wait until rising_edge(clk);
      end loop;
      v_data := avm_readdata;
      check_equal(avm_response, std_logic_vector'("00"), "Avalon read response must be OKAY");
    end procedure avm_rd;

    variable v_rd   : std_logic_vector(31 downto 0);
    variable v_rx_i : natural;
    variable v_tag  : std_logic_vector(127 downto 0);
    variable v_ok   : std_logic;
    variable v_tx_i : natural;
    variable v_iv_s : boolean;
    variable v_ex_s : boolean;
    variable v_tg_d : boolean;

  begin
    test_runner_setup(runner, RUNNER_CFG);

    while test_suite loop
      rst_n <= '0';
      wait for 5 * C_CLK_PERIOD;
      wait until rising_edge(clk);
      rst_n <= '1';
      wait until rising_edge(clk);

      if run("test_avalon_byteenable_and_nist_tc4") then
        -- 1. Check VERSION & byte-enable masking on IV[0]
        avm_rd(C_REG_VERSION, v_rd);
        check_equal(v_rd, std_logic_vector'(x"AE560100"), "Avalon VERSION mismatch");

        avm_wr(C_REG_IV_0, x"11223344", x"F");
        avm_wr(C_REG_IV_0, x"AABBCCDD", x"5"); -- bytes 0 and 2 only
        avm_rd(C_REG_IV_0, v_rd);
        check_equal(v_rd, std_logic_vector'(x"11BB33DD"), "Avalon byteenable write mismatch");

        -- 2. Load NIST TC4 AES-128 key over Avalon-MM
        avm_wr(C_REG_KEY_0, x"feffe992");
        avm_wr(C_REG_KEY_1, x"8665731c");
        avm_wr(C_REG_KEY_2, x"6d6a8f94");
        avm_wr(C_REG_KEY_3, x"67308308");
        avm_wr(C_REG_CTRL, x"00000000");
        avm_wr(C_REG_IRQ_STATUS, x"0000000F");
        avm_wr(C_REG_CMD, x"00000001");

        v_rd := (others => '0');
        for i in 0 to 100 loop
          avm_rd(C_REG_IRQ_STATUS, v_rd);
          exit when v_rd(0) = '1';
        end loop;
        check_equal(v_rd(0), '1', "KEY_DONE did not assert over Avalon-MM");

        -- 3. Encrypt + Decrypt NIST TC4
        for mode in 0 to 1 loop
          v_tx_i := 0;
          v_rx_i := 0;
          v_iv_s := false;
          v_ex_s := (mode = 0);
          v_tg_d := false;

          while (v_tx_i < 6) or (v_rx_i < 6) or (not v_tg_d) loop
            s_iv_tdata   <= C_IV_96;
            s_iv_tuser   <= "1" when mode = 1 else "0";
            s_iv_tvalid  <= '0' when v_iv_s else '1';
            s_exp_tdata  <= C_TAG_128;
            s_exp_tvalid <= '0' when v_ex_s else '1';

            if (v_tx_i < 6) then
              s_tdata  <= C_CT(v_tx_i) when mode = 1 else C_PT(v_tx_i);
              s_tkeep  <= C_KEEP(v_tx_i);
              s_tuser  <= (0 => C_AAD(v_tx_i));
              s_tlast  <= '1' when v_tx_i = 5 else '0';
              s_tvalid <= '1';
            else
              s_tvalid <= '0';
            end if;

            wait until rising_edge(clk);

            if (s_iv_tvalid = '1' and s_iv_tready = '1') then
              v_iv_s := true;
            end if;
            if (s_exp_tvalid = '1' and s_exp_tready = '1') then
              v_ex_s := true;
            end if;
            if (s_tvalid = '1' and s_tready = '1') then
              v_tx_i := v_tx_i + 1;
            end if;
            if (m_tvalid = '1' and m_tready = '1') then
              if (mode = 0) then
                check_equal(m_tdata, C_CT(v_rx_i), "Avalon Encrypt CT mismatch");
              else
                check_equal(m_tdata, C_PT(v_rx_i), "Avalon Decrypt PT mismatch");
              end if;
              v_rx_i := v_rx_i + 1;
            end if;
            if (m_tag_tvalid = '1' and m_tag_tready = '1') then
              v_tag  := m_tag_tdata;
              v_ok   := m_tag_tuser(0);
              v_tg_d := true;
            end if;
          end loop;
          s_iv_tvalid  <= '0';
          s_exp_tvalid <= '0';
          s_tvalid     <= '0';

          check_equal(v_tag, C_TAG_128, "Avalon TAG mismatch");
          if (mode = 1) then
            check_equal(v_ok, '1', "Avalon Decrypt tag match must be '1'");
          end if;
        end loop;
      end if;
    end loop;

    test_runner_cleanup(runner);
  end process main;

end architecture tb;
