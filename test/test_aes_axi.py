"""System-level cocotb verification suite for aes_gcm_axi_top.

Tests the full SoC boundary:
- RgGen AXI4-Lite CSR block (VERSION, CAPS, CTRL, CMD, STATUS, IRQ_STATUS,
  IRQ_ENABLE, PKT_COUNT, write-only KEY/EXP_TAG, IV, TAG readback).
- Streaming AXI4-Stream DMA mode (CTRL.IV_SRC=0, TAG_AUTO_ACCEPT=0).
- CPU/CSR-driven mode (CTRL.IV_SRC=1, TAG_AUTO_ACCEPT=1).
- NIST SP 800-38D AES-128, AES-192, and AES-256 test vectors.
- Decrypt authentication tag verification, tamper detection, and IRQs.
- Soft reset recovery preserving CSR configuration.
- Randomized fuzzing with AXI4-Stream stalls cross-checked against OpenSSL.
"""

import ctypes
import os
import queue
import random
import subprocess
import threading
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge
from cocotbext.axi import AxiLiteBus, AxiLiteMaster

# ------------------------------------------------------------------------------
# Register Map Constants (matching registers/aes_axi.yml & sw/generated/aes_axi.h)
# ------------------------------------------------------------------------------
REG_VERSION = 0x00
REG_CAPS = 0x04
REG_CTRL = 0x08
REG_CMD = 0x0C
REG_STATUS = 0x10
REG_IRQ_STATUS = 0x14
REG_IRQ_ENABLE = 0x18
REG_PKT_COUNT = 0x1C
REG_KEY_BASE = 0x20  # 8 x 32-bit (write-only, KEY[0] = MSB)
REG_IV_BASE = 0x40  # 3 x 32-bit (read/write, IV[0] = MSB)
REG_EXPTAG_BASE = 0x50  # 4 x 32-bit (write-only, EXP_TAG[0] = MSB)
REG_TAG_BASE = 0x60  # 4 x 32-bit (read-only, TAG[0] = MSB)

CTRL_KEY_128 = 0x0
CTRL_KEY_192 = 0x1
CTRL_KEY_256 = 0x2
CTRL_KEY_INVALID = 0x3
CTRL_IV_SRC_CSR = 1 << 2
CTRL_DECRYPT = 1 << 3
CTRL_TAG_AUTO_ACCEPT = 1 << 4

CMD_LOAD_KEY = 1 << 0
CMD_START_PKT = 1 << 1
CMD_SOFT_RST = 1 << 2
CMD_ZEROIZE = 1 << 3

STATUS_KEY_READY = 1 << 0
STATUS_KEY_EXPANDED = 1 << 1
STATUS_KEY_ERROR = 1 << 2
STATUS_IV_PENDING = 1 << 3
STATUS_EXP_TAG_PENDING = 1 << 4
STATUS_TAG_CAPTURED = 1 << 5
STATUS_LAST_TAG_MATCH = 1 << 6

IRQ_KEY_DONE = 1 << 0
IRQ_KEY_ERR = 1 << 1
IRQ_PKT_DONE = 1 << 2
IRQ_TAG_MISMATCH = 1 << 3


# ------------------------------------------------------------------------------
# Independent OpenSSL libcrypto AES-GCM Golden Reference
# ------------------------------------------------------------------------------
_LIBCRYPTO = ctypes.CDLL("libcrypto.so.3")
_LIBCRYPTO.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
_LIBCRYPTO.EVP_aes_128_gcm.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_aes_192_gcm.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_aes_256_gcm.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_EncryptInit_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
_LIBCRYPTO.EVP_EncryptUpdate.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_int),
    ctypes.c_void_p,
    ctypes.c_int,
]
_LIBCRYPTO.EVP_EncryptFinal_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_int),
]
_LIBCRYPTO.EVP_CIPHER_CTX_ctrl.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_void_p,
]
_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10


def openssl_aes_gcm_encrypt(key: bytes, iv: bytes, aad: bytes, pt: bytes) -> tuple[bytes, bytes]:
    """Reference AES-GCM encryption via OpenSSL libcrypto."""
    cipher_fn = {
        16: _LIBCRYPTO.EVP_aes_128_gcm,
        24: _LIBCRYPTO.EVP_aes_192_gcm,
        32: _LIBCRYPTO.EVP_aes_256_gcm,
    }[len(key)]
    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        assert _LIBCRYPTO.EVP_EncryptInit_ex(ctx, cipher_fn(), None, None, None) == 1
        assert _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) == 1
        assert _LIBCRYPTO.EVP_EncryptInit_ex(ctx, None, None, key, iv) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert _LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(max(len(pt), 1))
        ct_len = 0
        if pt:
            assert _LIBCRYPTO.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(outlen), pt, len(pt)) == 1
            ct_len = outlen.value
        final_buf = ctypes.create_string_buffer(16)
        assert _LIBCRYPTO.EVP_EncryptFinal_ex(ctx, final_buf, ctypes.byref(outlen)) == 1
        tag_buf = ctypes.create_string_buffer(16)
        assert _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, 16, tag_buf) == 1
        return ct_buf.raw[:ct_len], tag_buf.raw
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


# ------------------------------------------------------------------------------
# Official NIST SP 800-38D Test Vectors (96-bit IV)
# ------------------------------------------------------------------------------
NIST_VECTORS = {
    "TC1_AES128": (
        bytes.fromhex("00000000000000000000000000000000"),
        bytes.fromhex("000000000000000000000000"),
        b"",
        b"",
        b"",
        bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a"),
    ),
    "TC2_AES128": (
        bytes.fromhex("00000000000000000000000000000000"),
        bytes.fromhex("000000000000000000000000"),
        b"",
        bytes.fromhex("00000000000000000000000000000000"),
        bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"),
        bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf"),
    ),
    "TC3_AES128": (
        bytes.fromhex("feffe9928665731c6d6a8f9467308308"),
        bytes.fromhex("cafebabefacedbaddecaf888"),
        b"",
        bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b391aafd255"
        ),
        bytes.fromhex(
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091473f5985"
        ),
        bytes.fromhex("4d5c2af327cd64a62cf35abd2ba6fab4"),
    ),
    "TC4_AES128": (
        bytes.fromhex("feffe9928665731c6d6a8f9467308308"),
        bytes.fromhex("cafebabefacedbaddecaf888"),
        bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        ),
        bytes.fromhex(
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091"
        ),
        bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47"),
    ),
    "TC10_AES192": (
        bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c"),
        bytes.fromhex("cafebabefacedbaddecaf888"),
        bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        ),
        bytes.fromhex(
            "3980ca0b3c00e841eb06fac4872a2757"
            "859e1ceaa6efd984628593b40ca1e19c"
            "7d773d00c144c525ac619d18c84a3f47"
            "18e2448b2fe324d9ccda2710"
        ),
        bytes.fromhex("2519498e80f1478f37ba55bd6d27618c"),
    ),
    "TC16_AES256": (
        bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
        bytes.fromhex("cafebabefacedbaddecaf888"),
        bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        ),
        bytes.fromhex(
            "522dc1f099567d07f47f37a32a84427d"
            "643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838"
            "c5f61e6393ba7a0abcc9f662"
        ),
        bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b"),
    ),
}


# ------------------------------------------------------------------------------
# Testbench Harness Helper
# ------------------------------------------------------------------------------
class AesGcmAxiEnv:
    """Drives AXI4-Lite CSRs and AXI4-Stream data/IV/tag ports on aes_gcm_axi_top."""

    def __init__(self, dut):
        self.dut = dut
        self.axi = None
        self.data_w = len(dut.s_axis_tdata)
        self.id_w = len(dut.s_axis_tid)
        self.dest_w = len(dut.s_axis_tdest)
        self.id_en = os.environ.get("G_ID_EN", "false").lower() == "true"
        self.dest_en = os.environ.get("G_DEST_EN", "false").lower() == "true"
        self.iv_fifo_depth = int(os.environ.get("G_IV_FIFO_DEPTH", "0"))
        self.w_bytes = self.data_w // 8
        self.big_endian = False
        self.zeroize_en = False
        self.tag_trunc_en = False
        self.arb_iv_en = False
        self.aes192_en = True
        self.pipelined = False
        self.verify_tag_en = True
        self.ghash_radix = 16
        self.last_rx_tids: list[int] = []
        self.last_rx_tdests: list[int] = []
        self.last_rx_cycles: int = 0
        self.last_rx_beats: int = 0
        self.last_tag_tid: int = 0
        self.last_tag_tdest: int = 0

    async def reset(self):
        dut = self.dut
        # Drive reset and all inputs BEFORE starting clock / AxiLiteMaster
        # so VHDL 'U' states never reach cocotbext-axi at t=0.
        dut.aresetn.value = 0
        dut.s_axi_awaddr.value = 0
        dut.s_axi_awprot.value = 0
        dut.s_axi_awvalid.value = 0
        dut.s_axi_wdata.value = 0
        dut.s_axi_wstrb.value = 0
        dut.s_axi_wvalid.value = 0
        dut.s_axi_bready.value = 0
        dut.s_axi_araddr.value = 0
        dut.s_axi_arprot.value = 0
        dut.s_axi_arvalid.value = 0
        dut.s_axi_rready.value = 0
        dut.s_axis_iv_tdata.value = 0
        dut.s_axis_iv_tuser.value = 0
        dut.s_axis_iv_tvalid.value = 0
        dut.s_axis_arb_iv_tdata.value = 0
        dut.s_axis_arb_iv_tkeep.value = 0
        dut.s_axis_arb_iv_tvalid.value = 0
        dut.s_axis_arb_iv_tlast.value = 0
        dut.s_axis_arb_iv_tuser.value = 0
        dut.s_axis_exp_tag_tdata.value = 0
        dut.s_axis_exp_tag_tvalid.value = 0
        dut.s_axis_tdata.value = 0
        dut.s_axis_tkeep.value = 0
        dut.s_axis_tvalid.value = 0
        dut.s_axis_tlast.value = 0
        dut.s_axis_tid.value = 0
        dut.s_axis_tdest.value = 0
        dut.s_axis_tuser.value = 0
        dut.m_axis_tready.value = 0
        dut.m_axis_tag_tready.value = 0

        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        for _ in range(5):
            await RisingEdge(dut.aclk)

        self.axi = AxiLiteMaster(
            AxiLiteBus.from_prefix(dut, "s_axi"),
            dut.aclk,
            dut.aresetn,
            reset_active_level=False,
        )

        dut.aresetn.value = 1
        for _ in range(3):
            await RisingEdge(dut.aclk)

        # Auto-discover hardware straps from CAPS register
        caps = await self.read_reg(REG_CAPS)
        self.pipelined = bool(caps & 0x1)
        self.aes192_en = bool((caps >> 1) & 0x1)
        self.verify_tag_en = bool((caps >> 2) & 0x1)
        self.big_endian = bool((caps >> 3) & 0x1)
        self.zeroize_en = bool((caps >> 4) & 0x1)
        self.tag_trunc_en = bool((caps >> 5) & 0x1)
        self.arb_iv_en = bool((caps >> 6) & 0x1)
        self.w_bytes = (caps >> 8) & 0xFF
        self.ghash_radix = (caps >> 16) & 0xFF
        assert self.w_bytes == self.data_w // 8

    async def write_reg(self, addr: int, value: int):
        await self.axi.write(addr, (value & 0xFFFFFFFF).to_bytes(4, "little"))

    async def read_reg(self, addr: int) -> int:
        res = await self.axi.read(addr, 4)
        return int.from_bytes(res.data, "little")

    async def write_words_be(self, base_addr: int, data: bytes, total_words: int):
        padded = data.ljust(total_words * 4, b"\x00")
        for i in range(total_words):
            word = int.from_bytes(padded[4 * i : 4 * (i + 1)], "big")
            await self.write_reg(base_addr + 4 * i, word)

    async def read_words_be(self, base_addr: int, total_words: int) -> bytes:
        out = bytearray()
        for i in range(total_words):
            word = await self.read_reg(base_addr + 4 * i)
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    async def load_key(self, key: bytes, ctrl_flags: int = 0):
        key_size_code = {16: CTRL_KEY_128, 24: CTRL_KEY_192, 32: CTRL_KEY_256}[len(key)]
        await self.write_words_be(REG_KEY_BASE, key, 8)
        await self.write_reg(REG_CTRL, ctrl_flags | key_size_code)
        await self.write_reg(REG_CMD, CMD_LOAD_KEY)
        # Poll until key expansion & H derivation complete
        for _ in range(200):
            st = await self.read_reg(REG_STATUS)
            if (st & STATUS_KEY_READY) and (st & STATUS_KEY_EXPANDED):
                assert (st & STATUS_KEY_ERROR) == 0
                return
            await RisingEdge(self.dut.aclk)
        raise TimeoutError("Timed out waiting for key expansion")

    def _pack_beat(self, chunk: bytes) -> tuple[int, int]:
        """Pack up to w_bytes bytes into (tdata_int, tkeep_int) matching DUT endianness."""
        tdata = 0
        tkeep = 0
        for i, b in enumerate(chunk):
            if self.big_endian:
                byte_shift = (self.w_bytes - 1 - i) * 8
                keep_bit = self.w_bytes - 1 - i
            else:
                byte_shift = i * 8
                keep_bit = i
            tdata |= b << byte_shift
            tkeep |= 1 << keep_bit
        return tdata, tkeep

    def _unpack_beat(self, tdata: int, tkeep: int) -> bytes:
        out = bytearray()
        for i in range(self.w_bytes):
            if self.big_endian:
                byte_shift = (self.w_bytes - 1 - i) * 8
                keep_bit = self.w_bytes - 1 - i
            else:
                byte_shift = i * 8
                keep_bit = i
            if (tkeep >> keep_bit) & 1:
                out.append((tdata >> byte_shift) & 0xFF)
        return bytes(out)

    def _build_beats(self, aad: bytes, payload: bytes) -> list[tuple[int, int, int, int]]:
        beats: list[tuple[int, int, int, int]] = []
        # AAD beats (tuser=1)
        for off in range(0, len(aad), self.w_bytes):
            chunk = aad[off : off + self.w_bytes]
            tdata, tkeep = self._pack_beat(chunk)
            beats.append((tdata, tkeep, 1, 0))
        # Payload beats (tuser=0)
        for off in range(0, len(payload), self.w_bytes):
            chunk = payload[off : off + self.w_bytes]
            tdata, tkeep = self._pack_beat(chunk)
            beats.append((tdata, tkeep, 0, 0))
        # Empty frame (NIST TC1): single null beat with tkeep=0, tlast=1
        if not beats:
            beats.append((0, 0, 0, 1))
        else:
            tdata, tkeep, tuser, _ = beats[-1]
            beats[-1] = (tdata, tkeep, tuser, 1)
        return beats

    async def drive_stream_iv(self, iv: bytes, decrypt: bool, stall_prob: float = 0.0, rng=None):
        dut = self.dut
        if rng and stall_prob > 0.0:
            while rng.random() < stall_prob:
                await RisingEdge(dut.aclk)
        dut.s_axis_iv_tdata.value = int.from_bytes(iv, "big")
        dut.s_axis_iv_tuser.value = 1 if decrypt else 0
        dut.s_axis_iv_tvalid.value = 1
        while True:
            await RisingEdge(dut.aclk)
            if int(dut.s_axis_iv_tready.value) == 1:
                break
        dut.s_axis_iv_tvalid.value = 0

    async def drive_arb_iv(self, iv: bytes, decrypt: bool):
        """Drive an arbitrary-length IV (big-endian 128b beats) on s_axis_arb_iv_*."""
        dut = self.dut
        n_beats = (len(iv) + 15) // 16
        for idx in range(n_beats):
            chunk = iv[16 * idx : 16 * (idx + 1)]
            tdata = 0
            tkeep = 0
            for b_i, b_val in enumerate(chunk):
                tdata |= b_val << ((15 - b_i) * 8)
                tkeep |= 1 << (15 - b_i)
            dut.s_axis_arb_iv_tdata.value = tdata
            dut.s_axis_arb_iv_tkeep.value = tkeep
            dut.s_axis_arb_iv_tuser.value = 1 if decrypt else 0
            dut.s_axis_arb_iv_tlast.value = 1 if (idx == n_beats - 1) else 0
            dut.s_axis_arb_iv_tvalid.value = 1
            while True:
                await RisingEdge(dut.aclk)
                if int(dut.s_axis_arb_iv_tready.value) == 1:
                    break
        dut.s_axis_arb_iv_tvalid.value = 0
        dut.s_axis_arb_iv_tlast.value = 0

    async def drive_stream_exp_tag(self, exp_tag: bytes, stall_prob: float = 0.0, rng=None):
        dut = self.dut
        if rng and stall_prob > 0.0:
            while rng.random() < stall_prob:
                await RisingEdge(dut.aclk)
        dut.s_axis_exp_tag_tdata.value = int.from_bytes(exp_tag, "big")
        dut.s_axis_exp_tag_tvalid.value = 1
        while True:
            await RisingEdge(dut.aclk)
            if int(dut.s_axis_exp_tag_tready.value) == 1:
                break
        dut.s_axis_exp_tag_tvalid.value = 0

    async def drive_data(
        self,
        aad: bytes,
        payload: bytes,
        stall_prob: float = 0.0,
        rng=None,
        tid: int = 0,
        tdest: int = 0,
    ):
        dut = self.dut
        beats = self._build_beats(aad, payload)
        id_mask = (1 << self.id_w) - 1
        dest_mask = (1 << self.dest_w) - 1
        for tdata, tkeep, tuser, tlast in beats:
            if rng and stall_prob > 0.0:
                while rng.random() < stall_prob:
                    dut.s_axis_tvalid.value = 0
                    await RisingEdge(dut.aclk)
            dut.s_axis_tdata.value = tdata
            dut.s_axis_tkeep.value = tkeep
            dut.s_axis_tuser.value = tuser
            dut.s_axis_tlast.value = tlast
            dut.s_axis_tid.value = tid & id_mask
            dut.s_axis_tdest.value = tdest & dest_mask
            dut.s_axis_tvalid.value = 1
            while True:
                await RisingEdge(dut.aclk)
                if int(dut.s_axis_tready.value) == 1:
                    break
        dut.s_axis_tvalid.value = 0
        dut.s_axis_tlast.value = 0

    async def recv_data(self, stall_prob: float = 0.0, rng=None) -> tuple[bytes, bytes]:
        dut = self.dut
        aad_out = bytearray()
        pay_out = bytearray()
        self.last_rx_tids = []
        self.last_rx_tdests = []
        cycle = 0
        first_beat_cycle = None
        last_beat_cycle = None
        beat_count = 0
        while True:
            ready = 1 if (not rng or stall_prob <= 0.0 or rng.random() >= stall_prob) else 0
            dut.m_axis_tready.value = ready
            await RisingEdge(dut.aclk)
            cycle += 1
            if ready and int(dut.m_axis_tvalid.value) == 1:
                if first_beat_cycle is None:
                    first_beat_cycle = cycle
                last_beat_cycle = cycle
                beat_count += 1
                tdata = int(dut.m_axis_tdata.value)
                tkeep = int(dut.m_axis_tkeep.value)
                tuser = int(dut.m_axis_tuser.value)
                tlast = int(dut.m_axis_tlast.value)
                self.last_rx_tids.append(int(dut.m_axis_tid.value))
                self.last_rx_tdests.append(int(dut.m_axis_tdest.value))
                chunk = self._unpack_beat(tdata, tkeep)
                if tuser == 1:
                    aad_out.extend(chunk)
                else:
                    pay_out.extend(chunk)
                if tlast == 1:
                    break
        dut.m_axis_tready.value = 0
        self.last_rx_beats = beat_count
        self.last_rx_cycles = (
            (last_beat_cycle - first_beat_cycle)
            if (first_beat_cycle is not None and last_beat_cycle is not None)
            else 0
        )
        return bytes(aad_out), bytes(pay_out)

    async def recv_stream_tag(self, stall_prob: float = 0.0, rng=None) -> tuple[bytes, int]:
        dut = self.dut
        while True:
            ready = 1 if (not rng or stall_prob <= 0.0 or rng.random() >= stall_prob) else 0
            dut.m_axis_tag_tready.value = ready
            await RisingEdge(dut.aclk)
            if ready and int(dut.m_axis_tag_tvalid.value) == 1:
                assert int(dut.m_axis_tag_tlast.value) == 1
                tag_bytes = int(dut.m_axis_tag_tdata.value).to_bytes(16, "big")
                tag_match = int(dut.m_axis_tag_tuser.value) & 1
                self.last_tag_tid = int(dut.m_axis_tag_tid.value)
                self.last_tag_tdest = int(dut.m_axis_tag_tdest.value)
                dut.m_axis_tag_tready.value = 0
                return tag_bytes, tag_match

    async def run_streaming_packet(
        self,
        iv: bytes,
        aad: bytes,
        payload: bytes,
        decrypt: bool = False,
        exp_tag: bytes | None = None,
        stall_prob: float = 0.0,
        rng=None,
        tid: int = 0,
        tdest: int = 0,
    ) -> tuple[bytes, bytes, bytes, int]:
        iv_task = cocotb.start_soon(self.drive_stream_iv(iv, decrypt, stall_prob, rng))
        exp_task = None
        if decrypt and self.verify_tag_en:
            assert exp_tag is not None
            exp_task = cocotb.start_soon(self.drive_stream_exp_tag(exp_tag, stall_prob, rng))
        tx_task = cocotb.start_soon(
            self.drive_data(aad, payload, stall_prob, rng, tid=tid, tdest=tdest)
        )
        rx_task = cocotb.start_soon(self.recv_data(stall_prob, rng))
        tag_task = cocotb.start_soon(self.recv_stream_tag(stall_prob, rng))

        await iv_task
        if exp_task is not None:
            await exp_task
        await tx_task
        rx_aad, rx_pay = await rx_task
        tag_bytes, tag_match = await tag_task
        return rx_aad, rx_pay, tag_bytes, tag_match


# ------------------------------------------------------------------------------
# System-Level Test Cases
# ------------------------------------------------------------------------------
@cocotb.test()
async def test_version_caps_and_csr_access(dut):
    """Verify VERSION, CAPS straps, write-only KEY/EXP_TAG protection, and RW CSRs."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    ver = await env.read_reg(REG_VERSION)
    assert ver == 0xAE560100, f"Unexpected VERSION: 0x{ver:08x}"

    caps = await env.read_reg(REG_CAPS)
    assert ((caps >> 8) & 0xFF) == len(dut.s_axis_tdata) // 8
    assert ((caps >> 16) & 0xFF) in (1, 2, 4, 8, 16, 32, 64, 128)

    # Write secret key & expected tag, confirm readback is strictly 0 (write-only security)
    secret_key = bytes(range(1, 33))
    secret_tag = bytes(range(0xA0, 0xB0))
    await env.write_words_be(REG_KEY_BASE, secret_key, 8)
    await env.write_words_be(REG_EXPTAG_BASE, secret_tag, 4)

    for i in range(8):
        val = await env.read_reg(REG_KEY_BASE + 4 * i)
        assert val == 0, f"KEY[{i}] leaked data on readback: 0x{val:08x}"
    for i in range(4):
        val = await env.read_reg(REG_EXPTAG_BASE + 4 * i)
        assert val == 0, f"EXP_TAG[{i}] leaked data on readback: 0x{val:08x}"

    # Verify IV, CTRL, and IRQ_ENABLE RW persistence
    test_iv = bytes.fromhex("0123456789abcdef55aa33cc")
    await env.write_words_be(REG_IV_BASE, test_iv, 3)
    assert await env.read_words_be(REG_IV_BASE, 3) == test_iv

    await env.write_reg(REG_IRQ_ENABLE, 0x0F)
    assert (await env.read_reg(REG_IRQ_ENABLE)) == 0x0F
    assert (await env.read_reg(REG_CMD)) == 0
    assert int(dut.irq_o.value) == 0


@cocotb.test()
async def test_key_load_invalid_key_and_irq(dut):
    """Verify KEY_DONE and KEY_ERR sticky W1C interrupts and prior-key preservation."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    await env.write_reg(REG_IRQ_ENABLE, IRQ_KEY_DONE | IRQ_KEY_ERR)
    assert int(dut.irq_o.value) == 0

    # Load valid AES-128 key
    key128, iv, aad, pt, exp_ct, exp_tag = NIST_VECTORS["TC2_AES128"]
    await env.load_key(key128)

    # Allow 1 cycle for IRQ status capture
    await RisingEdge(dut.aclk)
    assert int(dut.irq_o.value) == 1, "Expected irq_o asserted on KEY_DONE"
    irq_st = await env.read_reg(REG_IRQ_STATUS)
    assert (irq_st & IRQ_KEY_DONE) != 0
    assert (irq_st & IRQ_KEY_ERR) == 0

    # Clear KEY_DONE via W1C
    await env.write_reg(REG_IRQ_STATUS, IRQ_KEY_DONE)
    await RisingEdge(dut.aclk)
    assert (await env.read_reg(REG_IRQ_STATUS)) == 0
    assert int(dut.irq_o.value) == 0

    # Request invalid key size "11" -> must assert KEY_ERR & preserve previous valid key
    await env.write_reg(REG_CTRL, CTRL_KEY_INVALID)
    await env.write_reg(REG_CMD, CMD_LOAD_KEY)
    for _ in range(50):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_KEY_ERR:
            break
        await RisingEdge(dut.aclk)
    irq_st = await env.read_reg(REG_IRQ_STATUS)
    assert (irq_st & IRQ_KEY_ERR) != 0, "Expected IRQ_STATUS.KEY_ERR on invalid key size"
    assert int(dut.irq_o.value) == 1
    st = await env.read_reg(REG_STATUS)
    assert (st & STATUS_KEY_ERROR) != 0
    assert (st & STATUS_KEY_EXPANDED) != 0, "Previous valid key should remain expanded"

    # Clear KEY_ERR and prove preserved AES-128 key still encrypts TC2 cleanly
    await env.write_reg(REG_IRQ_STATUS, IRQ_KEY_ERR)
    await env.write_reg(REG_CTRL, CTRL_KEY_128)
    rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    assert rx_aad == aad
    assert rx_ct == exp_ct
    assert rx_tag == exp_tag


@cocotb.test()
async def test_nist_streaming_mode_aes128_192_256(dut):
    """Run official NIST SP 800-38D vectors (encrypt + decrypt) in streaming DMA mode."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    await env.write_reg(REG_IRQ_ENABLE, IRQ_PKT_DONE | IRQ_TAG_MISMATCH)
    expected_pkts = 0

    for name, (key, iv, aad, pt, exp_ct, exp_tag) in NIST_VECTORS.items():
        if len(key) == 24 and not env.aes192_en:
            continue

        await env.load_key(key, ctrl_flags=0)

        # Encrypt
        await env.write_reg(REG_IRQ_STATUS, 0x0F)
        rx_aad, rx_ct, rx_tag, tag_match = await env.run_streaming_packet(
            iv, aad, pt, decrypt=False
        )
        expected_pkts += 1
        assert rx_aad == aad, f"{name} encrypt AAD mismatch"
        assert rx_ct == exp_ct, f"{name} encrypt CT mismatch"
        assert rx_tag == exp_tag, f"{name} encrypt TAG mismatch"
        assert tag_match == 0

        # Verify CSR tag snooping, PKT_COUNT, and PKT_DONE IRQ
        await RisingEdge(dut.aclk)
        assert await env.read_words_be(REG_TAG_BASE, 4) == exp_tag
        assert await env.read_reg(REG_PKT_COUNT) == expected_pkts
        irq_st = await env.read_reg(REG_IRQ_STATUS)
        assert (irq_st & IRQ_PKT_DONE) != 0
        assert (irq_st & IRQ_TAG_MISMATCH) == 0
        assert int(dut.irq_o.value) == 1

        # Decrypt + verify expected tag
        await env.write_reg(REG_IRQ_STATUS, 0x0F)
        rx_aad_d, rx_pt, rx_tag_d, tag_match_d = await env.run_streaming_packet(
            iv, aad, exp_ct, decrypt=True, exp_tag=exp_tag
        )
        expected_pkts += 1
        assert rx_aad_d == aad, f"{name} decrypt AAD mismatch"
        assert rx_pt == pt, f"{name} decrypt PT mismatch"
        assert rx_tag_d == exp_tag, f"{name} decrypt TAG mismatch"
        assert tag_match_d == (1 if env.verify_tag_en else 0)

        await RisingEdge(dut.aclk)
        st = await env.read_reg(REG_STATUS)
        assert (st & STATUS_TAG_CAPTURED) != 0
        assert ((st & STATUS_LAST_TAG_MATCH) != 0) == env.verify_tag_en
        assert await env.read_reg(REG_PKT_COUNT) == expected_pkts
        irq_st = await env.read_reg(REG_IRQ_STATUS)
        assert (irq_st & IRQ_TAG_MISMATCH) == 0


@cocotb.test()
async def test_csr_mode_encrypt_decrypt_and_auto_tag(dut):
    """Exercise CSR-driven mode (IV_SRC=1, TAG_AUTO_ACCEPT=1) with zero external IV/tag traffic."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    key, iv, aad, pt, exp_ct, exp_tag = NIST_VECTORS["TC16_AES256"]
    await env.write_reg(REG_IRQ_ENABLE, IRQ_PKT_DONE | IRQ_TAG_MISMATCH)

    # Load AES-256 key with CSR IV + auto-accept tag enabled
    csr_enc_ctrl = CTRL_KEY_256 | CTRL_IV_SRC_CSR | CTRL_TAG_AUTO_ACCEPT
    await env.load_key(key, ctrl_flags=CTRL_IV_SRC_CSR | CTRL_TAG_AUTO_ACCEPT)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)

    # Program IV via CSRs and trigger packet start
    await env.write_words_be(REG_IV_BASE, iv, 3)
    await env.write_reg(REG_CTRL, csr_enc_ctrl)
    await env.write_reg(REG_CMD, CMD_START_PKT)

    # Keep external m_axis_tag_tready=0 to prove TAG_AUTO_ACCEPT sinks tag internally
    dut.m_axis_tag_tready.value = 0
    tx_task = cocotb.start_soon(env.drive_data(aad, pt))
    rx_task = cocotb.start_soon(env.recv_data())
    await tx_task
    rx_aad, rx_ct = await rx_task
    assert rx_aad == aad
    assert rx_ct == exp_ct

    # Wait for PKT_DONE IRQ and read computed tag directly from TAG_0..3 CSRs
    for _ in range(200):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)
    assert ((await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE) != 0
    assert int(dut.m_axis_tag_tvalid.value) == 0, "m_axis_tag_tvalid must stay 0 in TAG_AUTO_ACCEPT"
    assert await env.read_words_be(REG_TAG_BASE, 4) == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == 1

    # Now decrypt via CSR mode (programming EXP_TAG_0..3 + CTRL.DECRYPT=1)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)
    await env.write_words_be(REG_EXPTAG_BASE, exp_tag, 4)
    await env.write_reg(REG_CTRL, csr_enc_ctrl | CTRL_DECRYPT)
    await env.write_reg(REG_CMD, CMD_START_PKT)

    tx_task = cocotb.start_soon(env.drive_data(aad, exp_ct))
    rx_task = cocotb.start_soon(env.recv_data())
    await tx_task
    rx_aad_d, rx_pt = await rx_task
    assert rx_aad_d == aad
    assert rx_pt == pt

    for _ in range(200):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)
    st = await env.read_reg(REG_STATUS)
    assert ((st & STATUS_LAST_TAG_MATCH) != 0) == env.verify_tag_en
    assert ((await env.read_reg(REG_IRQ_STATUS)) & IRQ_TAG_MISMATCH) == 0
    assert await env.read_reg(REG_PKT_COUNT) == 2


@cocotb.test()
async def test_decrypt_tag_mismatch_and_irq(dut):
    """Verify tampered ciphertext/tag raises TAG_MISMATCH IRQ in both streaming and CSR modes."""
    env = AesGcmAxiEnv(dut)
    await env.reset()
    if not env.verify_tag_en:
        return

    key, iv, aad, pt, exp_ct, exp_tag = NIST_VECTORS["TC4_AES128"]
    await env.load_key(key)
    await env.write_reg(REG_IRQ_ENABLE, IRQ_TAG_MISMATCH)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)

    # 1) Streaming mode: corrupt 1 bit of expected tag
    bad_tag = bytearray(exp_tag)
    bad_tag[-1] ^= 0x01
    _, rx_pt, rx_tag, tag_match = await env.run_streaming_packet(
        iv, aad, exp_ct, decrypt=True, exp_tag=bytes(bad_tag)
    )
    assert rx_pt == pt
    assert rx_tag == exp_tag
    assert tag_match == 0

    await RisingEdge(dut.aclk)
    assert int(dut.irq_o.value) == 1
    irq_st = await env.read_reg(REG_IRQ_STATUS)
    assert (irq_st & IRQ_TAG_MISMATCH) != 0
    st = await env.read_reg(REG_STATUS)
    assert (st & STATUS_LAST_TAG_MATCH) == 0

    # Clear IRQ and check CSR mode with corrupted ciphertext byte
    await env.write_reg(REG_IRQ_STATUS, 0x0F)
    await RisingEdge(dut.aclk)
    assert int(dut.irq_o.value) == 0

    bad_ct = bytearray(exp_ct)
    bad_ct[0] ^= 0x80
    await env.write_words_be(REG_IV_BASE, iv, 3)
    await env.write_words_be(REG_EXPTAG_BASE, exp_tag, 4)
    await env.write_reg(
        REG_CTRL, CTRL_KEY_128 | CTRL_IV_SRC_CSR | CTRL_DECRYPT | CTRL_TAG_AUTO_ACCEPT
    )
    await env.write_reg(REG_CMD, CMD_START_PKT)

    tx_task = cocotb.start_soon(env.drive_data(aad, bytes(bad_ct)))
    rx_task = cocotb.start_soon(env.recv_data())
    await tx_task
    await rx_task

    for _ in range(200):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)
    assert ((await env.read_reg(REG_IRQ_STATUS)) & IRQ_TAG_MISMATCH) != 0
    assert int(dut.irq_o.value) == 1


@cocotb.test()
async def test_soft_reset_preserves_csrs_and_recovers(dut):
    """Verify CMD.SOFT_RST resets datapath/counters while keeping CSRs intact."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    key, iv, aad, pt, exp_ct, exp_tag = NIST_VECTORS["TC3_AES128"]
    await env.load_key(key)
    await env.write_reg(REG_IRQ_ENABLE, IRQ_PKT_DONE | IRQ_KEY_DONE)

    # Complete one packet so PKT_COUNT = 1
    _, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    assert rx_ct == exp_ct and rx_tag == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == 1

    # Pulse SOFT_RST
    await env.write_reg(REG_CMD, CMD_SOFT_RST)
    for _ in range(3):
        await RisingEdge(dut.aclk)

    assert await env.read_reg(REG_PKT_COUNT) == 0, "SOFT_RST must clear PKT_COUNT"
    st = await env.read_reg(REG_STATUS)
    assert (st & STATUS_KEY_EXPANDED) == 0, "SOFT_RST must reset core key state"
    assert (st & STATUS_TAG_CAPTURED) == 0, "SOFT_RST must clear TAG_CAPTURED"
    # CSR registers (CTRL, IRQ_ENABLE, KEY_0..7) must survive SOFT_RST
    assert (await env.read_reg(REG_IRQ_ENABLE)) == (IRQ_PKT_DONE | IRQ_KEY_DONE)

    # Re-trigger LOAD_KEY without rewriting KEY_0..7 to prove key CSRs survived SOFT_RST
    await env.write_reg(REG_CMD, CMD_LOAD_KEY)
    for _ in range(200):
        st = await env.read_reg(REG_STATUS)
        if (st & STATUS_KEY_READY) and (st & STATUS_KEY_EXPANDED):
            break
        await RisingEdge(dut.aclk)
    assert ((await env.read_reg(REG_STATUS)) & STATUS_KEY_EXPANDED) != 0

    _, rx_ct2, rx_tag2, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    assert rx_ct2 == exp_ct
    assert rx_tag2 == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == 1


@cocotb.test()
async def test_openssl_randomized_fuzz_with_backpressure(dut):
    """Randomized AES-128/192/256 encrypt+decrypt fuzzing vs OpenSSL with AXIS stalls."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    rng = random.Random(0xAE56C0DE)
    key_sizes = [16, 24, 32] if env.aes192_en else [16, 32]

    for trial in range(12):
        key_len = key_sizes[trial % len(key_sizes)]
        key = rng.randbytes(key_len)
        iv = rng.randbytes(12)
        aad_len = rng.choice([0, 1, 7, 16, 20, 35])
        pt_len = rng.choice([0, 1, 13, 16, 31, 48, 85])
        aad = rng.randbytes(aad_len)
        pt = rng.randbytes(pt_len)

        exp_ct, exp_tag = openssl_aes_gcm_encrypt(key, iv, aad, pt)
        await env.load_key(key)

        rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(
            iv, aad, pt, decrypt=False, stall_prob=0.25, rng=rng
        )
        assert rx_aad == aad, f"Trial {trial}: encrypt AAD mismatch"
        assert rx_ct == exp_ct, f"Trial {trial}: encrypt CT mismatch"
        assert rx_tag == exp_tag, f"Trial {trial}: encrypt TAG mismatch"

        rx_aad_d, rx_pt, rx_tag_d, match_d = await env.run_streaming_packet(
            iv, aad, exp_ct, decrypt=True, exp_tag=exp_tag, stall_prob=0.25, rng=rng
        )
        assert rx_aad_d == aad, f"Trial {trial}: decrypt AAD mismatch"
        assert rx_pt == pt, f"Trial {trial}: decrypt PT mismatch"
        assert rx_tag_d == exp_tag, f"Trial {trial}: decrypt TAG mismatch"
        assert match_d == (1 if env.verify_tag_en else 0)


@cocotb.test()
async def test_axi_lite_wstrb_and_concurrent_csr_polling(dut):
    """Verify AXI4-Lite byte-strobe partial writes and live CSR polling during data traffic."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    # Sub-word WSTRB writes to IV[0] (0x40..0x43)
    await env.write_reg(REG_IV_BASE, 0x11223344)
    assert await env.read_reg(REG_IV_BASE) == 0x11223344
    await env.axi.write(REG_IV_BASE + 1, b"\xaa")
    assert await env.read_reg(REG_IV_BASE) == 0x1122AA44
    await env.axi.write(REG_IV_BASE + 2, b"\xbb\xcc")
    assert await env.read_reg(REG_IV_BASE) == 0xCCBBAA44

    # Stream a 16-block (256-byte) AES-256-GCM packet while continuously polling AXI4-Lite CSRs
    rng = random.Random(0x57B001)
    key = rng.randbytes(32)
    iv = rng.randbytes(12)
    aad = rng.randbytes(32)
    pt = rng.randbytes(256)
    exp_ct, exp_tag = openssl_aes_gcm_encrypt(key, iv, aad, pt)

    await env.load_key(key)
    pkt_done = False

    async def poll_csrs():
        polls = 0
        while not pkt_done:
            ver = await env.read_reg(REG_VERSION)
            assert ver == 0xAE560100
            _ = await env.read_reg(REG_STATUS)
            polls += 1
        assert polls > 0

    poll_task = cocotb.start_soon(poll_csrs())
    rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    pkt_done = True
    await poll_task

    assert rx_aad == aad
    assert rx_ct == exp_ct
    assert rx_tag == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == 1


@cocotb.test()
async def test_disabled_aes192_key_error_handling(dut):
    """Verify AES-192 works when enabled, or raises KEY_ERR while keeping prior key."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    k128, iv128, aad128, pt128, ct128, tag128 = NIST_VECTORS["TC2_AES128"]
    k192, iv192, aad192, pt192, ct192, tag192 = NIST_VECTORS["TC10_AES192"]

    await env.write_reg(REG_IRQ_ENABLE, IRQ_KEY_DONE | IRQ_KEY_ERR)
    await env.load_key(k128)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)

    await env.write_words_be(REG_KEY_BASE, k192, 8)
    await env.write_reg(REG_CTRL, CTRL_KEY_192)
    await env.write_reg(REG_CMD, CMD_LOAD_KEY)

    for _ in range(200):
        irq_st = await env.read_reg(REG_IRQ_STATUS)
        if irq_st & (IRQ_KEY_DONE | IRQ_KEY_ERR):
            break
        await RisingEdge(dut.aclk)

    irq_st = await env.read_reg(REG_IRQ_STATUS)
    if env.aes192_en:
        assert (irq_st & IRQ_KEY_DONE) != 0
        assert (irq_st & IRQ_KEY_ERR) == 0
        _, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv192, aad192, pt192)
        assert rx_ct == ct192 and rx_tag == tag192
    else:
        assert (irq_st & IRQ_KEY_ERR) != 0, "Disabled AES-192 must trigger KEY_ERR IRQ"
        assert int(dut.irq_o.value) == 1
        st = await env.read_reg(REG_STATUS)
        assert (st & STATUS_KEY_ERROR) != 0
        assert (st & STATUS_KEY_EXPANDED) != 0, "Prior AES-128 key must remain intact"
        _, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv128, aad128, pt128)
        assert rx_ct == ct128 and rx_tag == tag128


@cocotb.test()
async def test_tid_tdest_sideband_propagation(dut):
    """Verify AXI4-Stream TID and TDEST propagate across data and tag streams when enabled."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    rng = random.Random(0x1D5EED)
    key = rng.randbytes(16)
    await env.load_key(key)

    id_mask = (1 << env.id_w) - 1
    dest_mask = (1 << env.dest_w) - 1
    sidebands = [(0x3, 0xA), (0x7, 0x5), (0xF, 0x1), (0x2, 0xC)]

    for idx, (tid, tdest) in enumerate(sidebands):
        tid_m = tid & id_mask
        dest_m = tdest & dest_mask
        iv = rng.randbytes(12)
        aad = rng.randbytes(19)
        pt = rng.randbytes(37 + idx * 5)
        exp_ct, exp_tag = openssl_aes_gcm_encrypt(key, iv, aad, pt)

        rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(
            iv, aad, pt, decrypt=False, tid=tid_m, tdest=dest_m
        )
        assert rx_aad == aad and rx_ct == exp_ct and rx_tag == exp_tag

        exp_tid = tid_m if env.id_en else 0
        exp_dest = dest_m if env.dest_en else 0
        assert all(v == exp_tid for v in env.last_rx_tids), (
            f"Data TID mismatch: got {env.last_rx_tids}, expected {exp_tid}"
        )
        assert all(v == exp_dest for v in env.last_rx_tdests), (
            f"Data TDEST mismatch: got {env.last_rx_tdests}, expected {exp_dest}"
        )
        assert env.last_tag_tid == exp_tid, (
            f"Tag TID mismatch: got {env.last_tag_tid}, expected {exp_tid}"
        )
        assert env.last_tag_tdest == exp_dest, (
            f"Tag TDEST mismatch: got {env.last_tag_tdest}, expected {exp_dest}"
        )


@cocotb.test()
async def test_back_to_back_mixed_packets_and_rekeying(dut):
    """Run empty, GMAC (AAD-only), 1-byte, multi-block encrypt/decrypt, and mid-session rekey."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    rng = random.Random(0xB2B007)
    k128 = rng.randbytes(16)
    k256 = rng.randbytes(32)

    await env.load_key(k128)

    cases = [
        (b"", b""),  # Empty frame
        (rng.randbytes(37), b""),  # GMAC (AAD-only)
        (b"", rng.randbytes(1)),  # Single-byte payload
        (rng.randbytes(73), rng.randbytes(115)),  # Multi-block AAD + partial PT
    ]

    pkt_cnt = 0
    for aad, pt in cases:
        iv = rng.randbytes(12)
        exp_ct, exp_tag = openssl_aes_gcm_encrypt(k128, iv, aad, pt)

        rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
        pkt_cnt += 1
        assert rx_aad == aad and rx_ct == exp_ct and rx_tag == exp_tag

        rx_aad_d, rx_pt, rx_tag_d, match_d = await env.run_streaming_packet(
            iv, aad, exp_ct, decrypt=True, exp_tag=exp_tag
        )
        pkt_cnt += 1
        assert rx_aad_d == aad and rx_pt == pt and rx_tag_d == exp_tag
        assert match_d == (1 if env.verify_tag_en else 0)

    assert await env.read_reg(REG_PKT_COUNT) == pkt_cnt

    # Re-key seamlessly from AES-128 to AES-256 and process immediately
    await env.load_key(k256)
    iv = rng.randbytes(12)
    aad = rng.randbytes(29)
    pt = rng.randbytes(99)
    exp_ct, exp_tag = openssl_aes_gcm_encrypt(k256, iv, aad, pt)

    rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    pkt_cnt += 1
    assert rx_aad == aad and rx_ct == exp_ct and rx_tag == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == pkt_cnt


@cocotb.test()
async def test_pipelined_full_line_rate_throughput(dut):
    """Verify 1-block/cycle (0 bubble cycles) on 32-block AES-256-GCM in pipelined mode."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    rng = random.Random(0x114E7A7E)
    key = rng.randbytes(32)
    iv = rng.randbytes(12)
    pt = rng.randbytes(512)  # 32 x 128-bit blocks
    exp_ct, exp_tag = openssl_aes_gcm_encrypt(key, iv, b"", pt)

    await env.load_key(key)
    rx_aad, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, b"", pt, decrypt=False)

    assert rx_aad == b""
    assert rx_ct == exp_ct
    assert rx_tag == exp_tag

    if env.pipelined and env.w_bytes == 16 and env.ghash_radix == 128:
        assert env.last_rx_beats == 32
        assert env.last_rx_cycles == 31, (
            f"Expected 31 cycles for 32 consecutive 128-bit beats (0 bubbles), "
            f"got {env.last_rx_cycles}"
        )


@cocotb.test()
async def test_csr_mode_queued_rekey_and_multi_packet(dut):
    """Verify CMD.LOAD_KEY issued mid-packet queues cleanly until active packet finishes."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    rng = random.Random(0xC52002)
    k1 = rng.randbytes(16)
    k2 = rng.randbytes(32)
    iv1 = rng.randbytes(12)
    iv2 = rng.randbytes(12)
    aad1, pt1 = rng.randbytes(16), rng.randbytes(128)
    aad2, pt2 = rng.randbytes(24), rng.randbytes(80)
    ct1, tag1 = openssl_aes_gcm_encrypt(k1, iv1, aad1, pt1)
    ct2, tag2 = openssl_aes_gcm_encrypt(k2, iv2, aad2, pt2)

    csr_flags = CTRL_IV_SRC_CSR | CTRL_TAG_AUTO_ACCEPT
    await env.write_reg(REG_IRQ_ENABLE, IRQ_KEY_DONE | IRQ_PKT_DONE)
    await env.load_key(k1, ctrl_flags=csr_flags)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)

    # Start packet 1 in CSR mode with a stalled sink so packet 1 stays in flight
    await env.write_words_be(REG_IV_BASE, iv1, 3)
    await env.write_reg(REG_CTRL, CTRL_KEY_128 | csr_flags)
    await env.write_reg(REG_CMD, CMD_START_PKT)

    tx1 = cocotb.start_soon(env.drive_data(aad1, pt1))
    # Wait until packet 1 is actively being processed (key_ready drops to 0)
    for _ in range(40):
        st = await env.read_reg(REG_STATUS)
        if (st & STATUS_KEY_READY) == 0:
            break
        await RisingEdge(dut.aclk)

    # Queue new AES-256 key via CSRs WHILE packet 1 is still in flight!
    await env.write_words_be(REG_KEY_BASE, k2, 8)
    await env.write_reg(REG_CTRL, CTRL_KEY_256 | csr_flags)
    await env.write_reg(REG_CMD, CMD_LOAD_KEY)

    # Now drain packet 1; its ciphertext & tag must still use k1
    rx1 = cocotb.start_soon(env.recv_data())
    await tx1
    rx_aad1, rx_ct1 = await rx1
    assert rx_aad1 == aad1
    assert rx_ct1 == ct1

    # Wait for BOTH PKT_DONE (packet 1) AND queued KEY_DONE (k2) to complete!
    for _ in range(300):
        irq_st = await env.read_reg(REG_IRQ_STATUS)
        if (irq_st & IRQ_PKT_DONE) and (irq_st & IRQ_KEY_DONE):
            break
        await RisingEdge(dut.aclk)

    irq_st = await env.read_reg(REG_IRQ_STATUS)
    assert (irq_st & IRQ_PKT_DONE) != 0
    assert (irq_st & IRQ_KEY_DONE) != 0, "Queued mid-packet LOAD_KEY did not complete"
    assert await env.read_words_be(REG_TAG_BASE, 4) == tag1

    # Immediately run packet 2 using the queued k2 without issuing another LOAD_KEY
    await env.write_reg(REG_IRQ_STATUS, 0x0F)
    await env.write_words_be(REG_IV_BASE, iv2, 3)
    await env.write_reg(REG_CMD, CMD_START_PKT)
    tx2 = cocotb.start_soon(env.drive_data(aad2, pt2))
    rx2 = cocotb.start_soon(env.recv_data())
    await tx2
    rx_aad2, rx_ct2 = await rx2
    assert rx_aad2 == aad2
    assert rx_ct2 == ct2

    for _ in range(200):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)
    assert await env.read_words_be(REG_TAG_BASE, 4) == tag2
    assert await env.read_reg(REG_PKT_COUNT) == 2


@cocotb.test()
async def test_iv_and_exp_tag_prefetch_burst(dut):
    """When G_IV_FIFO_DEPTH >= 2, burst 4 mixed enc/dec IVs + exp_tags BEFORE sending data."""
    env = AesGcmAxiEnv(dut)
    await env.reset()
    if env.iv_fifo_depth < 2:
        return

    rng = random.Random(0xF1F0004)
    key = rng.randbytes(32)
    await env.load_key(key)
    await env.write_reg(REG_IRQ_ENABLE, IRQ_TAG_MISMATCH)
    await env.write_reg(REG_IRQ_STATUS, 0x0F)

    # Prepare 4 packets: [0]=Encrypt, [1]=Decrypt(OK), [2]=Encrypt, [3]=Decrypt(TAMPERED)
    pkts = []
    for idx in range(4):
        iv = rng.randbytes(12)
        aad = rng.randbytes(rng.choice([0, 16, 20]))
        pt = rng.randbytes(rng.choice([16, 37, 64]))
        ct, tag = openssl_aes_gcm_encrypt(key, iv, aad, pt)
        is_dec = idx in (1, 3)
        tamper = idx == 3
        exp_tag = bytes([tag[0] ^ 0xFF]) + tag[1:] if tamper else tag
        pkts.append((iv, aad, pt, ct, tag, is_dec, exp_tag, tamper))

    # Burst ALL 4 IVs and both expected tags up-front BEFORE sending any s_axis data!
    for iv, _, _, _, _, is_dec, _, _ in pkts:
        await env.drive_stream_iv(iv, decrypt=is_dec)
    if env.verify_tag_en:
        for _, _, _, _, _, is_dec, exp_tag, _ in pkts:
            if is_dec:
                await env.drive_stream_exp_tag(exp_tag)

    # Now stream all 4 data packets back-to-back and verify outputs + tags + IRQ
    for idx, (_, aad, pt, ct, tag, is_dec, _, tamper) in enumerate(pkts):
        in_pay = ct if is_dec else pt
        exp_pay = pt if is_dec else ct
        tx_task = cocotb.start_soon(env.drive_data(aad, in_pay))
        rx_task = cocotb.start_soon(env.recv_data())
        tag_task = cocotb.start_soon(env.recv_stream_tag())
        await tx_task
        rx_aad, rx_pay = await rx_task
        rx_tag, tag_match = await tag_task

        assert rx_aad == aad, f"Prefetch pkt {idx}: AAD mismatch"
        assert rx_pay == exp_pay, f"Prefetch pkt {idx}: payload mismatch"
        assert rx_tag == tag, f"Prefetch pkt {idx}: tag mismatch"
        exp_match = 1 if (is_dec and env.verify_tag_en and not tamper) else 0
        assert tag_match == exp_match, f"Prefetch pkt {idx}: tag_match mismatch"

    await RisingEdge(dut.aclk)
    assert await env.read_reg(REG_PKT_COUNT) == 4
    if env.verify_tag_en:
        assert ((await env.read_reg(REG_IRQ_STATUS)) & IRQ_TAG_MISMATCH) != 0
        assert int(dut.irq_o.value) == 1


@cocotb.test()
async def test_key_zeroization_wipes_all_secrets(dut):
    """Verify CMD.ZEROIZE wipes KEY, IV, EXP_TAG, TAG, round keys, and datapath when enabled."""
    env = AesGcmAxiEnv(dut)
    await env.reset()

    key, iv, aad, pt, exp_ct, exp_tag = NIST_VECTORS["TC16_AES256"]
    await env.load_key(key)
    await env.write_words_be(REG_IV_BASE, iv, 3)
    await env.write_words_be(REG_EXPTAG_BASE, exp_tag, 4)

    _, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
    assert rx_ct == exp_ct and rx_tag == exp_tag
    assert await env.read_reg(REG_PKT_COUNT) == 1

    # Pulse CMD.ZEROIZE
    await env.write_reg(REG_CMD, CMD_ZEROIZE)
    for _ in range(3):
        await RisingEdge(dut.aclk)

    if not env.zeroize_en:
        # When G_ENABLE_ZEROIZE=false, CMD.ZEROIZE is a safe no-op
        assert ((await env.read_reg(REG_STATUS)) & STATUS_KEY_EXPANDED) != 0
        assert await env.read_reg(REG_PKT_COUNT) == 1
        assert await env.read_words_be(REG_IV_BASE, 3) == iv
        return

    # When G_ENABLE_ZEROIZE=true, every secret register and datapath state must be wiped
    st = await env.read_reg(REG_STATUS)
    assert (st & STATUS_KEY_EXPANDED) == 0, "ZEROIZE must clear KEY_EXPANDED"
    assert (st & STATUS_TAG_CAPTURED) == 0, "ZEROIZE must clear TAG_CAPTURED"
    assert await env.read_reg(REG_PKT_COUNT) == 0, "ZEROIZE must clear PKT_COUNT"
    assert await env.read_words_be(REG_IV_BASE, 3) == b"\x00" * 12, "ZEROIZE must wipe IV[0..2]"
    assert await env.read_words_be(REG_TAG_BASE, 4) == b"\x00" * 16, "ZEROIZE must wipe TAG[0..3]"

    # Cryptographic proof that KEY[0..7] inside u_csr was truly wiped to 0x00..00:
    # Trigger LOAD_KEY without rewriting KEY[0..7]; output MUST match all-zero AES-256 key!
    await env.write_reg(REG_CTRL, CTRL_KEY_256)
    await env.write_reg(REG_CMD, CMD_LOAD_KEY)
    for _ in range(200):
        st = await env.read_reg(REG_STATUS)
        if (st & STATUS_KEY_READY) and (st & STATUS_KEY_EXPANDED):
            break
        await RisingEdge(dut.aclk)
    assert ((await env.read_reg(REG_STATUS)) & STATUS_KEY_EXPANDED) != 0

    zero_pt = b"\x00" * 16
    zero_iv = b"\x00" * 12
    exp_zero_ct, exp_zero_tag = openssl_aes_gcm_encrypt(b"\x00" * 32, zero_iv, b"", zero_pt)
    _, got_ct, got_tag, _ = await env.run_streaming_packet(zero_iv, b"", zero_pt, decrypt=False)
    assert got_ct == exp_zero_ct, "Old key leaked after CMD.ZEROIZE!"
    assert got_tag == exp_zero_tag, "Old key leaked into tag after CMD.ZEROIZE!"


@cocotb.test()
async def test_truncated_tag_lengths(dut):
    """Verify all 7 NIST SP 800-38D tag lengths (128..32b) encrypt & decrypt verification."""
    env = AesGcmAxiEnv(dut)
    await env.reset()
    if not env.tag_trunc_en:
        return

    key, iv, aad, pt, exp_ct, full_tag = NIST_VECTORS["TC4_AES128"]
    await env.load_key(key)
    await env.write_reg(REG_IRQ_ENABLE, IRQ_TAG_MISMATCH)

    # (CTRL.TAG_LEN encoding, tag_bytes)
    tag_modes = [(0, 16), (1, 15), (2, 14), (3, 13), (4, 12), (5, 8), (6, 4)]
    for code, n_bytes in tag_modes:
        await env.write_reg(REG_CTRL, CTRL_KEY_128 | (code << 5))
        await env.write_reg(REG_IRQ_STATUS, 0x0F)

        exp_trunc_tag = full_tag[:n_bytes] + b"\x00" * (16 - n_bytes)

        # Encrypt: MSB n_bytes match NIST tag, lower (16 - n_bytes) are strictly zero
        _, rx_ct, rx_tag, _ = await env.run_streaming_packet(iv, aad, pt, decrypt=False)
        assert rx_ct == exp_ct
        assert rx_tag == exp_trunc_tag, f"TAG_LEN={n_bytes * 8}b encrypt tag mismatch"

        if env.verify_tag_en:
            # Decrypt with flipped bits ONLY in ignored lower bytes -> MUST STILL MATCH
            noisy_exp = bytearray(exp_trunc_tag)
            for j in range(n_bytes, 16):
                noisy_exp[j] = 0xFF
            _, rx_pt, rx_tag_d, match_ok = await env.run_streaming_packet(
                iv, aad, exp_ct, decrypt=True, exp_tag=bytes(noisy_exp)
            )
            assert rx_pt == pt and rx_tag_d == exp_trunc_tag
            assert match_ok == 1, f"TAG_LEN={n_bytes * 8}b ignored lower bits caused false mismatch"

            # Decrypt with 1 bit flipped inside active MSB tag -> MUST MISMATCH + IRQ
            bad_exp = bytearray(exp_trunc_tag)
            bad_exp[n_bytes - 1] ^= 0x01
            _, _, _, match_bad = await env.run_streaming_packet(
                iv, aad, exp_ct, decrypt=True, exp_tag=bytes(bad_exp)
            )
            assert match_bad == 0, f"TAG_LEN={n_bytes * 8}b failed to detect active-bit tamper"
            await RisingEdge(dut.aclk)
            assert ((await env.read_reg(REG_IRQ_STATUS)) & IRQ_TAG_MISMATCH) != 0


@cocotb.test()
async def test_arbitrary_iv_lengths_nist_and_openssl(dut):
    """Verify NIST SP 800-38D TC5 (64b IV), TC6 (480b IV), and randomized arbitrary IVs."""
    env = AesGcmAxiEnv(dut)
    await env.reset()
    if not env.arb_iv_en:
        return

    # Official NIST SP 800-38D Test Case 5 (64-bit IV) and Test Case 6 (480-bit / 60-byte IV)
    k128 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    aad20 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    pt60 = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39"
    )
    tc5_iv = bytes.fromhex("cafebabefacedbad")
    tc5_ct = bytes.fromhex(
        "61353b4c2806934a777ff51fa22a4755"
        "699b2a714fcdc6f83766e5f97b6c7423"
        "73806900e49f24b22b097544d4896b42"
        "4989b5e1ebac0f07c23f4598"
    )
    tc5_tag = bytes.fromhex("3612d2e79e3b0785561be14aaca2fccb")

    tc6_iv = bytes.fromhex(
        "9313225df88406e555909c5aff5269aa"
        "6a7a9538534f7da1e4c303d2a318a728"
        "c3c0c95156809539fcf0e2429a6b5254"
        "16aedbf5a0de6a57a637b39b"
    )
    tc6_ct = bytes.fromhex(
        "8ce24998625615b603a033aca13fb894"
        "be9112a5c3a211a8ba262a3cca7e2ca7"
        "01e4a9a4fba43c90ccdcb281d48c7c6f"
        "d62875d2aca417034c34aee5"
    )
    tc6_tag = bytes.fromhex("619cc5aefffe0bfa462af43c1699d050")

    await env.load_key(k128)
    for name, iv, aad, pt, exp_ct, exp_tag in [
        ("NIST_TC5_64b_IV", tc5_iv, aad20, pt60, tc5_ct, tc5_tag),
        ("NIST_TC6_480b_IV", tc6_iv, aad20, pt60, tc6_ct, tc6_tag),
    ]:
        # Encrypt with arbitrary IV
        iv_task = cocotb.start_soon(env.drive_arb_iv(iv, decrypt=False))
        tx_task = cocotb.start_soon(env.drive_data(aad, pt))
        rx_task = cocotb.start_soon(env.recv_data())
        tag_task = cocotb.start_soon(env.recv_stream_tag())
        await iv_task
        await tx_task
        rx_aad, rx_ct = await rx_task
        rx_tag, _ = await tag_task
        assert rx_aad == aad and rx_ct == exp_ct, f"{name} encrypt CT mismatch"
        assert rx_tag == exp_tag, f"{name} encrypt TAG mismatch"

        # Decrypt with arbitrary IV + expected tag verification
        iv_task = cocotb.start_soon(env.drive_arb_iv(iv, decrypt=True))
        exp_task = (
            cocotb.start_soon(env.drive_stream_exp_tag(exp_tag)) if env.verify_tag_en else None
        )
        tx_task = cocotb.start_soon(env.drive_data(aad, exp_ct))
        rx_task = cocotb.start_soon(env.recv_data())
        tag_task = cocotb.start_soon(env.recv_stream_tag())
        await iv_task
        if exp_task is not None:
            await exp_task
        await tx_task
        rx_aad_d, rx_pt = await rx_task
        rx_tag_d, match_d = await tag_task
        assert rx_aad_d == aad and rx_pt == pt, f"{name} decrypt PT mismatch"
        assert rx_tag_d == exp_tag
        assert match_d == (1 if env.verify_tag_en else 0)

    # Randomized OpenSSL cross-check across 1B, 8B, 16B, 20B, 60B IVs with AES-256
    rng = random.Random(0xA4B17008)
    k256 = rng.randbytes(32)
    await env.load_key(k256)
    for iv_len in (1, 8, 16, 20, 60):
        iv = rng.randbytes(iv_len)
        aad = rng.randbytes(17)
        pt = rng.randbytes(53)
        exp_ct, exp_tag = openssl_aes_gcm_encrypt(k256, iv, aad, pt)

        iv_task = cocotb.start_soon(env.drive_arb_iv(iv, decrypt=False))
        tx_task = cocotb.start_soon(env.drive_data(aad, pt))
        rx_task = cocotb.start_soon(env.recv_data())
        tag_task = cocotb.start_soon(env.recv_stream_tag())
        await iv_task
        await tx_task
        _, rx_ct = await rx_task
        rx_tag, _ = await tag_task
        assert rx_ct == exp_ct and rx_tag == exp_tag, f"Random {iv_len}B IV mismatch"


# ==============================================================================
# C99 Bare-Metal Driver Co-Simulation Bridge (sw/aes_gcm_driver.h -> s_axi_*)
# ==============================================================================
class _CDriverCaps(ctypes.Structure):
    _fields_ = [
        ("pipelined", ctypes.c_bool),
        ("aes192_en", ctypes.c_bool),
        ("verify_tag_en", ctypes.c_bool),
        ("big_endian", ctypes.c_bool),
        ("zeroize_en", ctypes.c_bool),
        ("tag_trunc_en", ctypes.c_bool),
        ("arb_iv_en", ctypes.c_bool),
        ("data_width_bytes", ctypes.c_uint8),
        ("ghash_radix", ctypes.c_uint8),
    ]


_COSIM_READ_CB = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_uint32)
_COSIM_WRITE_CB = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32)
_C_DRIVER_LIB = None


def _load_c_driver_lib():
    """Compile (if needed) and load the C99 driver co-simulation shared library."""
    global _C_DRIVER_LIB
    if _C_DRIVER_LIB is not None:
        return _C_DRIVER_LIB

    test_dir = Path(__file__).resolve().parent
    src_c = test_dir / "c_driver_cosim.c"
    hdr_drv = test_dir.parent / "sw" / "aes_gcm_driver.h"
    hdr_gen = test_dir.parent / "sw" / "generated" / "aes_axi.h"
    build_dir = test_dir / "sim_build"
    build_dir.mkdir(parents=True, exist_ok=True)
    so_path = build_dir / "libaes_gcm_driver_cosim.so"

    deps = [src_c, hdr_drv, hdr_gen]
    need_build = (not so_path.exists()) or any(
        d.stat().st_mtime > so_path.stat().st_mtime for d in deps
    )
    if need_build:
        cmd = [
            "gcc",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-O2",
            "-shared",
            "-fPIC",
            str(src_c),
            "-o",
            str(so_path),
        ]
        subprocess.run(cmd, check=True)

    lib = ctypes.CDLL(str(so_path))
    lib.cosim_set_callbacks.argtypes = [_COSIM_READ_CB, _COSIM_WRITE_CB]
    lib.cosim_set_callbacks.restype = None
    lib.drv_read_version.argtypes = []
    lib.drv_read_version.restype = ctypes.c_uint32
    lib.drv_read_caps.argtypes = [ctypes.POINTER(_CDriverCaps)]
    lib.drv_read_caps.restype = None
    lib.drv_soft_reset.argtypes = []
    lib.drv_soft_reset.restype = None
    lib.drv_zeroize.argtypes = []
    lib.drv_zeroize.restype = None
    lib.drv_load_key.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_bool]
    lib.drv_load_key.restype = ctypes.c_int
    lib.drv_csr_start_packet.argtypes = [
        ctypes.c_char_p,
        ctypes.c_bool,
        ctypes.c_char_p,
        ctypes.c_bool,
    ]
    lib.drv_csr_start_packet.restype = None
    lib.drv_read_tag.argtypes = [ctypes.c_char_p]
    lib.drv_read_tag.restype = None
    lib.drv_last_tag_matched.argtypes = []
    lib.drv_last_tag_matched.restype = ctypes.c_bool
    lib.drv_set_tag_len.argtypes = [ctypes.c_uint32]
    lib.drv_set_tag_len.restype = None
    lib.drv_set_irq_enable.argtypes = [ctypes.c_uint32]
    lib.drv_set_irq_enable.restype = None
    lib.drv_clear_irq.argtypes = [ctypes.c_uint32]
    lib.drv_clear_irq.restype = None

    _C_DRIVER_LIB = lib
    return lib


class CDriverCosim:
    """Executes real compiled C driver functions against a live cocotb AXI4-Lite DUT."""

    def __init__(self, env: AesGcmAxiEnv):
        self.env = env
        self.lib = _load_c_driver_lib()
        self._req_q: queue.Queue = queue.Queue()
        self._resp_ev = threading.Event()
        self._resp_val = 0
        self._rd_cb = _COSIM_READ_CB(self._on_read32)
        self._wr_cb = _COSIM_WRITE_CB(self._on_write32)
        self.lib.cosim_set_callbacks(self._rd_cb, self._wr_cb)

    def _on_read32(self, offset: int) -> int:
        self._resp_ev.clear()
        self._req_q.put(("R", int(offset), 0))
        self._resp_ev.wait()
        return self._resp_val

    def _on_write32(self, offset: int, value: int) -> None:
        self._resp_ev.clear()
        self._req_q.put(("W", int(offset), int(value)))
        self._resp_ev.wait()

    async def call(self, fn, *args):
        """Run a C driver function on a worker thread, servicing every MMIO op on s_axi_*."""
        result = [None]
        exc = [None]

        def _worker():
            try:
                result[0] = fn(*args)
            except BaseException as err:  # pragma: no cover
                exc[0] = err
            finally:
                self._req_q.put(None)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()

        while True:
            item = self._req_q.get(timeout=5.0)
            if item is None:
                break
            op, offset, val = item
            if op == "R":
                self._resp_val = await self.env.read_reg(offset)
            else:
                await self.env.write_reg(offset, val)
            self._resp_ev.set()

        t.join(timeout=2.0)
        if exc[0] is not None:
            raise exc[0]
        return result[0]


@cocotb.test()
async def test_c_driver_cosim_end_to_end(dut):
    """Co-simulate the compiled C99 driver (sw/aes_gcm_driver.h) directly against live RTL."""
    env = AesGcmAxiEnv(dut)
    await env.reset()
    drv = CDriverCosim(env)
    lib = drv.lib

    # 1. Version & hardware capability discovery via C driver
    ver = await drv.call(lib.drv_read_version)
    assert ver == 0xAE560100, f"C driver version mismatch: 0x{ver:08x}"

    caps = _CDriverCaps()
    await drv.call(lib.drv_read_caps, ctypes.byref(caps))
    assert caps.pipelined == env.pipelined
    assert caps.aes192_en == env.aes192_en
    assert caps.verify_tag_en == env.verify_tag_en
    assert caps.big_endian == env.big_endian
    assert caps.zeroize_en == env.zeroize_en
    assert caps.tag_trunc_en == env.tag_trunc_en
    assert caps.arb_iv_en == env.arb_iv_en
    assert caps.data_width_bytes == env.w_bytes
    assert caps.ghash_radix == env.ghash_radix

    # 2. IRQ enable/clear + key loading (AES-128 & invalid key error handling)
    await drv.call(lib.drv_set_irq_enable, 0x0F)
    await drv.call(lib.drv_clear_irq, 0x0F)

    k128, iv128, aad128, pt128, ct128, tag128 = NIST_VECTORS["TC4_AES128"]
    rc = await drv.call(lib.drv_load_key, k128, 0, True)
    assert rc == 0, f"C driver AES-128 load_key failed: {rc}"

    # Invalid key_size = 3 must return -1 and preserve previously loaded AES-128 key
    rc_bad = await drv.call(lib.drv_load_key, b"\x00" * 32, 3, True)
    assert rc_bad == -1, f"Expected -1 for invalid key size, got {rc_bad}"
    await drv.call(lib.drv_clear_irq, 0x0F)

    # 3. CSR-mode encrypt via C driver (aes_gcm_csr_start_packet + aes_gcm_read_tag)
    await drv.call(lib.drv_csr_start_packet, iv128, False, None, True)
    tx_task = cocotb.start_soon(env.drive_data(aad128, pt128))
    rx_task = cocotb.start_soon(env.recv_data())
    await tx_task
    rx_aad, rx_ct = await rx_task
    assert rx_aad == aad128 and rx_ct == ct128

    for _ in range(300):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)

    tag_buf = ctypes.create_string_buffer(16)
    await drv.call(lib.drv_read_tag, tag_buf)
    assert tag_buf.raw == tag128, f"C driver encrypt tag mismatch: {tag_buf.raw.hex()}"

    # 4. CSR-mode decrypt (valid tag -> matched=True, tampered tag -> matched=False)
    await drv.call(lib.drv_csr_start_packet, iv128, True, tag128, True)
    tx_task = cocotb.start_soon(env.drive_data(aad128, ct128))
    rx_task = cocotb.start_soon(env.recv_data())
    await tx_task
    rx_aad_d, rx_pt = await rx_task
    assert rx_aad_d == aad128 and rx_pt == pt128

    for _ in range(300):
        if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
            break
        await RisingEdge(dut.aclk)

    await drv.call(lib.drv_read_tag, tag_buf)
    assert tag_buf.raw == tag128
    if env.verify_tag_en:
        assert await drv.call(lib.drv_last_tag_matched) is True

        bad_tag = bytes([tag128[0] ^ 0x80]) + tag128[1:]
        await drv.call(lib.drv_csr_start_packet, iv128, True, bad_tag, True)
        tx_task = cocotb.start_soon(env.drive_data(aad128, ct128))
        rx_task = cocotb.start_soon(env.recv_data())
        await tx_task
        await rx_task
        for _ in range(300):
            if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
                break
            await RisingEdge(dut.aclk)
        assert await drv.call(lib.drv_last_tag_matched) is False

    # 5. Optional truncated tag length via C driver (64-bit tag = enum 5)
    if env.tag_trunc_en:
        k256, iv256, aad256, pt256, ct256, tag256 = NIST_VECTORS["TC16_AES256"]
        assert await drv.call(lib.drv_load_key, k256, 2, True) == 0
        await drv.call(lib.drv_set_tag_len, 5)  # AES_GCM_TAG_64
        await drv.call(lib.drv_csr_start_packet, iv256, False, None, True)
        tx_task = cocotb.start_soon(env.drive_data(aad256, pt256))
        rx_task = cocotb.start_soon(env.recv_data())
        await tx_task
        _, rx_ct256 = await rx_task
        assert rx_ct256 == ct256
        for _ in range(300):
            if (await env.read_reg(REG_IRQ_STATUS)) & IRQ_PKT_DONE:
                break
            await RisingEdge(dut.aclk)
        await drv.call(lib.drv_read_tag, tag_buf)
        assert tag_buf.raw == tag256[:8] + (b"\x00" * 8)
        await drv.call(lib.drv_set_tag_len, 0)  # Restore 128-bit tags

    # 6. Soft reset & optional zeroization via C driver
    await drv.call(lib.drv_soft_reset)
    await RisingEdge(dut.aclk)
    assert await env.read_reg(REG_PKT_COUNT) == 0

    if env.zeroize_en:
        await drv.call(lib.drv_zeroize)
        await RisingEdge(dut.aclk)
        st = await env.read_reg(REG_STATUS)
        assert (st & STATUS_KEY_EXPANDED) == 0, "C driver zeroize must clear KEY_EXPANDED"
