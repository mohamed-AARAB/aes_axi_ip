/**
 * @file zynq_dma_demo.c
 * @brief Bare-metal C99 Zynq-7010 AXI DMA + AES-GCM IP demonstration.
 *
 * Demonstrates CSR-driven AES-GCM operation over Zynq-7010 PS7 + AXI DMA +
 * `axis_aad_tagger` + `aes_gcm_axi_top`:
 *   1. Version & hardware capability discovery.
 *   2. NIST SP 800-38D Test Case 4 (AES-128, 20B AAD + 60B PT) encrypt.
 *   3. NIST TC4 decrypt with valid tag (match=true) and tampered tag (match=false).
 *   4. NIST SP 800-38D Test Case 16 (AES-256, 20B AAD + 60B PT) encrypt.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "xparameters.h"
#include "xaxidma.h"
#include "xil_cache.h"
#include "xil_io.h"
#include "xil_printf.h"

#include "aes_gcm_driver.h"

/* Fallback base addresses for standalone syntax checks / mock headers */
#ifndef XPAR_AXIDMA_0_DEVICE_ID
#define XPAR_AXIDMA_0_DEVICE_ID 0u
#endif

#ifndef XPAR_AES_GCM_AXI_0_BASEADDR
#define XPAR_AES_GCM_AXI_0_BASEADDR 0x43C00000u
#endif

#ifndef XPAR_AXIS_AAD_TAGGER_0_BASEADDR
#define XPAR_AXIS_AAD_TAGGER_0_BASEADDR 0x43C10000u
#endif

#define AAD_TAGGER_REG_AAD_LEN_BYTES 0x00u
#define AAD_TAGGER_REG_FRAME_COUNT   0x04u
#define DMA_POLL_TIMEOUT             1000000u
#define CACHE_LINE_ROUND(n)          (((n) + 31u) & ~(size_t)31u)

/* Cache-line aligned DMA buffers (ARM Cortex-A9 L1/L2 cache line = 32 bytes) */
static uint8_t g_tx_buf[128] __attribute__((aligned(64)));
static uint8_t g_rx_buf[128] __attribute__((aligned(64)));

/* --------------------------------------------------------------------------
 * NIST SP 800-38D Test Vectors (TC4 AES-128 & TC16 AES-256)
 * -------------------------------------------------------------------------- */
static const uint8_t k_tc4_key[16] = {
  0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
  0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
};

static const uint8_t k_tc16_key[32] = {
  0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
  0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
  0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
  0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
};

static const uint8_t k_iv_12b[12] = {
  0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
  0xde, 0xca, 0xf8, 0x88
};

static const uint8_t k_aad_20b[20] = {
  0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
  0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
  0xab, 0xad, 0xda, 0xd2
};

static const uint8_t k_pt_60b[60] = {
  0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
  0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
  0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
  0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
  0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
  0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
  0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
  0xba, 0x63, 0x7b, 0x39
};

static const uint8_t k_tc4_ct_60b[60] = {
  0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24,
  0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
  0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0,
  0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
  0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c,
  0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
  0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97,
  0x3d, 0x58, 0xe0, 0x91
};

static const uint8_t k_tc4_tag_16b[16] = {
  0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb,
  0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12, 0x1a, 0x47
};

static const uint8_t k_tc16_ct_60b[60] = {
  0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
  0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
  0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
  0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
  0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d,
  0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
  0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
  0xbc, 0xc9, 0xf6, 0x62
};

static const uint8_t k_tc16_tag_16b[16] = {
  0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68,
  0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b
};

/**
 * @brief Execute a single AES-GCM packet via AXI DMA + axis_aad_tagger.
 */
static int run_gcm_dma_packet(
    XAxiDma *dma,
    volatile aes_axi_t *aes_regs,
    uintptr_t tagger_base,
    const uint8_t *iv_12b,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *in_payload,
    size_t pay_len,
    bool decrypt,
    const uint8_t *exp_tag_16b,
    uint8_t *out_payload,
    uint8_t *out_tag_16b) {
  size_t total_len = aad_len + pay_len;
  size_t cache_len = CACHE_LINE_ROUND(total_len);

  if ((total_len == 0u) || (total_len > sizeof(g_tx_buf))) {
    xil_printf("ERROR: invalid DMA transfer size %u\r\n", (unsigned)total_len);
    return -1;
  }

  /* Assemble contiguous [AAD || Payload] frame in DMA TX buffer */
  if (aad_len > 0u) {
    memcpy(g_tx_buf, aad, aad_len);
  }
  if (pay_len > 0u) {
    memcpy(g_tx_buf + aad_len, in_payload, pay_len);
  }

  /* Program AAD byte length into axis_aad_tagger */
  Xil_Out32(tagger_base + AAD_TAGGER_REG_AAD_LEN_BYTES, (uint32_t)aad_len);

  /* Start AES-GCM packet in CSR mode (IV_SRC=1, TAG_AUTO_ACCEPT=1) */
  aes_gcm_csr_start_packet(aes_regs, iv_12b, decrypt, exp_tag_16b, true);

  /* Maintain ARM Cortex-A9 32-byte DCache line coherency before DMA transfer */
  Xil_DCacheFlushRange((UINTPTR)g_tx_buf, (unsigned)cache_len);
  Xil_DCacheInvalidateRange((UINTPTR)g_rx_buf, (unsigned)cache_len);

  /* Arm S2MM (RX) before MM2S (TX) to avoid backpressure stall */
  if (XAxiDma_SimpleTransfer(dma, (UINTPTR)g_rx_buf, (u32)total_len,
                             XAXIDMA_DEVICE_TO_DMA) != XST_SUCCESS) {
    xil_printf("ERROR: S2MM SimpleTransfer failed\r\n");
    return -1;
  }
  if (XAxiDma_SimpleTransfer(dma, (UINTPTR)g_tx_buf, (u32)total_len,
                             XAXIDMA_DMA_TO_DEVICE) != XST_SUCCESS) {
    xil_printf("ERROR: MM2S SimpleTransfer failed\r\n");
    return -1;
  }

  /* Bounded wait for both DMA channels + error check */
  uint32_t polls = 0u;
  while (XAxiDma_Busy(dma, XAXIDMA_DMA_TO_DEVICE) ||
         XAxiDma_Busy(dma, XAXIDMA_DEVICE_TO_DMA)) {
    if ((XAxiDma_ReadReg(dma->RegBase, XAXIDMA_TX_OFFSET + XAXIDMA_SR_OFFSET) &
         XAXIDMA_ERR_ALL_MASK) != 0u ||
        (XAxiDma_ReadReg(dma->RegBase, XAXIDMA_RX_OFFSET + XAXIDMA_SR_OFFSET) &
         XAXIDMA_ERR_ALL_MASK) != 0u) {
      xil_printf("ERROR: AXI DMA channel reported error\r\n");
      return -1;
    }
    if (++polls >= DMA_POLL_TIMEOUT) {
      xil_printf("ERROR: AXI DMA transfer timeout\r\n");
      return -2;
    }
  }

  polls = 0u;
  while ((AES_GCM_REG_READ32(aes_regs, irq_status) &
          (1u << AES_AXI_IRQ_STATUS_PKT_DONE_BIT_OFFSET)) == 0u) {
    if (++polls >= DMA_POLL_TIMEOUT) {
      xil_printf("ERROR: AES-GCM PKT_DONE timeout\r\n");
      return -2;
    }
  }

  /* Invalidate RX buffer DCache (cache-line rounded) before CPU readback */
  Xil_DCacheInvalidateRange((UINTPTR)g_rx_buf, (unsigned)cache_len);

  /* Copy payload portion (AAD passes through unchanged at start of g_rx_buf) */
  if (pay_len > 0u) {
    memcpy(out_payload, g_rx_buf + aad_len, pay_len);
  }
  aes_gcm_read_tag(aes_regs, out_tag_16b);
  return 0;
}

int main(void) {
  volatile aes_axi_t *aes_regs = (volatile aes_axi_t *)(uintptr_t)XPAR_AES_GCM_AXI_0_BASEADDR;
  uintptr_t tagger_base        = (uintptr_t)XPAR_AXIS_AAD_TAGGER_0_BASEADDR;
  XAxiDma axi_dma;
  XAxiDma_Config *dma_cfg;
  uint8_t out_pay[60];
  uint8_t out_tag[16];
  uint8_t bad_tag[16];

  xil_printf("=== Zynq-7010 AES-GCM AXI DMA Demo ===\r\n");

  /* 1. Read VERSION and CAPS */
  uint32_t ver = aes_gcm_read_version(aes_regs);
  aes_gcm_caps_t caps = aes_gcm_read_caps(aes_regs);
  xil_printf("IP Version : 0x%08X (expected 0x%08X)\r\n", ver, AES_GCM_EXPECTED_VERSION);
  xil_printf("IP Caps    : data_w=%uB, ghash_radix=%u, verify_tag=%u, zeroize=%u\r\n",
             caps.data_width_bytes, caps.ghash_radix,
             caps.verify_tag_en ? 1u : 0u, caps.zeroize_en ? 1u : 0u);
  if (ver != AES_GCM_EXPECTED_VERSION) {
    xil_printf("FAIL: Unexpected IP version!\r\n");
    return -1;
  }

  /* Initialize AXI DMA in polling mode */
  dma_cfg = XAxiDma_LookupConfig(XPAR_AXIDMA_0_DEVICE_ID);
  if ((dma_cfg == NULL) || (XAxiDma_CfgInitialize(&axi_dma, dma_cfg) != XST_SUCCESS)) {
    xil_printf("FAIL: AXI DMA initialization failed!\r\n");
    return -1;
  }
  XAxiDma_IntrDisable(&axi_dma, XAXIDMA_IRQ_ALL_MASK, XAXIDMA_DEVICE_TO_DMA);
  XAxiDma_IntrDisable(&axi_dma, XAXIDMA_IRQ_ALL_MASK, XAXIDMA_DMA_TO_DEVICE);

  /* 2. NIST TC4 AES-128 Encrypt (20B AAD + 60B PT) */
  if (aes_gcm_load_key(aes_regs, k_tc4_key, AES_GCM_KEY_128, true) != 0) {
    xil_printf("FAIL: TC4 key load error!\r\n");
    return -1;
  }
  if (run_gcm_dma_packet(&axi_dma, aes_regs, tagger_base,
                         k_iv_12b, k_aad_20b, sizeof(k_aad_20b),
                         k_pt_60b, sizeof(k_pt_60b),
                         false, NULL, out_pay, out_tag) != 0) {
    return -1;
  }
  if ((memcmp(out_pay, k_tc4_ct_60b, sizeof(k_tc4_ct_60b)) != 0) ||
      (memcmp(out_tag, k_tc4_tag_16b, sizeof(k_tc4_tag_16b)) != 0)) {
    xil_printf("FAIL: NIST TC4 Encrypt mismatch!\r\n");
    return -1;
  }
  xil_printf("PASS: NIST TC4 AES-128 Encrypt (CT + Tag verified)\r\n");

  /* 3a. NIST TC4 AES-128 Decrypt (Valid Tag -> match == true) */
  if (run_gcm_dma_packet(&axi_dma, aes_regs, tagger_base,
                         k_iv_12b, k_aad_20b, sizeof(k_aad_20b),
                         k_tc4_ct_60b, sizeof(k_tc4_ct_60b),
                         true, k_tc4_tag_16b, out_pay, out_tag) != 0) {
    return -1;
  }
  if ((memcmp(out_pay, k_pt_60b, sizeof(k_pt_60b)) != 0) ||
      !aes_gcm_last_tag_matched(aes_regs)) {
    xil_printf("FAIL: NIST TC4 Decrypt (valid tag) mismatch!\r\n");
    return -1;
  }
  xil_printf("PASS: NIST TC4 AES-128 Decrypt (valid tag matched)\r\n");

  /* 3b. NIST TC4 AES-128 Decrypt (Tampered Tag -> match == false) */
  memcpy(bad_tag, k_tc4_tag_16b, sizeof(bad_tag));
  bad_tag[15] ^= 0x01u;
  if (run_gcm_dma_packet(&axi_dma, aes_regs, tagger_base,
                         k_iv_12b, k_aad_20b, sizeof(k_aad_20b),
                         k_tc4_ct_60b, sizeof(k_tc4_ct_60b),
                         true, bad_tag, out_pay, out_tag) != 0) {
    return -1;
  }
  if (aes_gcm_last_tag_matched(aes_regs)) {
    xil_printf("FAIL: NIST TC4 Decrypt accepted tampered tag!\r\n");
    return -1;
  }
  xil_printf("PASS: NIST TC4 AES-128 Decrypt (tampered tag rejected)\r\n");

  /* 4. NIST TC16 AES-256 Encrypt (20B AAD + 60B PT) */
  if (aes_gcm_load_key(aes_regs, k_tc16_key, AES_GCM_KEY_256, true) != 0) {
    xil_printf("FAIL: TC16 key load error!\r\n");
    return -1;
  }
  if (run_gcm_dma_packet(&axi_dma, aes_regs, tagger_base,
                         k_iv_12b, k_aad_20b, sizeof(k_aad_20b),
                         k_pt_60b, sizeof(k_pt_60b),
                         false, NULL, out_pay, out_tag) != 0) {
    return -1;
  }
  if ((memcmp(out_pay, k_tc16_ct_60b, sizeof(k_tc16_ct_60b)) != 0) ||
      (memcmp(out_tag, k_tc16_tag_16b, sizeof(k_tc16_tag_16b)) != 0)) {
    xil_printf("FAIL: NIST TC16 Encrypt mismatch!\r\n");
    return -1;
  }
  xil_printf("PASS: NIST TC16 AES-256 Encrypt (CT + Tag verified)\r\n");

  uint32_t frames = Xil_In32(tagger_base + AAD_TAGGER_REG_FRAME_COUNT);
  xil_printf("Total DMA frames tagged: %u\r\n", frames);
  xil_printf("ALL ZYNQ-7010 AES-GCM DMA TESTS PASSED!\r\n");
  return 0;
}
