/**
 * @file aes_gcm_driver.h
 * @brief Freestanding bare-metal C99 driver helpers for the AES-GCM AXI4-Lite IP.
 *
 * Built directly on top of the RgGen-generated register definitions in
 * `sw/generated/aes_axi.h`. Works with any memory-mapped AXI4-Lite base address
 * (`volatile aes_axi_t *`).
 */

#ifndef AES_GCM_DRIVER_H
#define AES_GCM_DRIVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "generated/aes_axi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AES_GCM_EXPECTED_VERSION 0xAE560100u

/**
 * @brief Overridable 32-bit MMIO register access hooks.
 *
 * By default these compile to direct volatile struct member accesses with zero
 * overhead on bare-metal targets. Simulation harnesses (e.g. cocotb ctypes
 * co-simulation) can override them to intercept every CSR read/write and route
 * it onto a live AXI4-Lite bus.
 */
#ifndef AES_GCM_REG_READ32
#define AES_GCM_REG_READ32(regs, field) ((regs)->field)
#endif

#ifndef AES_GCM_REG_WRITE32
#define AES_GCM_REG_WRITE32(regs, field, val) ((regs)->field = (val))
#endif

/** @brief Optional MMIO write barrier (override with e.g. __asm__ volatile("dsb sy" ::: "memory")). */
#ifndef AES_GCM_MMIO_BARRIER
#define AES_GCM_MMIO_BARRIER() ((void)0)
#endif

/** @brief Default bounded poll iterations for key expansion (~1M reads). */
#ifndef AES_GCM_DEFAULT_POLL_TIMEOUT
#define AES_GCM_DEFAULT_POLL_TIMEOUT 1000000u
#endif

typedef enum {
  AES_GCM_KEY_128 = 0u,
  AES_GCM_KEY_192 = 1u,
  AES_GCM_KEY_256 = 2u
} aes_gcm_key_size_t;

typedef enum {
  AES_GCM_TAG_128 = 0u,
  AES_GCM_TAG_120 = 1u,
  AES_GCM_TAG_112 = 2u,
  AES_GCM_TAG_104 = 3u,
  AES_GCM_TAG_96  = 4u,
  AES_GCM_TAG_64  = 5u,
  AES_GCM_TAG_32  = 6u
} aes_gcm_tag_len_t;

typedef struct {
  bool    pipelined;
  bool    aes192_en;
  bool    verify_tag_en;
  bool    big_endian;
  bool    zeroize_en;
  bool    tag_trunc_en;
  bool    arb_iv_en;
  uint8_t data_width_bytes;
  uint8_t ghash_radix;
} aes_gcm_caps_t;

/** @brief Pack 4 big-endian bytes into a 32-bit CSR word (byte 0 = MSB). */
static inline uint32_t aes_gcm_load_be32(const uint8_t *src) {
  return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
         ((uint32_t)src[2] << 8)  | ((uint32_t)src[3]);
}

/** @brief Store a 32-bit CSR word into 4 big-endian bytes (byte 0 = MSB). */
static inline void aes_gcm_store_be32(uint8_t *dst, uint32_t word) {
  dst[0] = (uint8_t)((word >> 24) & 0xFFu);
  dst[1] = (uint8_t)((word >> 16) & 0xFFu);
  dst[2] = (uint8_t)((word >> 8)  & 0xFFu);
  dst[3] = (uint8_t)(word & 0xFFu);
}

/** @brief Read IP version register (`0xAE560100`). */
static inline uint32_t aes_gcm_read_version(volatile aes_axi_t *regs) {
  return AES_GCM_REG_READ32(regs, version);
}

/** @brief Read and decode synthesized hardware capability straps. */
static inline aes_gcm_caps_t aes_gcm_read_caps(volatile aes_axi_t *regs) {
  uint32_t raw = AES_GCM_REG_READ32(regs, caps);
  aes_gcm_caps_t caps;
  caps.pipelined        = ((raw >> AES_AXI_CAPS_PIPELINED_BIT_OFFSET) & 1u) != 0u;
  caps.aes192_en        = ((raw >> AES_AXI_CAPS_AES192_EN_BIT_OFFSET) & 1u) != 0u;
  caps.verify_tag_en    = ((raw >> AES_AXI_CAPS_VERIFY_TAG_EN_BIT_OFFSET) & 1u) != 0u;
  caps.big_endian       = ((raw >> AES_AXI_CAPS_BIG_ENDIAN_BIT_OFFSET) & 1u) != 0u;
  caps.zeroize_en       = ((raw >> AES_AXI_CAPS_ZEROIZE_EN_BIT_OFFSET) & 1u) != 0u;
  caps.tag_trunc_en     = ((raw >> AES_AXI_CAPS_TAG_TRUNC_EN_BIT_OFFSET) & 1u) != 0u;
  caps.arb_iv_en        = ((raw >> AES_AXI_CAPS_ARB_IV_EN_BIT_OFFSET) & 1u) != 0u;
  caps.data_width_bytes = (uint8_t)((raw >> AES_AXI_CAPS_DATA_WIDTH_BYTES_BIT_OFFSET) & 0xFFu);
  caps.ghash_radix      = (uint8_t)((raw >> AES_AXI_CAPS_GHASH_RADIX_BIT_OFFSET) & 0xFFu);
  return caps;
}

/** @brief Trigger synchronous datapath soft reset (preserves CSR registers). */
static inline void aes_gcm_soft_reset(volatile aes_axi_t *regs) {
  AES_GCM_MMIO_BARRIER();
  AES_GCM_REG_WRITE32(regs, cmd, (1u << AES_AXI_CMD_SOFT_RST_BIT_OFFSET));
}

/** @brief Trigger 1-cycle zeroization of KEY, IV, EXP_TAG, round keys, and datapath. */
static inline void aes_gcm_zeroize(volatile aes_axi_t *regs) {
  AES_GCM_MMIO_BARRIER();
  AES_GCM_REG_WRITE32(regs, cmd, (1u << AES_AXI_CMD_ZEROIZE_BIT_OFFSET));
}

/**
 * @brief Program key registers (write-only), configure key size, and trigger expansion
 *        with a bounded polling timeout.
 *
 * @param regs      Pointer to memory-mapped AXI4-Lite register block.
 * @param key       Pointer to 16, 24, or 32-byte key in NIST big-endian order.
 * @param key_size  Key size enum (`AES_GCM_KEY_128`, `AES_GCM_KEY_192`, `AES_GCM_KEY_256`).
 * @param wait      If true, poll until key expansion & H derivation finish.
 * @param max_polls Maximum `IRQ_STATUS` poll iterations when `wait` is true.
 * @return 0 on success, -1 on `STATUS.KEY_ERROR` or NULL pointer, -2 on polling timeout.
 */
static inline int aes_gcm_load_key_timeout(
    volatile aes_axi_t *regs,
    const uint8_t *key,
    aes_gcm_key_size_t key_size,
    bool wait,
    uint32_t max_polls) {
  if ((regs == NULL) || (key == NULL)) {
    return -1;
  }

  size_t words = (key_size == AES_GCM_KEY_128) ? 4u :
                 (key_size == AES_GCM_KEY_192) ? 6u : 8u;

  for (size_t i = 0u; i < words; ++i) {
    AES_GCM_REG_WRITE32(regs, key[i], aes_gcm_load_be32(key + 4u * i));
  }
  for (size_t i = words; i < 8u; ++i) {
    AES_GCM_REG_WRITE32(regs, key[i], 0u);
  }

  uint32_t ctrl = AES_GCM_REG_READ32(regs, ctrl);
  ctrl &= ~(AES_AXI_CTRL_KEY_SIZE_BIT_MASK << AES_AXI_CTRL_KEY_SIZE_BIT_OFFSET);
  ctrl |= ((uint32_t)key_size & AES_AXI_CTRL_KEY_SIZE_BIT_MASK) << AES_AXI_CTRL_KEY_SIZE_BIT_OFFSET;
  AES_GCM_REG_WRITE32(regs, ctrl, ctrl);

  AES_GCM_REG_WRITE32(regs, irq_status,
                      (1u << AES_AXI_IRQ_STATUS_KEY_DONE_BIT_OFFSET) |
                      (1u << AES_AXI_IRQ_STATUS_KEY_ERR_BIT_OFFSET));
  AES_GCM_MMIO_BARRIER();
  AES_GCM_REG_WRITE32(regs, cmd, (1u << AES_AXI_CMD_LOAD_KEY_BIT_OFFSET));

  if (!wait) {
    return 0;
  }

  for (uint32_t p = 0u; p < max_polls; ++p) {
    uint32_t irq = AES_GCM_REG_READ32(regs, irq_status);
    if ((irq & (1u << AES_AXI_IRQ_STATUS_KEY_ERR_BIT_OFFSET)) != 0u) {
      return -1;
    }
    if ((irq & (1u << AES_AXI_IRQ_STATUS_KEY_DONE_BIT_OFFSET)) != 0u) {
      return 0;
    }
  }
  return -2;
}

/**
 * @brief Program key registers (write-only), configure key size, and trigger expansion.
 *
 * Uses `AES_GCM_DEFAULT_POLL_TIMEOUT` as the bounded polling limit.
 */
static inline int aes_gcm_load_key(
    volatile aes_axi_t *regs,
    const uint8_t *key,
    aes_gcm_key_size_t key_size,
    bool wait) {
  return aes_gcm_load_key_timeout(regs, key, key_size, wait, AES_GCM_DEFAULT_POLL_TIMEOUT);
}

/**
 * @brief Start a packet in CSR-driven mode (`CTRL.IV_SRC = 1`).
 *
 * @param regs            Pointer to register block.
 * @param iv_12b          12-byte (96-bit) NIST big-endian IV.
 * @param decrypt         False for encrypt, true for decrypt.
 * @param exp_tag_16b     16-byte expected tag (required when decrypt=true & VERIFY_TAG_EN=1).
 * @param tag_auto_accept True to auto-sink computed tag into `TAG[0..3]` CSRs.
 */
static inline void aes_gcm_csr_start_packet(
    volatile aes_axi_t *regs,
    const uint8_t *iv_12b,
    bool decrypt,
    const uint8_t *exp_tag_16b,
    bool tag_auto_accept) {
  for (size_t i = 0u; i < 3u; ++i) {
    AES_GCM_REG_WRITE32(regs, iv[i], aes_gcm_load_be32(iv_12b + 4u * i));
  }
  if (decrypt && (exp_tag_16b != NULL)) {
    for (size_t i = 0u; i < 4u; ++i) {
      AES_GCM_REG_WRITE32(regs, exp_tag[i], aes_gcm_load_be32(exp_tag_16b + 4u * i));
    }
  }

  uint32_t ctrl = AES_GCM_REG_READ32(regs, ctrl);
  ctrl |= (1u << AES_AXI_CTRL_IV_SRC_BIT_OFFSET);
  if (decrypt) {
    ctrl |= (1u << AES_AXI_CTRL_DECRYPT_BIT_OFFSET);
  } else {
    ctrl &= ~(1u << AES_AXI_CTRL_DECRYPT_BIT_OFFSET);
  }
  if (tag_auto_accept) {
    ctrl |= (1u << AES_AXI_CTRL_TAG_AUTO_ACCEPT_BIT_OFFSET);
  } else {
    ctrl &= ~(1u << AES_AXI_CTRL_TAG_AUTO_ACCEPT_BIT_OFFSET);
  }
  AES_GCM_REG_WRITE32(regs, ctrl, ctrl);

  AES_GCM_REG_WRITE32(regs, irq_status,
                      (1u << AES_AXI_IRQ_STATUS_PKT_DONE_BIT_OFFSET) |
                      (1u << AES_AXI_IRQ_STATUS_TAG_MISMATCH_BIT_OFFSET));
  AES_GCM_MMIO_BARRIER();
  AES_GCM_REG_WRITE32(regs, cmd, (1u << AES_AXI_CMD_START_PKT_BIT_OFFSET));
}

/** @brief Read the 16-byte authentication tag captured in `TAG[0..3]` CSRs. */
static inline void aes_gcm_read_tag(volatile aes_axi_t *regs, uint8_t *tag_out_16b) {
  for (size_t i = 0u; i < 4u; ++i) {
    aes_gcm_store_be32(tag_out_16b + 4u * i, AES_GCM_REG_READ32(regs, tag[i]));
  }
}

/** @brief Return true if the most recently captured decrypt tag matched. */
static inline bool aes_gcm_last_tag_matched(volatile aes_axi_t *regs) {
  return (AES_GCM_REG_READ32(regs, status) & (1u << AES_AXI_STATUS_LAST_TAG_MATCH_BIT_OFFSET)) != 0u;
}

/** @brief Configure NIST SP 800-38D truncated tag length (when CAPS.TAG_TRUNC_EN=1). */
static inline void aes_gcm_set_tag_len(volatile aes_axi_t *regs, aes_gcm_tag_len_t tag_len) {
  uint32_t ctrl = AES_GCM_REG_READ32(regs, ctrl);
  ctrl &= ~(AES_AXI_CTRL_TAG_LEN_BIT_MASK << AES_AXI_CTRL_TAG_LEN_BIT_OFFSET);
  ctrl |= ((uint32_t)tag_len & AES_AXI_CTRL_TAG_LEN_BIT_MASK) << AES_AXI_CTRL_TAG_LEN_BIT_OFFSET;
  AES_GCM_REG_WRITE32(regs, ctrl, ctrl);
}

/** @brief Configure maskable interrupt sources (`IRQ_ENABLE`). */
static inline void aes_gcm_set_irq_enable(volatile aes_axi_t *regs, uint32_t mask) {
  AES_GCM_REG_WRITE32(regs, irq_enable, mask & 0x0Fu);
}

/** @brief Clear sticky interrupt flags (`IRQ_STATUS`, W1C). */
static inline void aes_gcm_clear_irq(volatile aes_axi_t *regs, uint32_t mask) {
  AES_GCM_REG_WRITE32(regs, irq_status, mask & 0x0Fu);
}

#ifdef __cplusplus
}
#endif

#endif /* AES_GCM_DRIVER_H */
