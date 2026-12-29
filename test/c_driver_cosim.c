/**
 * @file c_driver_cosim.c
 * @brief Shared-library wrapper exposing every inline function in
 *        `sw/aes_gcm_driver.h` to Python/cocotb via ctypes, routing all 32-bit
 *        MMIO register reads/writes onto the simulated AXI4-Lite bus.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t (*cosim_read32_fn)(uint32_t offset);
typedef void (*cosim_write32_fn)(uint32_t offset, uint32_t value);

static cosim_read32_fn  g_read32_cb  = NULL;
static cosim_write32_fn g_write32_cb = NULL;

static uint32_t cosim_read32(uint32_t offset) {
  return g_read32_cb(offset);
}

static void cosim_write32(uint32_t offset, uint32_t value) {
  g_write32_cb(offset, value);
}

/* Intercept every MMIO access in aes_gcm_driver.h using the exact struct field
 * byte offset inside RgGen's generated aes_axi_t layout. */
#define AES_GCM_REG_READ32(regs, field) \
  cosim_read32((uint32_t)((uintptr_t)&((regs)->field) - (uintptr_t)(regs)))

#define AES_GCM_REG_WRITE32(regs, field, val) \
  cosim_write32((uint32_t)((uintptr_t)&((regs)->field) - (uintptr_t)(regs)), (val))

#include "../sw/aes_gcm_driver.h"

/* Dummy non-null base pointer used solely for struct-offset arithmetic. */
static volatile aes_axi_t g_dummy_regs;
static volatile aes_axi_t *const G_REGS = &g_dummy_regs;

void cosim_set_callbacks(cosim_read32_fn rd, cosim_write32_fn wr) {
  g_read32_cb  = rd;
  g_write32_cb = wr;
}

uint32_t drv_read_version(void) {
  return aes_gcm_read_version(G_REGS);
}

void drv_read_caps(aes_gcm_caps_t *out) {
  *out = aes_gcm_read_caps(G_REGS);
}

void drv_soft_reset(void) {
  aes_gcm_soft_reset(G_REGS);
}

void drv_zeroize(void) {
  aes_gcm_zeroize(G_REGS);
}

int drv_load_key(const uint8_t *key, uint32_t key_size, bool wait) {
  return aes_gcm_load_key(G_REGS, key, (aes_gcm_key_size_t)key_size, wait);
}

void drv_csr_start_packet(
    const uint8_t *iv_12b,
    bool decrypt,
    const uint8_t *exp_tag_16b,
    bool tag_auto_accept) {
  aes_gcm_csr_start_packet(G_REGS, iv_12b, decrypt, exp_tag_16b, tag_auto_accept);
}

void drv_read_tag(uint8_t *tag_out_16b) {
  aes_gcm_read_tag(G_REGS, tag_out_16b);
}

bool drv_last_tag_matched(void) {
  return aes_gcm_last_tag_matched(G_REGS);
}

void drv_set_tag_len(uint32_t tag_len) {
  aes_gcm_set_tag_len(G_REGS, (aes_gcm_tag_len_t)tag_len);
}

void drv_set_irq_enable(uint32_t mask) {
  aes_gcm_set_irq_enable(G_REGS, mask);
}

void drv_clear_irq(uint32_t mask) {
  aes_gcm_clear_irq(G_REGS, mask);
}
