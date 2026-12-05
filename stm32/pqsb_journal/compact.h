#ifndef PQSB_JOURNAL_COMPACT_H
#define PQSB_JOURNAL_COMPACT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* Structural transport validation only; authentication remains in Python. */
static inline bool pqsb_journal_valid_compact(const uint8_t *sealed, size_t length) {
    if (length < 66 || length > 65528 || memcmp(sealed, "PQSBJNL1", 8)) {
        return false;
    }
    uint32_t payload = ((uint32_t)sealed[24] << 24) | ((uint32_t)sealed[25] << 16)
        | ((uint32_t)sealed[26] << 8) | sealed[27];
    return payload >= 2 && payload <= 65536 - 72 && length == 64u + payload
        && sealed[28] == 0 && sealed[29] == 0 && sealed[30] == 0 && sealed[31] == 0;
}
/* Called only with validated full/compact input and offsets inside one slot.
 * NULL represents erased flash, including the still-unwritten marker unit. */
static inline uint8_t pqsb_journal_expected(const uint8_t *source, size_t length, size_t offset) {
    if (!source) return 0xff;
    if (offset < length) return source[offset];
    if (offset >= 65528) return ((const uint8_t *)"PQSBOK01")[offset - 65528];
    return 0xff;
}
#endif
