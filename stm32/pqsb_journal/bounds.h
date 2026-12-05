#ifndef PQSB_JOURNAL_BOUNDS_H
#define PQSB_JOURNAL_BOUNDS_H
#include <stdbool.h>
#include <stdint.h>
/* Subtraction after signed bounds checks avoids wraparound on offset+length. */
static inline bool pqsb_journal_valid_range(int64_t offset, int64_t length) {
    return offset >= 0 && offset < 65536 && length >= 1 && length <= 65536 - offset;
}
#endif
