/* Experimental feasibility code. NOT a production signer. */
#ifndef PQSB_FEASIBILITY_H
#define PQSB_FEASIBILITY_H
#include <stddef.h>
#include <stdint.h>
#include "sha2.h"
#define PQSB_POOL_MAX 88
#define PQSB_BATCH_MAX 64
#define PQSB_NONCE_COUNT (1u << 29)
typedef struct { uint32_t limb[8]; } scalar;
typedef struct {
    cf_sha256_context prefix[2];
    scalar pool[PQSB_POOL_MAX];
    uint32_t cursor, pool_len, D;
    uint64_t hits;
} prototype;
int pqsb_predicate(const uint8_t z0[32], const uint8_t z1[32], const uint8_t s[32], unsigned D);
int prototype_init(prototype *p, const uint8_t *prefix0, size_t len0,
                   const uint8_t *prefix1, size_t len1,
                   const uint8_t *public_fixture_scalars, unsigned n, unsigned D);
/* Advance at most 64 nonces. Caller may cancel between batches; no I/O or allocation. */
int prototype_step(prototype *p, unsigned budget);
void prototype_clear(prototype *p);
size_t prototype_bytes(void);
uint32_t prototype_cursor(const prototype *p);
uint64_t prototype_hits(const prototype *p);
#endif
