#ifndef PQSB_ARITHMETIC_H
#define PQSB_ARITHMETIC_H
#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t limb[8]; } pe_scalar;
void pe_wipe(void *,size_t);
int pe_valid(const uint8_t s[32]);
int pe_match(const uint8_t z0[32],const uint8_t z1[32],const uint8_t s[32],unsigned D);
int pe_gate(const uint8_t z0[32],const uint8_t z1[32],const uint8_t s[32],int sign,uint8_t a[32],uint8_t b[32],uint8_t u[32]);
#endif
