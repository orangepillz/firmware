#ifndef PQSB_ENGINE_H
#define PQSB_ENGINE_H
#include <stdint.h>
#include <stddef.h>
#include "sha2.h"
#define PE_SCRIPT_MAX 10000
#define PE_OUTPUTS_MAX 32768
#define PE_SCALARS_MAX 150
#define PE_ARENA_MAX 65536
#define PE_STEP_MAX 64
#define PE_LOCK_COUNT (UINT64_C(1)<<29)
#define PE_NONCE_COUNT ((UINT64_C(1)<<60)-(UINT64_C(1)<<30))
typedef struct {const uint8_t *p;uint32_t n;} pe_segment;
typedef struct {
 uint8_t mode, h, pins, K, D[9], sizes[4], t[3];
 uint16_t profile, script_len, outputs_len, starts[10], dummy[230], scalar_offsets[4];
 uint8_t script[PE_SCRIPT_MAX],outputs[PE_OUTPUTS_MAX],scalars[PE_SCALARS_MAX][32];
 uint8_t prevout[36],amount[8],hashprev[32],hashoutputs[32],hashseq[32];
 uint64_t nonce,trials,subset_trials[3],rank;
 uint32_t sequence,locktime;
 cf_sha256_context prefix[10],hash;
 pe_segment segments[16];
 uint8_t head[112],middle[44],tail[8],seqbytes[4],varint[9];
 uint8_t digests[10][32],pairs[9][2][32],subset_digest[32];
 uint8_t segment_count,segment_index,phase,prefix_index,prefix_count,gate,order[9],legacy_component;
 uint32_t segment_offset;
 uint16_t digest_mask;
 int8_t candidates[9][88],signs[9];
 uint8_t picks[9],tags[6],depth,next[10],arr_depth,arr_next[7],arr_gates[6],arr_tags[6];
 uint32_t arr_count,cutoff;
 uint8_t subsets[3][5],free_entries[230],comb[5],free_count;
 uint8_t done,failed;
} pe_engine;
int pe_init(pe_engine*,unsigned mode,unsigned profile,const uint8_t*script,size_t script_len,
 const uint16_t*starts,size_t start_count,const uint16_t*dummy,size_t dummy_count,
 const uint8_t*scalars,size_t scalar_count,const uint8_t prevout[36],const uint8_t*outputs,size_t outputs_len,uint64_t amount);
int pe_step(pe_engine*,unsigned units);
void pe_clear(pe_engine*);
size_t pe_bytes(void);
uint64_t pe_choose(unsigned n,unsigned k);
int pe_unrank(uint64_t rank,unsigned n,unsigned k,uint8_t out[5]);
#endif
