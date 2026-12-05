/* Test-only inspection/seek API, never linked into firmware. Public fixtures only. */
#include "engine.c"
#include <stdlib.h>
#include <string.h>
uint64_t test_nonce(pe_engine *e){return e->nonce;}
unsigned test_phase(pe_engine *e){return e->phase;}
unsigned test_component(pe_engine *e){return e->legacy_component;}
uint64_t test_rank(pe_engine *e){return e->rank;}
void test_claim(pe_engine *e,uint32_t *nonce,uint8_t *picks,int8_t *signs,uint8_t *subsets,uint8_t *digests){nonce[0]=e->locktime;nonce[1]=e->sequence;memcpy(picks,e->picks,e->h);memcpy(signs,e->signs,e->h);memcpy(subsets,e->subsets,15);memcpy(digests,e->pairs,e->h*64);}
/* After prefixes are built, seek within current sequence for oracle diagnostics. */
int test_seek_locktime(pe_engine *e,uint32_t offset){if(e->phase!=2||offset>=(1u<<29))return -1;e->nonce=offset;e->locktime=500000000u+offset;for(unsigned i=0;i<4;i++)e->tail[i]=e->locktime>>(8*i);e->digest_mask=0;e->gate=0;return 0;}
/* Drive many bounded quanta per host FFI call; core itself remains bounded. */
int test_run(pe_engine *e,unsigned calls){int result=0;while(calls--&&!result)result=pe_step(e,64);return result;}
void test_prefix_digest(pe_engine *e,unsigned i,uint8_t out[32]){cf_sha256_context c=e->prefix[i];cf_sha256_update(&c,e->tail,8);cf_sha256_digest_final(&c,out);cf_sha256_init(&c);cf_sha256_update(&c,out,32);cf_sha256_digest_final(&c,out);}

int test_assignment(unsigned n,unsigned h,unsigned k,const int8_t *matrix,uint8_t *out){
 pe_engine *e=calloc(1,sizeof(*e));if(!e)return -1;
 e->sizes[0]=n;e->h=h;e->pins=k;e->cutoff=1;for(unsigned i=2;i<=h-k;i++)e->cutoff*=i;
 for(unsigned i=0;i<h;i++)memcpy(e->candidates[i],matrix+i*n,n);
 e->phase=ASSIGN;
 for(unsigned j=0;j<1000000&&!e->done&&!e->nonce;j++)pe_step(e,1);
 int result=e->done?1:(e->nonce?0:-1);memcpy(out,e->picks,h);pe_clear(e);free(e);return result;
}
int test_subset_digest(pe_engine *e,unsigned component,const uint8_t selected[5],uint8_t out[32]){
 if(!e->mode||component<1||component>3)return -1;
 uint16_t deletes[5];unsigned n=e->t[component-1];
 for(unsigned i=0;i<n;i++){if(selected[i]>=e->K)return -1;deletes[i]=e->dummy[selected[i]];}
 for(unsigned i=1;i<n;i++){uint16_t v=deletes[i];unsigned j=i;while(j&&deletes[j-1]>v){deletes[j]=deletes[j-1];j--;}deletes[j]=v;}
 message(e,e->starts[component*2],deletes,n,1);while(!hash_step(e,1,out)){}return 0;
}
int test_seek_nonce(pe_engine *e,uint64_t nonce){if(nonce>=PE_NONCE_COUNT)return -1;e->nonce=nonce;set_nonce(e);prefixes(e);return 0;}
