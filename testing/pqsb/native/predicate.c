/* Original feasibility implementation, 2026. Not constant time, not production.
 * Implements d = 2(z0-z1) mod n and exact DER-length distance windows.
 * Uses the repository's separately licensed CC0 cifra SHA256 implementation.
 */
#include "predicate.h"
#include <string.h>
static const scalar order = {{0xd0364141,0xbfd25e8c,0xaf48a03b,0xbaaedce6,
                              0xfffffffe,0xffffffff,0xffffffff,0xffffffff}};
static int cmp(const scalar *a, const scalar *b) {
    for (int i=7;i>=0;i--) { if(a->limb[i]>b->limb[i]) return 1; if(a->limb[i]<b->limb[i]) return -1; }
    return 0;
}
static void sub_raw(scalar *out,const scalar *a,const scalar *b) {
    uint64_t borrow=0;
    for(unsigned i=0;i<8;i++) {
        uint64_t rhs=(uint64_t)b->limb[i]+borrow;
        uint32_t x=a->limb[i]; out->limb[i]=(uint32_t)((uint64_t)x-rhs); borrow=(uint64_t)x<rhs;
    }
}
static void add_mod(scalar *out,const scalar *a,const scalar *b) {
    scalar sum; uint64_t carry=0;
    for(unsigned i=0;i<8;i++) { uint64_t x=(uint64_t)a->limb[i]+b->limb[i]+carry; sum.limb[i]=(uint32_t)x; carry=x>>32; }
    if(carry || cmp(&sum,&order)>=0) sub_raw(&sum,&sum,&order);
    *out=sum;
}
static void sub_mod(scalar *out,const scalar *a,const scalar *b) {
    if(cmp(a,b)>=0) sub_raw(out,a,b);
    else { scalar delta; sub_raw(&delta,b,a); sub_raw(out,&order,&delta); }
}
static scalar decode(const uint8_t *bytes) {
    scalar value;
    for(unsigned i=0;i<8;i++) { unsigned j=28-4*i; value.limb[i]=((uint32_t)bytes[j]<<24)|((uint32_t)bytes[j+1]<<16)|((uint32_t)bytes[j+2]<<8)|bytes[j+3]; }
    return value;
}
static scalar reduced(const uint8_t *bytes) {
    scalar value=decode(bytes); if(cmp(&value,&order)>=0) sub_raw(&value,&value,&order); return value;
}
static int valid(const scalar *s) {
    uint32_t nonzero=0; for(unsigned i=0;i<8;i++) nonzero|=s->limb[i];
    return nonzero && cmp(s,&order)<0;
}
static int in_window(const scalar *value,unsigned D) {
    scalar folded, opposite, low={{0}}, high={{0}};
    sub_raw(&opposite,&order,value); folded=cmp(value,&opposite)<=0 ? *value : opposite;
    unsigned lower_bit=8*(D-28)-9, upper_bit=8*(D-28)-1;
    low.limb[lower_bit/32]=1u<<(lower_bit%32);
    for(unsigned i=0;i<upper_bit/32;i++) high.limb[i]=UINT32_MAX;
    high.limb[upper_bit/32]=(1u<<(upper_bit%32))-1u;
    return cmp(&folded,&low)>=0 && cmp(&folded,&high)<=0;
}
static int sign_for_delta(const scalar *d,const scalar *s,unsigned D) {
    scalar candidate;
    add_mod(&candidate,d,s); if(in_window(&candidate,D)) return 1;
    sub_mod(&candidate,d,s); if(in_window(&candidate,D)) return -1;
    return 0;
}
int pqsb_predicate(const uint8_t z0[32],const uint8_t z1[32],const uint8_t secret[32],unsigned D) {
    if(D<30 || D>59) return -2;
    scalar a=reduced(z0),b=reduced(z1),s=decode(secret),d;
    if(!valid(&s)) return -2;
    sub_mod(&d,&a,&b); add_mod(&d,&d,&d);
    return sign_for_delta(&d,&s,D);
}
int prototype_init(prototype *p,const uint8_t *prefix0,size_t len0,const uint8_t *prefix1,size_t len1,
                   const uint8_t *public_fixture_scalars,unsigned n,unsigned D) {
    memset(p,0,sizeof(*p));
    if(n<1 || n>PQSB_POOL_MAX || D<30 || D>59 || len0>10000 || len1>10000) return -1;
    p->pool_len=n; p->D=D;
    for(unsigned i=0;i<n;i++) { p->pool[i]=decode(public_fixture_scalars+32*i); if(!valid(&p->pool[i])) { prototype_clear(p); return -1; } }
    cf_sha256_init(&p->prefix[0]); cf_sha256_update(&p->prefix[0],prefix0,len0);
    cf_sha256_init(&p->prefix[1]); cf_sha256_update(&p->prefix[1],prefix1,len1);
    return 0;
}
static scalar digest(const cf_sha256_context *prefix,const uint8_t suffix[8]) {
    cf_sha256_context work=*prefix; uint8_t bytes[32];
    cf_sha256_update(&work,suffix,8); cf_sha256_digest_final(&work,bytes);
    cf_sha256_init(&work); cf_sha256_update(&work,bytes,32); cf_sha256_digest_final(&work,bytes);
    return reduced(bytes);
}
int prototype_step(prototype *p,unsigned budget) {
    if(budget>PQSB_BATCH_MAX || p->pool_len<1 || p->pool_len>PQSB_POOL_MAX || p->D<30 || p->D>59 || p->cursor>PQSB_NONCE_COUNT) return -1;
    unsigned done=0;
    while(done<budget && p->cursor<PQSB_NONCE_COUNT) {
        uint32_t locktime=500000000u+p->cursor;
        uint8_t tail[8]={(uint8_t)locktime,(uint8_t)(locktime>>8),(uint8_t)(locktime>>16),(uint8_t)(locktime>>24),1,0,0,0};
        scalar a=digest(&p->prefix[0],tail),b=digest(&p->prefix[1],tail),delta;
        sub_mod(&delta,&a,&b); add_mod(&delta,&delta,&delta);
        for(unsigned i=0;i<p->pool_len;i++) p->hits += sign_for_delta(&delta,&p->pool[i],p->D)!=0;
        p->cursor++; done++;
    }
    return (int)done;
}
void prototype_clear(prototype *p) { volatile uint8_t *b=(volatile uint8_t *)p; for(size_t i=0;i<sizeof(*p);i++) b[i]=0; }
size_t prototype_bytes(void) { return sizeof(prototype); }
uint32_t prototype_cursor(const prototype *p) { return p->cursor; }
uint64_t prototype_hits(const prototype *p) { return p->hits; }
