/* Independently authored bounded PQSB CPU engine. No upstream solver source.
 * The operation owns every byte it hashes; no host work/result interface exists.
 */
#include "engine.h"
#include "arithmetic.h"
#include <string.h>
_Static_assert(sizeof(pe_engine)<=PE_ARENA_MAX,"PQSB arena exceeds bound");
enum  {
    PREFIX=1, NONCE, ASSIGN, ARRANGE, SUBSET_HASH, SUBSET_SCAN
};
static void le32(uint8_t *p,uint32_t x) {
    for(unsigned i=0; i<4; i++)p[i]=(uint8_t)(x>>(8*i));
}
static void le64(uint8_t *p,uint64_t x) {
    for(unsigned i=0; i<8; i++)p[i]=(uint8_t)(x>>(8*i));
}
static unsigned compact(uint8_t *p,uint32_t n) {
    if(n<253) {
        p[0]=n;
        return 1;
    }
    p[0]=253;
    p[1]=n;
    p[2]=n>>8;
    return 3;
}
static void sha256d(const uint8_t *p,size_t n,uint8_t out[32]) {
    cf_sha256_context c;
    cf_sha256_init(&c);
    cf_sha256_update(&c,p,n);
    cf_sha256_digest_final(&c,out);
    cf_sha256_init(&c);
    cf_sha256_update(&c,out,32);
    cf_sha256_digest_final(&c,out);
    pe_wipe(&c,sizeof(c));
}
static int readcompact(const uint8_t *p,size_t n,size_t *at,uint32_t *value) {
    if(*at>=n)return -1;
    unsigned x=p[(*at)++];
    if(x<253) {
        *value=x;
        return 0;
    }
    if(x!=253||*at+2>n)return -1;
    *value=p[*at]|((unsigned)p[*at+1]<<8);
    *at+=2;
    return *value<253?-1:0;
}
static int outputs_ok(const uint8_t *p,size_t n,size_t *count_bytes) {
    size_t at=0;
    uint32_t count,len;
    if(readcompact(p,n,&at,&count)||count<1||count>2)return 0;
    *count_bytes=at;
    for(unsigned i=0; i<count; i++) {
        if(at+8>n)return 0;
        at+=8;
        if(readcompact(p,n,&at,&len)||len>10000||at+len>n)return 0;
        at+=len;
    }
    return at==n;
}
/* Boundary walk: a separator-valued data byte is never a separator opcode. */
static int boundary(const uint8_t *script,unsigned n,unsigned target,int stripped) {
    unsigned at=0;
    int found=target==0||target==n;
    while(at<n) {
        unsigned begin=at,op=script[at++],len=0;
        if(op<=75)len=op;
        else if(op==76) {
            if(at>=n)return 0;
            len=script[at++];
        }
        else if(op==77) {
            if(at+2>n)return 0;
            len=script[at]|((unsigned)script[at+1]<<8);
            at+=2;
        }
        else if(op==78)return 0;
        else if(stripped&&op==171)return 0;
        if(at+len>n)return 0;
        at+=len;
        if(begin==target)found=1;
    }
    return found;
}
static int profile(pe_engine *e,unsigned mode,unsigned p) {
    e->mode=mode;
    e->profile=p;
    if(mode==0) {
        e->h=(p==87||p==95)?8:9;
        e->pins=e->h==8?6:4;
        e->sizes[0]=e->h==8?88:79;
        e->cutoff=e->h==8?2:120;
        for(unsigned i=0; i<e->h; i++)e->D[i]=59;
        switch(p) {
            case 64:e->D[0]=58;
            break;
            case 72:e->D[0]=57;
            break;
            case 80:e->D[0]=56;
            break;
            case 87:case 88:e->D[0]=55;
            break;
            case 95:e->D[0]=55;
            e->D[1]=58;
            break;
            default:return -1;
        }
        e->prefix_count=e->h+1;
    }
    else if(mode==1) {
        e->h=4;
        e->prefix_count=5;
        for(unsigned i=0; i<4; i++)e->D[i]=57;
        uint8_t sizes[]= {
            30,37,40,43
        };
        memcpy(e->sizes,sizes,4);
        e->K=206;
        e->t[0]=e->t[1]=e->t[2]=4;
        switch(p) {
            case 92:break;
            case 100:e->D[0]=56;
            break;
            case 108:e->D[0]=e->D[1]=56;
            break;
            case 116:e->D[0]=e->D[1]=e->D[2]=56;
            break;
            case 124:memset(e->D,56,4);
            break;
            case 132: {
                uint8_t ns[]= {
                    48,26,26,27
                };
                memcpy(e->sizes,ns,4);
                memset(e->D,56,4);
                e->D[0]=55;
                e->K=222;
                break;
            }
            case 140: {
                uint8_t ns[]= {
                    28,29,30,28
                };
                memcpy(e->sizes,ns,4);
                e->D[0]=e->D[1]=56;
                e->D[2]=e->D[3]=55;
                e->t[0]=3;
                e->t[1]=4;
                e->t[2]=5;
                e->K=230;
                break;
            }
            default:return -1;
        }
    }
    else return -1;
    return 0;
}
static void segment(pe_engine *e,const uint8_t *p,uint32_t n) {
    if(n) {
        e->segments[e->segment_count].p=p;
        e->segments[e->segment_count++].n=n;
    }
}
static unsigned prefix_start(const pe_engine *e,unsigned idx) {
    return !e->mode?e->starts[idx]:(idx<2?e->starts[idx]:e->starts[2*(idx-1)+1]);
}
/* Create a streaming preimage. All segment pointers refer to owned arena data. */
static void message(pe_engine *e,unsigned start,const uint16_t *deletions,unsigned count,int full) {
    e->segment_count=e->segment_index=0;
    e->segment_offset=0;
    cf_sha256_init(&e->hash);
    unsigned len=e->script_len-start-count*10;
    unsigned vn=compact(e->varint,len);
    if(!e->mode) {
        le32(e->head,2);
        memcpy(e->head+4,e->hashprev,32);
        memcpy(e->head+36,e->hashseq,32);
        memcpy(e->head+68,e->prevout,36);
        segment(e,e->head,104);
    }
    else {
        le32(e->head,2);
        e->head[4]=1;
        memcpy(e->head+5,e->prevout,36);
        segment(e,e->head,41);
    }
    segment(e,e->varint,vn);
    unsigned at=start;
    for(unsigned i=0; i<count; i++) {
        segment(e,e->script+at,deletions[i]-at);
        at=deletions[i]+10;
    }
    segment(e,e->script+at,e->script_len-at);
    if(!e->mode) {
        memcpy(e->middle,e->amount,8);
        memcpy(e->middle+8,e->seqbytes,4);
        memcpy(e->middle+12,e->hashoutputs,32);
        segment(e,e->middle,44);
    }
    else {
        segment(e,e->seqbytes,4);
        segment(e,e->outputs,e->outputs_len);
    }
    if(full)segment(e,e->tail,8);
}
/* One work quantum hashes at most 64 message bytes. Final doublehash <=3 blocks. */
static int hash_step(pe_engine *e,int full,uint8_t out[32]) {
    unsigned left=64;
    while(left&&e->segment_index<e->segment_count) {
        pe_segment *s=&e->segments[e->segment_index];
        unsigned take=s->n-e->segment_offset;
        if(take>left)take=left;
        cf_sha256_update(&e->hash,s->p+e->segment_offset,take);
        left-=take;
        e->segment_offset+=take;
        if(e->segment_offset==s->n) {
            e->segment_index++;
            e->segment_offset=0;
        }
    }
    if(e->segment_index<e->segment_count)return 0;
    if(full) {
        cf_sha256_digest_final(&e->hash,out);
        cf_sha256_init(&e->hash);
        cf_sha256_update(&e->hash,out,32);
        cf_sha256_digest_final(&e->hash,out);
    }
    return 1;
}
static void suffix_digest(pe_engine *e,unsigned idx) {
    cf_sha256_context c=e->prefix[idx];
    cf_sha256_update(&c,e->tail,8);
    cf_sha256_digest_final(&c,e->digests[idx]);
    cf_sha256_init(&c);
    cf_sha256_update(&c,e->digests[idx],32);
    cf_sha256_digest_final(&c,e->digests[idx]);
    e->digest_mask|=1u<<idx;
    pe_wipe(&c,sizeof(c));
}
static void set_nonce(pe_engine *e) {
    e->sequence=0x80000000u+(uint32_t)(e->nonce>>29);
    e->locktime=500000000u+(uint32_t)(e->nonce&(PE_LOCK_COUNT-1));
    le32(e->seqbytes,e->sequence);
    le32(e->tail,e->locktime);
    le32(e->tail+4,1);
    e->digest_mask=0;
    e->gate=0;
}
static void prefixes(pe_engine *e) {
    sha256d(e->seqbytes,4,e->hashseq);
    e->prefix_index=0;
    e->phase=PREFIX;
    message(e,prefix_start(e,0),NULL,0,0);
}
static void next_nonce(pe_engine *e) {
    uint32_t old=e->sequence;
    e->nonce++;
    if(e->nonce>=PE_NONCE_COUNT) {
        e->failed=2;
        return;
    }
    set_nonce(e);
    if(e->sequence!=old)prefixes(e);
    else e->phase=NONCE;
}
uint64_t pe_choose(unsigned n,unsigned k) {
    if(k>n)return 0;
    if(k>n-k)k=n-k;
    if(k>5)return 0;
    uint64_t c=1;
    for(unsigned i=1; i<=k; i++)c=c*(n-k+i)/i;
    return c;
}
int pe_unrank(uint64_t rank,unsigned n,unsigned k,uint8_t out[5]) {
    if(n>230||k>5||rank>=pe_choose(n,k))return -1;
    unsigned next=0;
    for(unsigned i=0; i<k; i++) {
        for(; ; next++) {
            uint64_t block=pe_choose(n-next-1,k-i-1);
            if(rank<block) {
                out[i]=next++;
                break;
            }
            rank-=block;
        }
    }
    return 0;
}
static int combination_next(pe_engine *e) {
    unsigned t=e->t[e->legacy_component-1];
    for(int i=(int)t-1; i>=0; i--) {
        if(e->comb[i]<e->free_count-t+(unsigned)i) {
            e->comb[i]++;
            for(unsigned j=i+1; j<t; j++)e->comb[j]=e->comb[j-1]+1;
            e->rank++;
            return 1;
        }
    }
    return 0;
}
static void subset_message(pe_engine *e) {
    unsigned comp=e->legacy_component,t=e->t[comp-1];
    uint16_t del[5];
    for(unsigned i=0; i<t; i++)del[i]=e->dummy[e->free_entries[e->comb[i]]];
/* free list follows script order, not entry number. */
    message(e,e->starts[comp*2],del,t,1);
    e->phase=SUBSET_HASH;
}
static void subset_begin(pe_engine *e) {
    unsigned c=e->legacy_component;
    e->free_count=0;
    for(unsigned entry=0; entry<e->K; entry++) {
        int used=0;
        for(unsigned j=0; j+1<c; j++)for(unsigned k=0; k<e->t[j]; k++)used|=e->subsets[j][k]==entry;
        if(!used)e->free_entries[e->free_count++]=entry;
    }
/* stable order by physical deletion position */
    for(unsigned i=1; i<e->free_count; i++) {
        uint8_t v=e->free_entries[i];
        unsigned j=i;
        while(j&&e->dummy[e->free_entries[j-1]]>e->dummy[v]) {
            e->free_entries[j]=e->free_entries[j-1];
            j--;
        }
        e->free_entries[j]=v;
    }
    for(unsigned i=0; i<e->t[c-1]; i++)e->comb[i]=i;
    e->rank=0;
    unsigned d=c+1;
    if(!(e->digest_mask&(1u<<d)))suffix_digest(e,d);
    memcpy(e->pairs[c][0],e->digests[d],32);
    subset_message(e);
}
static int removed(const pe_engine *e,unsigned value,unsigned depth) {
    for(unsigned i=0; i<depth; i++)if(e->picks[i]==value||(i<e->pins&&e->tags[i]==value))return 1;
    return 0;
}
static int pin_tag(const pe_engine *e,unsigned g,unsigned depth) {
    unsigned skip=depth;
    for(unsigned x=g+1; x<e->sizes[0]; x++) {
        if(removed(e,x,depth))continue;
        if(skip) {
            skip--;
            continue;
        }
        return (int)x;
    }
    return -1;
}
static void assign_step(pe_engine *e) {
    unsigned depth=e->depth,n=e->sizes[0];
    if(e->next[depth]>=n) {
        e->next[depth]=0;
        if(!depth) {
            next_nonce(e);
            return;
        }
        e->depth--;
        return;
    }
    unsigned g=e->next[depth]++;
    int sign=e->candidates[depth][g];
    if(!sign||removed(e,g,depth))return;
    int tag=-1;
    if(depth<e->pins) {
        tag=pin_tag(e,g,depth);
        if(tag<0)return;
    }
    e->picks[depth]=g;
    e->signs[depth]=sign;
    if(depth<e->pins)e->tags[depth]=tag;
    e->depth++;
    e->next[e->depth]=0;
    if(e->depth==e->h) {
        e->arr_depth=0;
        e->arr_count=0;
        memset(e->arr_next,0,sizeof(e->arr_next));
        e->phase=ARRANGE;
    }
}
static int arr_removed(const pe_engine *e,unsigned value,unsigned depth) {
    for(unsigned i=0; i<depth; i++)if(e->picks[e->arr_gates[i]]==value||e->tags[e->arr_tags[i]]==value)return 1;
    return 0;
}
static void reject_assignment(pe_engine *e) {
    e->depth=e->h-1;
    e->phase=ASSIGN;
}
static void arrange_step(pe_engine *e) {
    unsigned d=e->arr_depth;
    if(e->arr_next[d]>=e->h) {
        e->arr_next[d]=0;
        if(!d) {
            if(e->arr_count<=e->cutoff)e->done=1;
            else reject_assignment(e);
            return;
        }
        e->arr_depth--;
        return;
    }
    unsigned gi=e->arr_next[d]++;
    for(unsigned j=0; j<d; j++)if(e->arr_gates[j]==gi)return;
    unsigned g=e->picks[gi],skip=d,at=g+1;
    for(; at<e->sizes[0]; at++) {
        if(arr_removed(e,at,d))continue;
        if(skip) {
            skip--;
            continue;
        }
        break;
    }
    if(at>=e->sizes[0])return;
    int ti=-1;
    for(unsigned j=0; j<e->pins; j++)if(e->tags[j]==at)ti=j;
    if(ti<0)return;
    for(unsigned j=0; j<d; j++)if(e->arr_tags[j]==ti)return;
    e->arr_gates[d]=gi;
    e->arr_tags[d]=ti;
    if(d+1==e->pins) {
        e->arr_count+=e->cutoff;
        if(e->arr_count>e->cutoff)reject_assignment(e);
    }
    else {
        e->arr_depth++;
        e->arr_next[d+1]=0;
    }
}
static void nonce_step(pe_engine *e) {
    unsigned gate=e->mode?0:e->order[e->gate];
    unsigned z0=e->mode?1:gate+1,z1=e->mode?0:gate;
    if(!(e->digest_mask&(1u<<z0))) {
        suffix_digest(e,z0);
        return;
    }
    if(!(e->digest_mask&(1u<<z1))) {
        suffix_digest(e,z1);
        return;
    }
    memcpy(e->pairs[gate][0],e->digests[z0],32);
    memcpy(e->pairs[gate][1],e->digests[z1],32);
    int any=0;
    for(unsigned j=0; j<e->sizes[0]; j++) {
        int sign=pe_match(e->digests[z0],e->digests[z1],e->scalars[j],e->D[gate]);
        if(e->mode&&sign) {
            e->picks[0]=j;
            e->signs[0]=sign;
            any=1;
            break;
        }
        if(!e->mode)e->candidates[gate][j]=sign;
        any|=sign!=0;
    }
    if(!any) {
        e->trials++;
        next_nonce(e);
        return;
    }
    if(e->mode) {
        e->legacy_component=1;
        subset_begin(e);
    }
    else if(++e->gate==e->h) {
        e->depth=0;
        memset(e->next,0,sizeof(e->next));
        e->phase=ASSIGN;
    }
}
static void subset_scan(pe_engine *e) {
    unsigned c=e->legacy_component;
    e->subset_trials[c-1]++;
    for(unsigned j=0; j<e->sizes[c]; j++) {
        int sign=pe_match(e->pairs[c][0],e->subset_digest,e->scalars[e->scalar_offsets[c]+j],e->D[c]);
        if(sign) {
            e->picks[c]=j;
            e->signs[c]=sign;
            memcpy(e->pairs[c][1],e->subset_digest,32);
            for(unsigned k=0; k<e->t[c-1]; k++)e->subsets[c-1][k]=e->free_entries[e->comb[k]];
            if(c==3)e->done=1;
            else {
                e->legacy_component++;
                subset_begin(e);
            }
            return;
        }
    }
    if(combination_next(e))subset_message(e);
    else {
        e->trials++;
        next_nonce(e);
    }
}
int pe_init(pe_engine *e,unsigned mode,unsigned p,const uint8_t*script,size_t sl,const uint16_t*starts,size_t ns,
const uint16_t*dummy,size_t nd,const uint8_t*scalars,size_t np,const uint8_t prevout[36],const uint8_t*outputs,
size_t ol,uint64_t amount) {
    memset(e,0,sizeof(*e));
    size_t countbytes=0;
    if(profile(e,mode,p)||sl<1||sl>PE_SCRIPT_MAX||ol>PE_OUTPUTS_MAX||!outputs_ok(outputs,ol,&countbytes)||ns!=(mode?8:(size_t)e->h+1)||nd!=(mode?e->K:0))goto bad;
    unsigned count=0;
    for(unsigned i=0; i<(mode?4u:1u); i++) {
        e->scalar_offsets[i]=count;
        count+=e->sizes[i];
    }
    if(np!=count)goto bad;
    for(unsigned i=0; i<count; i++)if(!pe_valid(scalars+32*i))goto bad;
    for(unsigned i=0; i<ns; i++) {
        if(starts[i]>=sl||!boundary(script,sl,starts[i],mode))goto bad;
        e->starts[i]=starts[i];
    }
    if(starts[0]!=0)goto bad;
    if(mode) {
        for(unsigned i=1; i<4; i++)if(starts[2*i]!=starts[1]||starts[2*i+1]<=starts[2*i])goto bad;
        for(unsigned i=0; i<nd; i++) {
            unsigned at=dummy[i];
            if(at<starts[1]||at+10>sl||!boundary(script,sl,at,1)||script[at]!=9||script[at+1]!=0x30||script[at+2]!=6||script[at+3]!=2||script[at+4]!=1||script[at+5]==0||script[at+5]>=128||script[at+6]!=2||script[at+7]!=1||script[at+8]==0||script[at+8]>=128||script[at+9]!=1)goto bad;
            for(unsigned j=0; j<i; j++)if((dummy[j]>at?dummy[j]-at:at-dummy[j])<10)goto bad;
            e->dummy[i]=at;
        }
    }
    else for(unsigned i=1; i<ns; i++)if(starts[i]<=starts[i-1]||script[starts[i]-1]!=171)goto bad;
    e->script_len=sl;
    e->outputs_len=ol;
    memcpy(e->script,script,sl);
    memcpy(e->outputs,outputs,ol);
    memcpy(e->scalars,scalars,count*32);
    memcpy(e->prevout,prevout,36);
    le64(e->amount,amount);
    sha256d(prevout,36,e->hashprev);
    sha256d(outputs+countbytes,ol-countbytes,e->hashoutputs);
    for(unsigned i=0; i<e->h; i++)e->order[i]=i;
    for(unsigned i=1; i<e->h; i++) {
        uint8_t v=e->order[i];
        unsigned j=i;
        while(j&&e->D[e->order[j-1]]>e->D[v]) {
            e->order[j]=e->order[j-1];
            j--;
        }
        e->order[j]=v;
    }
    set_nonce(e);
    prefixes(e);
    return 0;
    bad:pe_clear(e);
    return -1;
}
int pe_step(pe_engine *e,unsigned units) {
    if(!units||units>PE_STEP_MAX||!e->phase)return -1;
    for(unsigned i=0; i<units&&!e->done&&!e->failed; i++) {
        switch(e->phase) {
            case PREFIX:if(hash_step(e,0,NULL)) {
                e->prefix[e->prefix_index]=e->hash;
                if(++e->prefix_index==e->prefix_count)e->phase=NONCE;
                else message(e,prefix_start(e,e->prefix_index),NULL,0,0);
            }
            break;
            case NONCE:nonce_step(e);
            break;
            case ASSIGN:assign_step(e);
            break;
            case ARRANGE:arrange_step(e);
            break;
            case SUBSET_HASH:if(hash_step(e,1,e->subset_digest))e->phase=SUBSET_SCAN;
            break;
            case SUBSET_SCAN:subset_scan(e);
            break;
            default:e->failed=1;
            break;
        }
    }
    return e->failed?-(int)e->failed:(e->done?1:0);
}
void pe_clear(pe_engine *e) {
    pe_wipe(e,sizeof(*e));
}
size_t pe_bytes(void) {
    return sizeof(pe_engine);
}
