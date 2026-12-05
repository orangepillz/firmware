/* Independently authored modular arithmetic, based on our feasibility implementation.
 * Fixed-size arithmetic; secret-dependent branches remain a side-channel consideration.
 * Implements d = 2(z0-z1) mod n and exact DER-length distance windows.
 * Uses the repository's separately licensed CC0 cifra SHA256 implementation.
 */
#include "arithmetic.h"
typedef pe_scalar scalar;
#include <string.h>
static const scalar order =  {
    {
        0xd0364141,0xbfd25e8c,0xaf48a03b,0xbaaedce6, 0xfffffffe,0xffffffff,0xffffffff,0xffffffff
    }
};
static int cmp(const scalar *a, const scalar *b)  {
    for (int i=7; i>=0; i--)  {
        if(a->limb[i]>b->limb[i]) return 1;
        if(a->limb[i]<b->limb[i]) return -1;
    }
    return 0;
}
static void sub_raw(scalar *out,const scalar *a,const scalar *b)  {
    uint64_t borrow=0;
    for(unsigned i=0; i<8; i++)  {
        uint64_t rhs=(uint64_t)b->limb[i]+borrow;
        uint32_t x=a->limb[i];
        out->limb[i]=(uint32_t)((uint64_t)x-rhs);
        borrow=(uint64_t)x<rhs;
    }
}
static void add_mod(scalar *out,const scalar *a,const scalar *b)  {
    scalar sum;
    uint64_t carry=0;
    for(unsigned i=0; i<8; i++)  {
        uint64_t x=(uint64_t)a->limb[i]+b->limb[i]+carry;
        sum.limb[i]=(uint32_t)x;
        carry=x>>32;
    }
    if(carry || cmp(&sum,&order)>=0) sub_raw(&sum,&sum,&order);
    *out=sum;
}
static void sub_mod(scalar *out,const scalar *a,const scalar *b)  {
    if(cmp(a,b)>=0) sub_raw(out,a,b);
    else  {
        scalar delta;
        sub_raw(&delta,b,a);
        sub_raw(out,&order,&delta);
    }
}
static scalar decode(const uint8_t *bytes)  {
    scalar value;
    for(unsigned i=0; i<8; i++)  {
        unsigned j=28-4*i;
        value.limb[i]=((uint32_t)bytes[j]<<24)|((uint32_t)bytes[j+1]<<16)|((uint32_t)bytes[j+2]<<8)|bytes[j+3];
    }
    return value;
}
static scalar reduced(const uint8_t *bytes)  {
    scalar value=decode(bytes);
    if(cmp(&value,&order)>=0) sub_raw(&value,&value,&order);
    return value;
}
static int valid(const scalar *s)  {
    uint32_t nonzero=0;
    for(unsigned i=0; i<8; i++) nonzero|=s->limb[i];
    return nonzero && cmp(s,&order)<0;
}
static int in_window(const scalar *value,unsigned D)  {
    scalar folded, opposite, low= {
        {
            0
        }
    }, high= {
        {
            0
        }
    };
    sub_raw(&opposite,&order,value);
    folded=cmp(value,&opposite)<=0 ? *value : opposite;
    unsigned lower_bit=8*(D-28)-9, upper_bit=8*(D-28)-1;
    low.limb[lower_bit/32]=1u<<(lower_bit%32);
    for(unsigned i=0; i<upper_bit/32; i++) high.limb[i]=UINT32_MAX;
    high.limb[upper_bit/32]=(1u<<(upper_bit%32))-1u;
    return cmp(&folded,&low)>=0 && cmp(&folded,&high)<=0;
}
static const scalar rinv= {
    {
        0x81399a44,0xbd1b5429,0x6febfc7,0xb75ca84a,0x1a86c367,0xec875d3d,0x83366f8d,0x8eb3eaf1
    }
};
void pe_wipe(void *ptr,size_t n)  {
    volatile uint8_t *p=ptr;
    while(n--) *p++=0;
}
static void encode(uint8_t out[32],const scalar *x)  {
    for(unsigned i=0; i<8; i++)  {
        unsigned j=28-4*i;
        uint32_t w=x->limb[i];
        out[j]=w>>24;
        out[j+1]=w>>16;
        out[j+2]=w>>8;
        out[j+3]=w;
    }
}
static void half(scalar *out,const scalar *in)  {
    scalar x=*in;
    uint64_t carry=0;
    if(x.limb[0]&1)  {
        for(unsigned i=0; i<8; i++)  {
            uint64_t w=(uint64_t)x.limb[i]+order.limb[i]+carry;
            x.limb[i]=(uint32_t)w;
            carry=w>>32;
        }
    }
    for(int i=7; i>=0; i--)  {
        uint32_t bit=x.limb[i]&1;
        out->limb[i]=(x.limb[i]>>1)|((uint32_t)carry<<31);
        carry=bit;
    }
    pe_wipe(&x,sizeof(x));
}
static int nonzero(const scalar *x)  {
    uint32_t v=0;
    for(unsigned i=0; i<8; i++)v|=x->limb[i];
    return v!=0;
}
static void negate(scalar *out,const scalar *x)  {
    if(nonzero(x))sub_raw(out,&order,x);
    else memset(out,0,sizeof(*out));
}
static void multiply(scalar *out,const scalar *a,const scalar *b)  {
    scalar sum= {
        {
            0
        }
    },base=*a;
    for(unsigned bit=0; bit<256; bit++) {
        if((b->limb[bit/32]>>(bit%32))&1)add_mod(&sum,&sum,&base);
        add_mod(&base,&base,&base);
    }
    *out=sum;
    pe_wipe(&sum,sizeof(sum));
    pe_wipe(&base,sizeof(base));
}
int pe_valid(const uint8_t secret[32])  {
    scalar s=decode(secret);
    int ok=valid(&s);
    pe_wipe(&s,sizeof(s));
    return ok;
}
/* Zero EC secret exclusions are part of candidate acceptance, not a later retry. */
static int keys_nonzero(const scalar *s,const scalar *z0,const scalar *z1,int sign)  {
    scalar c,minus;
    half(&c,s);
    if(sign<0)negate(&c,&c);
    negate(&minus,&c);
    int ok=cmp(&c,z1)!=0 && cmp(&minus,z0)!=0;
    pe_wipe(&c,sizeof(c));
    pe_wipe(&minus,sizeof(minus));
    return ok;
}
int pe_match(const uint8_t z0[32],const uint8_t z1[32],const uint8_t secret[32],unsigned D)  {
    if(D<30||D>59)return -2;
    scalar a=reduced(z0),b=reduced(z1),s=decode(secret),delta,t;
    int sign=0;
    if(!valid(&s)) {
        pe_wipe(&a,sizeof(a));
        pe_wipe(&b,sizeof(b));
        pe_wipe(&s,sizeof(s));
        return -2;
    }
    sub_mod(&delta,&a,&b);
    add_mod(&delta,&delta,&delta);
    add_mod(&t,&delta,&s);
    if(in_window(&t,D)&&keys_nonzero(&s,&a,&b,1))sign=1;
    if(!sign) {
        sub_mod(&t,&delta,&s);
        if(in_window(&t,D)&&keys_nonzero(&s,&a,&b,-1))sign=-1;
    }
    pe_wipe(&a,sizeof(a));
    pe_wipe(&b,sizeof(b));
    pe_wipe(&s,sizeof(s));
    pe_wipe(&delta,sizeof(delta));
    pe_wipe(&t,sizeof(t));
    return sign;
}
int pe_gate(const uint8_t z0[32],const uint8_t z1[32],const uint8_t secret[32],int sign,uint8_t ao[32],uint8_t bo[32],
uint8_t uo[32])  {
    scalar z=reduced(z0),w=reduced(z1),s=decode(secret),c,a,b,delta,t,opposite;
    if(!valid(&s)||(sign!=1&&sign!=-1)) {
        pe_wipe(&z,sizeof(z));
        pe_wipe(&w,sizeof(w));
        pe_wipe(&s,sizeof(s));
        return -1;
    }
    half(&c,&s);
    if(sign<0)negate(&c,&c);
    sub_mod(&a,&c,&w);
    negate(&b,&c);
    sub_mod(&b,&b,&z);
    int okay=nonzero(&a)&&nonzero(&b);
    if(okay) {
        multiply(&a,&a,&rinv);
        multiply(&b,&b,&rinv);
        sub_mod(&delta,&z,&w);
        add_mod(&delta,&delta,&delta);
        if(sign>0)add_mod(&t,&delta,&s);
        else sub_mod(&t,&delta,&s);
        negate(&opposite,&t);
        if(cmp(&opposite,&t)<0)t=opposite;
        encode(ao,&a);
        encode(bo,&b);
        encode(uo,&t);
    }
    pe_wipe(&z,sizeof(z));
    pe_wipe(&w,sizeof(w));
    pe_wipe(&s,sizeof(s));
    pe_wipe(&c,sizeof(c));
    pe_wipe(&a,sizeof(a));
    pe_wipe(&b,sizeof(b));
    pe_wipe(&delta,sizeof(delta));
    pe_wipe(&t,sizeof(t));
    pe_wipe(&opposite,sizeof(opposite));
    return okay?0:-1;
}
