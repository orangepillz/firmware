/* Device-only CPU operation. Core owns all input bytes and explicitly scrubs. */
#include "py/runtime.h"
#include "py/objlist.h"
#include "py/objstr.h"
#include "py/objint.h"
#include "py/objtuple.h"
#include "py/nlr.h"
#include "sec_shared.h"
#include "engine.h"
#include "arithmetic.h"
#include "sha1.h"
#include <string.h>
typedef struct  {
    mp_obj_base_t base;
    uint8_t initialized,closed;
    pe_engine engine;
}
operation;
static const mp_obj_type_t operation_type;
static void fail(void) {
    mp_raise_ValueError(MP_ERROR_TEXT("invalid PQSB operation"));
}
static mp_obj_t field(mp_obj_t obj,qstr name) {
    return mp_obj_dict_get(obj,MP_OBJ_NEW_QSTR(name));
}
static mp_buffer_info_t buffer(mp_obj_t obj,size_t exact) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(obj,&b,MP_BUFFER_READ);
    if(exact&&b.len!=exact)fail();
    return b;
}
static void put(mp_obj_t d,qstr key,mp_obj_t value) {
    mp_obj_dict_store(d,MP_OBJ_NEW_QSTR(key),value);
}
static void array(mp_obj_t obj,size_t *n,mp_obj_t **items) {
    mp_obj_get_array(obj,n,items);
}
static mp_obj_t clear(mp_obj_t self) {
    operation *o=MP_OBJ_TO_PTR(self);
    pe_clear(&o->engine);
    o->closed=1;
    o->initialized=0;
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(clear_obj,clear);
static mp_obj_t operation_begin(mp_obj_t self,mp_obj_t params) {
    operation *o=MP_OBJ_TO_PTR(self);
    if(o->closed||o->initialized) {
        clear(self);
        fail();
    }
    o->closed=1;
    uint8_t *flat=m_new(uint8_t,PE_SCALARS_MAX*32);
    nlr_buf_t guard;
    if(nlr_push(&guard)==0) {
        const char *construction=mp_obj_str_get_str(field(params,MP_QSTR_construction));
        unsigned mode;
        if(!strcmp(construction,"segwit-pins"))mode=0;
        else if(!strcmp(construction,"legacy"))mode=1;
        else {
            fail();
            mode=0;
        }
        mp_int_t p=mp_obj_get_int(field(params,MP_QSTR_profile));
        if(p<0||p>65535)fail();
        mp_buffer_info_t script=buffer(field(params,MP_QSTR_script),0),outputs=buffer(field(params,MP_QSTR_outputs),0),
        prevout=buffer(field(params,MP_QSTR_prevout),36);
        size_t n;
        mp_obj_t *items;
        uint16_t starts[10],dummy[230];
        unsigned ns=0;
        array(field(params,MP_QSTR_starts),&n,&items);
        if(mode) {
            if(n!=4)fail();
            for(unsigned i=0; i<4; i++) {
                size_t z;
                mp_obj_t *pair;
                array(items[i],&z,&pair);
                if(z!=2)fail();
                for(unsigned j=0; j<2; j++) {
                    mp_int_t v=mp_obj_get_int(pair[j]);
                    if(v<0||v>10000)fail();
                    starts[ns++]=v;
                }
            }
        }
        else {
            if(n>10)fail();
            for(unsigned i=0; i<n; i++) {
                mp_int_t v=mp_obj_get_int(items[i]);
                if(v<0||v>10000)fail();
                starts[ns++]=v;
            }
        }
        unsigned nd=0;
        if(mode) {
            array(field(params,MP_QSTR_dummy_offsets),&n,&items);
            if(n>230)fail();
            nd=n;
            for(unsigned i=0; i<n; i++) {
                mp_int_t v=mp_obj_get_int(items[i]);
                if(v<0||v>10000)fail();
                dummy[i]=v;
            }
        }
        array(field(params,MP_QSTR_scalars),&n,&items);
        if(n!=(mode?4u:1u))fail();
        unsigned count=0,row_counts[4]= {
            0
        };
        for(unsigned i=0; i<n; i++) {
            size_t nr;
            mp_obj_t *row;
            array(items[i],&nr,&row);
            row_counts[i]=nr;
            if(count+nr>PE_SCALARS_MAX)fail();
            for(unsigned j=0; j<nr; j++) {
                mp_buffer_info_t s=buffer(row[j],32);
                memcpy(flat+32*count++,s.buf,32);
            }
        }
        mp_obj_t amount_obj=field(params,MP_QSTR_amount);
        if(!mp_obj_is_int(amount_obj)||mp_obj_int_sign(amount_obj)<0||mp_obj_is_true(mp_binary_op(MP_BINARY_OP_MORE,amount_obj,
        mp_obj_new_int_from_ull(UINT64_C(2100000000000000)))))fail();
        uint64_t amount;
        if(mp_obj_is_small_int(amount_obj))amount=(uint64_t)MP_OBJ_SMALL_INT_VALUE(amount_obj);
        else {
            uint8_t ab[8];
            mp_obj_int_to_bytes_impl(amount_obj,false,8,ab);
            amount=0;
            for(unsigned ai=0; ai<8; ai++)amount|=(uint64_t)ab[ai]<<(8*ai);
        }
        if(pe_init(&o->engine,mode,p,script.buf,script.len,starts,ns,dummy,nd,flat,count,prevout.buf,outputs.buf,outputs.len,
        (uint64_t)amount))fail();
        for(unsigned ri=0; ri<(mode?4u:1u); ri++)if(row_counts[ri]!=o->engine.sizes[ri])fail();
        pe_wipe(flat,PE_SCALARS_MAX*32);
        m_del(uint8_t,flat,PE_SCALARS_MAX*32);
        o->initialized=1;
        o->closed=0;
        nlr_pop();
        return MP_OBJ_FROM_PTR(o);
    }
    pe_wipe(flat,PE_SCALARS_MAX*32);
    m_del(uint8_t,flat,PE_SCALARS_MAX*32);
    clear(MP_OBJ_FROM_PTR(o));
    nlr_jump(guard.ret_val);
}
static MP_DEFINE_CONST_FUN_OBJ_2(operation_begin_obj,operation_begin);
static mp_obj_t reserve(void) {
    operation *o=m_new_obj_with_finaliser(operation);
    o->base.type=&operation_type;
    o->closed=o->initialized=0;
    memset(&o->engine,0,sizeof(o->engine));
    return MP_OBJ_FROM_PTR(o);
}
static MP_DEFINE_CONST_FUN_OBJ_0(reserve_obj,reserve);
static mp_obj_t begin(mp_obj_t params) {
    mp_obj_t self=reserve();
    return operation_begin(self,params);
}
static MP_DEFINE_CONST_FUN_OBJ_1(begin_obj,begin);
static mp_obj_t step(mp_obj_t self,mp_obj_t budget) {
    operation *o=MP_OBJ_TO_PTR(self);
    nlr_buf_t guard;
    if(nlr_push(&guard)==0) {
        if(o->closed||!o->initialized||!mp_obj_is_int(budget))fail();
        mp_int_t n=mp_obj_get_int(budget);
        if(n<1||n>PE_STEP_MAX)fail();
        int status=pe_step(&o->engine,n);
        if(status==-1)fail();
        mp_obj_t d=mp_obj_new_dict(0);
        put(d,MP_QSTR_status,MP_OBJ_NEW_QSTR(status==1?MP_QSTR_done:(status==-2?MP_QSTR_exhausted:MP_QSTR_running)));
        put(d,MP_QSTR_nonce,mp_obj_new_int_from_ull(o->engine.nonce));
        put(d,MP_QSTR_subset_rank,mp_obj_new_int_from_ull(o->engine.rank));
        put(d,MP_QSTR_component,MP_OBJ_NEW_SMALL_INT(o->engine.legacy_component));
        if(status==-2)clear(self);
        nlr_pop();
        return d;
    }
    clear(self);
    nlr_jump(guard.ret_val);
}
static MP_DEFINE_CONST_FUN_OBJ_2(step_obj,step);
static mp_obj_t result(mp_obj_t self) {
    operation *o=MP_OBJ_TO_PTR(self);
    if(o->closed||!o->initialized||!o->engine.done) {
        clear(self);
        fail();
    }
    nlr_buf_t guard;
    if(nlr_push(&guard)==0) {
        pe_engine *e=&o->engine;
        mp_obj_t d=mp_obj_new_dict(0),picks=mp_obj_new_list(0,NULL),pairs=mp_obj_new_list(0,NULL),subsets=mp_obj_new_list(0,
        NULL);
        put(d,MP_QSTR_locktime,mp_obj_new_int_from_uint(e->locktime));
        put(d,MP_QSTR_sequence,mp_obj_new_int_from_uint(e->sequence));
        for(unsigned i=0; i<e->h; i++) {
            mp_obj_t p[2]= {
                MP_OBJ_NEW_SMALL_INT(e->picks[i]),MP_OBJ_NEW_SMALL_INT(e->signs[i])
            };
            mp_obj_list_append(picks,mp_obj_new_tuple(2,p));
            mp_obj_t z[2]= {
                mp_obj_new_bytes(e->pairs[i][0],32),mp_obj_new_bytes(e->pairs[i][1],32)
            };
            mp_obj_list_append(pairs,mp_obj_new_tuple(2,z));
        }
        if(e->mode)for(unsigned i=0; i<3; i++) {
            mp_obj_t set=mp_obj_new_list(0,NULL);
            for(unsigned j=0; j<e->t[i]; j++)mp_obj_list_append(set,MP_OBJ_NEW_SMALL_INT(e->subsets[i][j]));
            mp_obj_list_append(subsets,set);
        }
        put(d,MP_QSTR_picks,picks);
        put(d,MP_QSTR_digests,pairs);
        put(d,MP_QSTR_subsets,subsets);
        clear(self);
        nlr_pop();
        return d;
    }
    clear(MP_OBJ_FROM_PTR(o));
    nlr_jump(guard.ret_val);
}
static MP_DEFINE_CONST_FUN_OBJ_1(result_obj,result);
static const mp_rom_map_elem_t locals_table[]= {
    {
        MP_ROM_QSTR(MP_QSTR_begin),MP_ROM_PTR(&operation_begin_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_step),MP_ROM_PTR(&step_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_result),MP_ROM_PTR(&result_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_clear),MP_ROM_PTR(&clear_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR___del__),MP_ROM_PTR(&clear_obj)
    }
};
static MP_DEFINE_CONST_DICT(locals,locals_table);
static const mp_obj_type_t operation_type= {
    {
        &mp_type_type
    },.name=MP_QSTR_PQSBOperation,.locals_dict=(mp_obj_dict_t*)&locals
};
static mp_obj_t verify_sig(mp_obj_t pub_obj,mp_obj_t der_obj,mp_obj_t hash_obj) {
    mp_buffer_info_t pub=buffer(pub_obj,33),der=buffer(der_obj,0),hash=buffer(hash_obj,32);
    secp256k1_pubkey key;
    secp256k1_ecdsa_signature sig,normalized;
    uint8_t encoded[72];
    size_t len=72;
    sec_setup_ctx();
    int okay=der.len<=72&&secp256k1_ec_pubkey_parse(lib_ctx,&key,pub.buf,pub.len)&&secp256k1_ecdsa_signature_parse_der(lib_ctx,
    &sig,der.buf,der.len);
    if(okay) {
        secp256k1_ecdsa_signature_serialize_der(lib_ctx,encoded,&len,&sig);
        okay=len==der.len&&!memcmp(encoded,der.buf,len);
        secp256k1_ecdsa_signature_normalize(lib_ctx,&normalized,&sig);
        okay=okay&&secp256k1_ecdsa_verify(lib_ctx,&normalized,hash.buf,&key);
    }
    pe_wipe(&sig,sizeof(sig));
    pe_wipe(&normalized,sizeof(normalized));
    return mp_obj_new_bool(okay);
}
static MP_DEFINE_CONST_FUN_OBJ_3(verify_sig_obj,verify_sig);
static mp_obj_t dummy_recover(mp_obj_t dummy_obj,mp_obj_t hash_obj) {
    mp_buffer_info_t d=buffer(dummy_obj,9),hash=buffer(hash_obj,32);
    uint8_t *p=d.buf;
    if(p[0]!=48||p[1]!=6||p[2]!=2||p[3]!=1||!p[4]||p[4]>=128||p[5]!=2||p[6]!=1||!p[7]||p[7]>=128||p[8]!=1)fail();
    uint8_t compact[64]= {
        0
    },encoded[33];
    compact[31]=p[4];
    compact[63]=p[7];
    secp256k1_ecdsa_recoverable_signature sig;
    secp256k1_pubkey key;
    size_t len=33;
    sec_setup_ctx();
    int okay=secp256k1_ecdsa_recoverable_signature_parse_compact(lib_ctx,&sig,compact,0)&&secp256k1_ecdsa_recover(lib_ctx,
    &key,&sig,hash.buf)&&secp256k1_ec_pubkey_serialize(lib_ctx,encoded,&len,&key,SECP256K1_EC_COMPRESSED);
    pe_wipe(compact,sizeof(compact));
    pe_wipe(&sig,sizeof(sig));
    if(!okay)fail();
    return mp_obj_new_bytes(encoded,33);
}
static MP_DEFINE_CONST_FUN_OBJ_2(dummy_recover_obj,dummy_recover);
static mp_obj_t gate_items(size_t n,const mp_obj_t *args) {
    (void)n;
    mp_buffer_info_t z0=buffer(args[0],32),z1=buffer(args[1],32),scalar=buffer(args[2],32);
    mp_int_t sign=mp_obj_get_int(args[3]);
    uint8_t a[32],b[32],u[32],compact[64]= {
        0
    },A[33],B[33],T[73];
    static const uint8_t r[]= {
        0x3b,0x78,0xce,0x56,0x3f,0x89,0xa0,0xed,0x94,0x14,0xf5,0xaa,0x28,0xad,0x0d,0x96,0xd6,0x79,0x5f,0x9c,0x63
    };
    secp256k1_pubkey key;
    secp256k1_ecdsa_signature sig;
    size_t length=33,tlen=72;
    sec_setup_ctx();
    int okay=!pe_gate(z0.buf,z1.buf,scalar.buf,sign,a,b,u);
    if(okay)okay=secp256k1_ec_pubkey_create(lib_ctx,&key,a)&&secp256k1_ec_pubkey_serialize(lib_ctx,A,&length,&key,SECP256K1_EC_COMPRESSED);
    length=33;
    if(okay)okay=secp256k1_ec_pubkey_create(lib_ctx,&key,b)&&secp256k1_ec_pubkey_serialize(lib_ctx,B,&length,&key,SECP256K1_EC_COMPRESSED);
    memcpy(compact+32-sizeof(r),r,sizeof(r));
    memcpy(compact+32,u,32);
    if(okay)okay=secp256k1_ecdsa_signature_parse_compact(lib_ctx,&sig,compact)&&secp256k1_ecdsa_signature_serialize_der(lib_ctx,
    T,&tlen,&sig);
    pe_wipe(a,sizeof(a));
    pe_wipe(b,sizeof(b));
    pe_wipe(u,sizeof(u));
    pe_wipe(compact,sizeof(compact));
    pe_wipe(&sig,sizeof(sig));
    if(!okay)fail();
    T[tlen++]=1;
    mp_obj_t out[3]= {
        mp_obj_new_bytes(T,tlen),mp_obj_new_bytes(A,33),mp_obj_new_bytes(B,33)
    };
    return mp_obj_new_tuple(3,out);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(gate_items_obj,4,4,gate_items);
static mp_obj_t cosign(mp_obj_t key_obj,mp_obj_t hash_obj) {
    mp_buffer_info_t key=buffer(key_obj,32),hash=buffer(hash_obj,32);
    secp256k1_ecdsa_signature sig;
    uint8_t der[73];
    size_t len=72;
    sec_setup_ctx();
    int okay=secp256k1_ecdsa_sign(lib_ctx,&sig,hash.buf,key.buf,NULL,NULL)&&secp256k1_ecdsa_signature_serialize_der(lib_ctx,
    der,&len,&sig);
    pe_wipe(&sig,sizeof(sig));
    if(!okay)fail();
    der[len++]=1;
    return mp_obj_new_bytes(der,len);
}
static MP_DEFINE_CONST_FUN_OBJ_2(cosign_obj,cosign);
/* Existing protocol SHA-1 commitment only, bounded to two SHA-1 blocks.
 * Borrow the caller's opening without a second secret copy. All wrapper-owned
 * hash context is erased before allocating a public digest object. Cifra's
 * private compression temporaries are outside this wrapper's wiping guarantee.
 */
static mp_obj_t sha1_opening(mp_obj_t input) {
    mp_buffer_info_t source=buffer(input,0);
    if(source.len>73)fail();
    cf_sha1_context ctx;
    uint8_t digest[CF_SHA1_HASHSZ];
    cf_sha1_init(&ctx);
    cf_sha1_update(&ctx,source.buf,source.len);
    cf_sha1_digest_final(&ctx,digest);
    pe_wipe(&ctx,sizeof(ctx));
    nlr_buf_t guard;
    if(nlr_push(&guard)==0) {
        mp_obj_t result=mp_obj_new_bytes(digest,sizeof(digest));
        nlr_pop();
        pe_wipe(digest,sizeof(digest));
        return result;
    }
    pe_wipe(digest,sizeof(digest));
    nlr_raise(guard.ret_val);
}
static MP_DEFINE_CONST_FUN_OBJ_1(sha1_opening_obj,sha1_opening);
static mp_obj_t info(void) {
    mp_obj_t d=mp_obj_new_dict(0);
    put(d,MP_QSTR_arena_bytes,mp_obj_new_int_from_uint(pe_bytes()));
    put(d,MP_QSTR_step_max,MP_OBJ_NEW_SMALL_INT(PE_STEP_MAX));
    return d;
}
static MP_DEFINE_CONST_FUN_OBJ_0(info_obj,info);
static const mp_rom_map_elem_t globals_table[]= {
    {
        MP_ROM_QSTR(MP_QSTR___name__),MP_ROM_QSTR(MP_QSTR__pqsb_engine)
    },  {
        MP_ROM_QSTR(MP_QSTR_reserve),MP_ROM_PTR(&reserve_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_begin),MP_ROM_PTR(&begin_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_verify_sig),MP_ROM_PTR(&verify_sig_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_dummy_recover),MP_ROM_PTR(&dummy_recover_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_gate_items),MP_ROM_PTR(&gate_items_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_cosign),MP_ROM_PTR(&cosign_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_sha1_opening),MP_ROM_PTR(&sha1_opening_obj)
    },  {
        MP_ROM_QSTR(MP_QSTR_info),MP_ROM_PTR(&info_obj)
    }
};
static MP_DEFINE_CONST_DICT(globals,globals_table);
const mp_obj_module_t pqsb_engine_module= {
    .base= {
        &mp_type_module
    },.globals=(mp_obj_dict_t*)&globals
};
MP_REGISTER_MODULE(MP_QSTR__pqsb_engine,pqsb_engine_module,1);
