#!/usr/bin/env python3
"""Build independent native core, test public fixtures, optionally full searches.

python testing/pqsb/native_engine/test_engine.py --companion ../pqsb --search
No production seed/scalar input accepted. Host inspection API is not firmware.
"""
import argparse
import ctypes as ct
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

F=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(F/'testing/pqsb'))
import test_crypto as TC


def build(folder):
    src=F/'stm32/pqsb_engine'; cifra=F/'external/libngu/libs/cifra/src'
    out=Path(folder)/'engine.dylib'
    subprocess.run(['cc','-std=gnu11','-O3','-Wall','-Wextra','-Werror','-shared','-fPIC',
        '-I'+str(src),'-I'+str(cifra),'-I'+str(cifra/'ext'),
        str(src/'arithmetic.c'),str(Path(__file__).with_name('host_api.c')),
        str(cifra/'sha256.c'),str(cifra/'blockwise.c'),'-o',str(out)],check=True)
    lib=ct.CDLL(str(out))
    lib.pe_bytes.restype=ct.c_size_t
    lib.pe_init.argtypes=[ct.c_void_p,ct.c_uint,ct.c_uint,ct.c_void_p,ct.c_size_t,ct.c_void_p,ct.c_size_t,ct.c_void_p,ct.c_size_t,ct.c_void_p,ct.c_size_t,ct.c_void_p,ct.c_void_p,ct.c_size_t,ct.c_uint64]
    lib.pe_step.argtypes=[ct.c_void_p,ct.c_uint]
    lib.test_run.argtypes=[ct.c_void_p,ct.c_uint]
    lib.test_nonce.argtypes=[ct.c_void_p];lib.test_nonce.restype=ct.c_uint64
    lib.test_rank.argtypes=[ct.c_void_p];lib.test_rank.restype=ct.c_uint64
    lib.test_component.argtypes=[ct.c_void_p]
    lib.test_phase.argtypes=[ct.c_void_p]
    lib.test_seek_nonce.argtypes=[ct.c_void_p,ct.c_uint64]
    lib.pe_clear.argtypes=[ct.c_void_p]
    lib.test_seek_locktime.argtypes=[ct.c_void_p,ct.c_uint32]
    lib.test_prefix_digest.argtypes=[ct.c_void_p,ct.c_uint,ct.c_void_p]
    lib.test_claim.argtypes=[ct.c_void_p]*6
    lib.pe_match.argtypes=[ct.c_void_p,ct.c_void_p,ct.c_void_p,ct.c_uint]
    lib.pe_gate.argtypes=[ct.c_void_p,ct.c_void_p,ct.c_void_p,ct.c_int,ct.c_void_p,ct.c_void_p,ct.c_void_p]
    lib.pe_choose.argtypes=[ct.c_uint,ct.c_uint];lib.pe_choose.restype=ct.c_uint64
    lib.pe_unrank.argtypes=[ct.c_uint64,ct.c_uint,ct.c_uint,ct.c_void_p]
    lib.test_assignment.argtypes=[ct.c_uint,ct.c_uint,ct.c_uint,ct.c_void_p,ct.c_void_p]
    lib.test_subset_digest.argtypes=[ct.c_void_p,ct.c_uint,ct.c_void_p,ct.c_void_p]
    return lib


class Native:
    def __init__(self,material,tx=None):
        self.p=C.native_parameters(material,TC.transaction() if tx is None else tx,100000)
        p=self.p
        starts=[v for pair in p['starts'] for v in pair] if p['construction']=='legacy' else p['starts']
        dummy=p.get('dummy_offsets',[])
        scalar=b''.join(bytes(s) for row in p['scalars'] for s in row)
        self.arena=ct.create_string_buffer(L.pe_bytes())
        assert L.pe_init(self.arena,p['construction']=='legacy',p['profile'],bytes(p['script']),len(p['script']),
            (ct.c_uint16*len(starts))(*starts),len(starts),(ct.c_uint16*len(dummy))(*dummy),len(dummy),
            scalar,len(scalar)//32,p['prevout'],p['outputs'],len(p['outputs']),p['amount'])==0
    def prefixes(self):
        while L.test_phase(self.arena)==1: assert L.pe_step(self.arena,1)==0
    def claim(self):
        n=(ct.c_uint32*2)();p=(ct.c_uint8*9)();s=(ct.c_int8*9)();sub=(ct.c_uint8*15)();d=(ct.c_uint8*(9*64))()
        L.test_claim(self.arena,n,p,s,sub,d)
        legacy=self.p['construction']=='legacy';h=4 if legacy else len(self.p['starts'])-1
        t=D.LEGACY[self.p['profile']][1] if legacy else []
        return dict(locktime=n[0],sequence=n[1],picks=[(p[i],s[i]) for i in range(h)],
            subsets=[list(sub[i*5:i*5+t[i]]) for i in range(3)] if legacy else [],
            digests=[(bytes(d[i*64:i*64+32]),bytes(d[i*64+32:i*64+64])) for i in range(h)])


SEARCH='--search' in sys.argv

class EngineTests(unittest.TestCase):
    def material(self,vector):
        value=D.derive(ROOT,bytes.fromhex(vector['coordinates_hex']));self.addCleanup(value.close);return value
    def test_arena_and_combinations_over_uint32(self):
        self.assertLessEqual(L.pe_bytes(),65536)
        self.assertEqual(L.pe_choose(223,5),4392741639)
        for n,k in [(206,4),(223,5),(230,5)]:
            for rank in [0,1,(1<<32) if math.comb(n,k)>1<<32 else 12345,math.comb(n,k)-1]:
                out=(ct.c_uint8*5)();self.assertEqual(L.pe_unrank(rank,n,k,out),0)
                values=list(out)[:k];r=0;lo=0
                for i,v in enumerate(values):
                    for x in range(lo,v):r+=math.comb(n-x-1,k-i-1)
                    lo=v+1
                self.assertEqual(r,rank)
    def test_predicate_and_final_math(self):
        q=D.ORDER;r=D.SHORT_R;rng=random.Random(184)
        vals=[0,1,q-1,q,q+1,(1<<256)-1]
        cases=[(a,b,rng.randrange(1,q),length) for a in vals for b in vals for length in (55,56,57,58,59)]
        for length in (55,56,57,58,59):
            low=1<<(8*(length-28)-9);high=(1<<(8*(length-28)-1))-1
            for value in (low-1,low,low+1,high-1,high,high+1):
                scalar=rng.randrange(1,q);z1=rng.randrange(q)
                for sign in (-1,1):
                    z0=(z1+(value-sign*scalar)*pow(2,-1,q))%q
                    cases.append((z0,z1,scalar,length))
        for a,b,s,length in cases:
            actual=L.pe_match(a.to_bytes(32,'big'),b.to_bytes(32,'big'),s.to_bytes(32,'big'),length)
            expected=0
            for sign in (1,-1):
                t=(2*(a-b)+sign*s)%q;u=min(t,q-t);c=sign*s*pow(2,-1,q)%q
                if (1<<(8*(length-28)-9))<=u<=(1<<(8*(length-28)-1))-1 and (c-b)%q and (-c-a)%q:
                    expected=sign;break
            self.assertEqual(actual,expected)
            if actual:
                aa=ct.create_string_buffer(32);bb=ct.create_string_buffer(32);uu=ct.create_string_buffer(32)
                self.assertEqual(L.pe_gate(a.to_bytes(32,'big'),b.to_bytes(32,'big'),s.to_bytes(32,'big'),actual,aa,bb,uu),0)
                c=actual*s*pow(2,-1,q)%q;t=(2*(a-b)+actual*s)%q
                self.assertEqual(int.from_bytes(aa.raw,'big'),(c-b)*pow(r,-1,q)%q)
                self.assertEqual(int.from_bytes(bb.raw,'big'),(-c-a)*pow(r,-1,q)%q)
                self.assertEqual(int.from_bytes(uu.raw,'big'),min(t,q-t))
    def test_all26_digest_prefixes(self):
        from qsb2 import script as rs
        for vector in V['vectors']:
            m=self.material(vector); op=Native(m);op.prefixes();layout=S.build(m);tx=TC.transaction()
            starts=layout.codes if layout.construction=='segwit-pins' else [0,layout.pairs[0][1]]+[layout.pairs[i][1] for i in (1,2,3)]
            for i,start in enumerate(starts):
                out=ct.create_string_buffer(32);L.test_prefix_digest(op.arena,i,out)
                reference=TC.reference_tx(tx)
                expected=reference.bip143_digest(0,layout.script[start:],100000) if layout.construction=='segwit-pins' else reference.legacy_digest(0,rs.strip_separators(layout.script[start:]))
                if isinstance(expected,int):expected=expected.to_bytes(32,'big')
                self.assertEqual(out.raw,expected,(vector['construction'],vector['profile'],i))
    def test_pin_assignment_against_exhaustive_small_oracle(self):
        import itertools
        from qsb2 import p2wsh_pins as oracle
        rng=random.Random(99)
        for _ in range(100):
            n,h,k=8,4,rng.choice((1,2,3))
            matrix=[[rng.choice((0,0,1,-1)) for _ in range(n)] for _ in range(h)]
            expected=False
            for entries in itertools.permutations(range(n),h):
                if not all(matrix[i][e] for i,e in enumerate(entries)):continue
                got=oracle.picks(n,k,entries)
                if got and oracle.arrangements(n,h,k,entries,got[1])<=math.factorial(h-k):expected=True;break
            flat=(ct.c_int8*(n*h))(*(v for row in matrix for v in row));out=(ct.c_uint8*h)()
            actual=L.test_assignment(n,h,k,flat,out)
            self.assertEqual(actual,int(expected))
            if actual:
                got=oracle.picks(n,k,list(out));self.assertTrue(got)
                self.assertLessEqual(oracle.arrangements(n,h,k,list(out),got[1]),math.factorial(h-k))

    def test_all_legacy_subset_hashes(self):
        from qsb2 import script as rs,legacy
        for vector in V['vectors']:
            if vector['construction']!='legacy':continue
            m=self.material(vector)
            op=Native(m);op.prefixes();layout=S.build(m)
            for component in (1,2,3):
                count=D.LEGACY[vector['profile']][1][component-1]
                selected=list(range(count))
                out=ct.create_string_buffer(32)
                self.assertEqual(L.test_subset_digest(op.arena,component,(ct.c_uint8*5)(*selected),out),0)
                code=layout.script[layout.pairs[component][0]:]
                for i in selected:code=rs.find_and_delete(code,S.dummy_signature(i))
                expected=TC.reference_tx(TC.transaction()).legacy_digest(0,rs.strip_separators(code))
                self.assertEqual(out.raw,expected.to_bytes(32,'big'))

    def test_nonce_order_sequence_rehash_exhaustion_and_scrub(self):
        vector=next(v for v in V['vectors'] if v['network']=='regtest' and v['construction']=='segwit-pins' and v['profile']==64)
        m=self.material(vector);op=Native(m)
        self.assertEqual(L.test_seek_nonce(op.arena,(1<<29)-1),0)
        op.prefixes()
        for _ in range(10000):
            self.assertEqual(L.pe_step(op.arena,1),0)
            if L.test_nonce(op.arena)==1<<29:break
        self.assertEqual(L.test_nonce(op.arena),1<<29)
        op.prefixes()
        tx=TC.transaction();tx['sequence']+=1
        out=ct.create_string_buffer(32);L.test_prefix_digest(op.arena,0,out)
        layout=S.build(m)
        self.assertEqual(out.raw,TC.reference_tx(tx).bip143_digest(0,layout.script,100000).to_bytes(32,'big'))
        self.assertEqual(L.test_seek_nonce(op.arena,(1<<60)-(1<<30)-1),0)
        op.prefixes()
        for _ in range(10000):
            result=L.pe_step(op.arena,1)
            if result:break
        self.assertEqual(result,-2)
        L.pe_clear(op.arena)
        self.assertFalse(any(op.arena.raw))

    def test_deep_copy_and_split_step_equivalence(self):
        vector=next(v for v in V['vectors'] if v['network']=='regtest' and v['construction']=='segwit-pins' and v['profile']==64)
        m=self.material(vector)
        case=json.loads((F/'testing/pqsb/crypto-v1-spends.json').read_text())['cases'][0]
        tx=TC.load('pqsb_psbt').parse_unsigned(bytes.fromhex(case['transaction']))
        one,two=Native(m,tx),Native(m,tx)
        m.close()  # Every derived scalar buffer is now wiped; engines own copies.
        for operation,quantum in ((one,1),(two,64)):
            operation.prefixes();self.assertEqual(L.test_seek_locktime(operation.arena,case['claim']['locktime']-500000000),0)
            for _ in range(10000):
                result=L.pe_step(operation.arena,quantum)
                if result:break
            self.assertEqual(result,1)
        self.assertEqual(one.claim(),two.claim())

    def test_known_segwit_claim_from_resumable_search(self):
        vector=next(v for v in V['vectors'] if v['network']=='regtest' and v['construction']=='segwit-pins' and v['profile']==64)
        m=self.material(vector)
        case=json.loads((F/'testing/pqsb/crypto-v1-spends.json').read_text())['cases'][0]
        tx=TC.load('pqsb_psbt').parse_unsigned(bytes.fromhex(case['transaction']))
        op=Native(m,tx);op.prefixes()
        self.assertEqual(L.test_seek_locktime(op.arena,case['claim']['locktime']-500000000),0)
        for _ in range(10000):
            result=L.pe_step(op.arena,1)
            if result:break
        self.assertEqual(result,1)
        claim=op.claim();self.assertEqual(claim['locktime'],case['claim']['locktime'])
        finished=C.complete(m,tx,100000,claim)
        self.assertTrue(finished['raw'])
    @unittest.skipUnless(SEARCH,'pass --search for actual full-profile searches')
    def test_real_full_searches(self):
        for construction,profile in [('segwit-pins',64),('legacy',92)]:
            vector=next(v for v in V['vectors'] if v['network']=='regtest' and v['construction']==construction and v['profile']==profile)
            m=self.material(vector);op=Native(m);start=time.monotonic();tick=start
            while True:
                status=L.test_run(op.arena,10000)
                now=time.monotonic()
                if now-tick>10:
                    print('SEARCH',construction,'nonce',L.test_nonce(op.arena),'component',L.test_component(op.arena),'rank',L.test_rank(op.arena),'seconds',round(now-start,2),flush=True);tick=now
                self.assertGreaterEqual(status,0)
                if status:break
                if now-start>900: self.fail('full search exceeded explicit 15 minute test budget')
            claim=op.claim();finished=C.complete(m,TC.transaction(),100000,claim)
            print('FULL SEARCH PASS',construction,'nonce',L.test_nonce(op.arena),'seconds',time.monotonic()-start,'rawbytes',len(finished['raw']),flush=True)
            output=dict(construction=construction,profile=profile,nonce=L.test_nonce(op.arena),seconds=time.monotonic()-start,raw=finished['raw'].hex(),claim=claim)
            output['claim']['digests']=[[a.hex(),b.hex()] for a,b in claim['digests']]
            (Path(TEMP)/('search-'+construction+'.json')).write_text(json.dumps(output,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--companion',required=True);parser.add_argument('--search',action='store_true');parser.add_argument('--output',default='/tmp/pqsb-native-engine')
    args=parser.parse_args();SEARCH=args.search;TEMP=args.output;Path(TEMP).mkdir(exist_ok=True)
    app,V,P=TC.vectors.fixtures(args.companion);D=TC.vectors.load_firmware(app)
    D.ngu.hash.sha256d=lambda raw:hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    ROOT=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']));L=build(TEMP)
    with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii'),_pqsb_engine=TC.native_shim()):
        S=TC.load('pqsb_script')
        with patch.dict(sys.modules,pqsb_script=S):
            C=TC.load('pqsb_crypto')
            result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(EngineTests))
    D.blank_object(ROOT);print('arena_bytes',L.pe_bytes());sys.exit(not result.wasSuccessful())
