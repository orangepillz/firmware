"""Discovery output/gate tests with modeled UI and ordinary temporary files only."""
import asyncio
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SHARED=Path(__file__).resolve().parents[2]/'shared'


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name);self.calls=[];self.cancel=False;self.corrupt=False;self.gen=0;self.intake=1;self.scanned=None;self.grants=[]
        self.request=dict(format='coldcard-pqsb-discovery-request',version=2,network='regtest',
            construction='segwit-pins',profile=64,account_index='0',role='receive',start='0',count=2)
        self.request_file=self.path/'request.json';self.request_file.write_text(json.dumps(self.request))
        owner=self
        class Reader:
            def __init__(self,f):self.f=f
            def __enter__(self):return self
            def __exit__(self,*a):self.f.close()
            def read(self,n):
                value=self.f.read(n)
                return bytes([value[0]^1])+value[1:] if value and owner.corrupt else value
        class Card:
            def __init__(self,**kw):pass
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def pick_filename(self,name):return str(owner.path/name),name
            def open(self,path,mode):
                f=open(path,mode)
                return Reader(f) if mode=='rb' else f
        async def story(*a,**kw):owner.calls.append(('story',a));return 'y'
        async def key(*a):return '\x1b' if owner.cancel else None
        async def choose(title,*a):return owner.intake if title=='Discovery request' else 0
        async def scan():return owner.scanned
        async def picker(**kw):return str(owner.request_file)
        async def display(raw,kind,label,check=None):
            if check is not None:check()
            owner.calls.append(('qr',raw,kind))
        def lines(request):
            for i in range(request['count']):yield json.dumps({'PUBLIC_TEST_INDEX':i}).encode()+b'\n'
        self.patch=patch.dict(sys.modules, charcodes=types.SimpleNamespace(KEY_CANCEL='\x1b'),
            ux=types.SimpleNamespace(ux_show_story=story,ux_wait_keydown=key),
            pqsb_discovery=types.SimpleNamespace(parse_request=json.loads,public_lines=lines,MAX_REQUEST_BYTES=2048),
            pqsb_context=types.SimpleNamespace(generation=lambda:owner.gen),
            pqsb_ux=types.SimpleNamespace(_choose=choose),
            pqsb_transport=types.SimpleNamespace(display=display,scan_discovery_request=scan),
            files=types.SimpleNamespace(CardSlot=Card),actions=types.SimpleNamespace(file_picker=picker),
            glob=types.SimpleNamespace(dis=types.SimpleNamespace(fullscreen=lambda *a,**kw:None)),
            uhashlib=__import__('hashlib'))
        self.patch.start();self.addCleanup(self.patch.stop)
        spec=importlib.util.spec_from_file_location('tested_discovery_ux',SHARED/'pqsb_discovery_ux.py')
        self.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.module)
    def grant(self, fail_after=None):
        class Grant:
            def __init__(self):self.started=False;self.closed=False;self.checked=0;self.request=None
            def finish(inner,request):
                inner.check(request);inner.started=False
            def start(inner,request):
                if inner.closed or inner.started:raise ValueError('grant reused')
                inner.started=True;inner.request=dict(request)
            def check(inner,request):
                if inner.closed or not inner.started or inner.request!=request:raise ValueError('invalid grant')
                if fail_after is not None and inner.checked>=fail_after:raise ValueError('grant expired')
                inner.checked+=1
            def close(inner):inner.closed=True
        value=Grant();self.grants.append(value);self.addCleanup(value.close);return value

    def test_stream_file_cancel_and_readback_failure(self):
        asyncio.run(self.module.export_sd(self.request,self.grant()))
        self.assertEqual(len((self.path/'pqsb-discovery.ndjson').read_text().splitlines()),2)
        self.cancel=True;asyncio.run(self.module.export_sd(self.request,self.grant()))
        self.assertEqual(len((self.path/'pqsb-discovery.ndjson').read_text().splitlines()),1)
        self.cancel=False;self.corrupt=True
        with self.assertRaisesRegex(OSError,'readback'):asyncio.run(self.module.export_sd(self.request,self.grant()))
    def test_actual_entry_requires_gate_before_output_and_detects_switch(self):
        gated=[]
        async def gate(request):gated.append(request);return self.grant()
        asyncio.run(self.module.run(gate));self.assertEqual(gated,[self.request])
        (self.path/'pqsb-discovery.ndjson').unlink()
        async def reject(request):raise ValueError('authority freeze failed')
        with self.assertRaises(ValueError):asyncio.run(self.module.run(reject))
        self.assertFalse((self.path/'pqsb-discovery.ndjson').exists())
        async def switched(request):self.gen+=1;return self.grant()
        with self.assertRaisesRegex(ValueError,'wallet changed'):asyncio.run(self.module.run(switched))
        self.assertFalse((self.path/'pqsb-discovery.ndjson').exists())
    def test_scanned_J_request_review_gate_cancel_and_parse_failure(self):
        self.intake=0;self.scanned=json.dumps(self.request).encode();gated=[]
        async def gate(request):gated.append(request);return self.grant()
        asyncio.run(self.module.run(gate));self.assertEqual(gated,[self.request])
        (self.path/'pqsb-discovery.ndjson').unlink();gated.clear()
        self.scanned=None;asyncio.run(self.module.run(gate));self.assertFalse(gated)
        self.scanned=b'not JSON'
        with self.assertRaises(ValueError):asyncio.run(self.module.run(gate))
        self.assertFalse(gated);self.assertFalse((self.path/'pqsb-discovery.ndjson').exists())

    def test_grant_cancel_and_per_disclosure_expiration(self):
        async def cancelled(request):return None
        asyncio.run(self.module.run(cancelled))
        self.assertFalse((self.path/'pqsb-discovery.ndjson').exists())
        grant=self.grant(fail_after=1)
        async def accepted(request):return grant
        with self.assertRaisesRegex(ValueError,'expired'):asyncio.run(self.module.run(accepted))
        self.assertTrue(grant.closed)
        self.assertEqual(len((self.path/'pqsb-discovery.ndjson').read_text().splitlines()),1)
        grant=self.grant(fail_after=2)
        with self.assertRaisesRegex(ValueError,'expired'):asyncio.run(self.module.display_batches(self.request,grant))
        self.assertEqual(len([c for c in self.calls if c[0]=='qr']),1)

    def sweep_helpers(self):
        derive=types.SimpleNamespace(NETWORKS=('main','regtest'),ROLES=('receive','change'),
            SEGWIT={n:None for n in (64,72,80,87,88,95)},LEGACY={n:None for n in (92,100,108,116,124,132,140)},
            enumerable_account=lambda n:n,encode_coordinates=lambda *a,**kw:None)
        with patch.dict(sys.modules,pqsb_derive=derive,stash=types.SimpleNamespace(blank_object=lambda v:None)):
            spec=importlib.util.spec_from_file_location('sweep_policy',SHARED/'pqsb_discovery.py')
            policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)
        mock=sys.modules['pqsb_discovery']
        for name in ('sweep_request','sweep_checkpoint','parse_checkpoint','SWEEP_TOTAL'):
            setattr(mock,name,getattr(policy,name))
        return policy

    def test_full_sweep_bounded_order_and_checkpoint_validation(self):
        policy=self.sweep_helpers();seen=set();cursor=0
        while cursor<policy.SWEEP_TOTAL:
            r=policy.sweep_request('regtest',cursor)
            for index in range(int(r['start']),int(r['start'])+r['count']):
                key=(r['account_index'],r['construction'],r['profile'],r['role'],index)
                self.assertNotIn(key,seen);seen.add(key)
            cursor+=r['count']
        self.assertEqual(len(seen),3328)
        for n in (0,1,15,16,3327,3328):
            self.assertEqual(policy.parse_checkpoint(policy.sweep_checkpoint('regtest',n),'regtest'),n)
        for raw in (b'{}',b'X'*513,policy.sweep_checkpoint('main',0),
                    b'{"format":"coldcard-pqsb-discovery-checkpoint","version":2,"network":"regtest","next":"3329"}',
                    b'{"format":"coldcard-pqsb-discovery-checkpoint","version":2,"network":"regtest","next":"01"}'):
            with self.assertRaises(ValueError):policy.parse_checkpoint(raw,'regtest')

    def test_multiinterval_sweep_resume_cancel_and_expired_grant(self):
        self.sweep_helpers()
        grant=self.grant()
        end=asyncio.run(self.module.export_sweep('regtest',3295,grant))
        self.assertEqual(end,3328);self.assertFalse(grant.started)
        self.assertEqual(len((self.path/'pqsb-sweep.ndjson').read_text().splitlines()),33)
        self.assertEqual(json.loads((self.path/'pqsb-sweep-checkpoint.json').read_text())['next'],'3328')
        self.cancel=True
        end=asyncio.run(self.module.export_sweep('regtest',15,self.grant()))
        self.assertEqual(end,16)
        self.assertEqual(json.loads((self.path/'pqsb-sweep-checkpoint.json').read_text())['next'],'16')
        self.cancel=False
        checkpoint=(self.path/'pqsb-sweep-checkpoint.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'expired'):
            asyncio.run(self.module.export_sweep('regtest',15,self.grant(fail_after=2)))
        self.assertEqual((self.path/'pqsb-sweep-checkpoint.json').read_bytes(),checkpoint)
        # Failed next interval never writes a completion checkpoint.
        self.assertEqual(len((self.path/'pqsb-sweep.ndjson').read_text().splitlines()),1)

    def test_sweep_entry_one_gate_resume_and_cancel(self):
        policy=self.sweep_helpers();calls=[]
        sys.modules['pqsb_signer']=types.SimpleNamespace(_network=lambda:'regtest')
        self.addCleanup(sys.modules.pop,'pqsb_signer',None)
        self.request_file.write_bytes(policy.sweep_checkpoint('regtest',3311))
        async def gate(request):calls.append(request);return self.grant()
        end=asyncio.run(self.module.run_sweep(gate,resume=True))
        self.assertEqual(end,3328);self.assertEqual(len(calls),1)
        self.assertEqual(calls[0]['start'],'15');self.assertTrue(self.grants[-1].closed)
        before=(self.path/'pqsb-sweep.ndjson').read_bytes()
        async def cancelled(request):return None
        asyncio.run(self.module.run_sweep(cancelled))
        self.assertEqual((self.path/'pqsb-sweep.ndjson').read_bytes(),before)

    def test_bbqr_public_J_only(self):
        asyncio.run(self.module.display_batches(self.request,self.grant()))
        frames=[c for c in self.calls if c[0]=='qr']
        self.assertEqual(len(frames),2);self.assertTrue(all(c[2]=='J' for c in frames))

if __name__=='__main__':unittest.main()
