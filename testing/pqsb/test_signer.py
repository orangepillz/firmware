#!/usr/bin/env python3
"""Real wire/Coordinator/journal lifecycle with explicit SE/flash/search models.

Completion deliberately returns PUBLIC_TEST_ONLY_NOT_A_SIGNATURE. These tests
prove no consensus/native-search property; real crypto has separate coverage.
Run: python testing/pqsb/test_signer.py --companion /path/to/pqsb
"""
import argparse
import copy
import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import test_derivation as vectors
import test_psbt_device as device


def load(name):
    spec = importlib.util.spec_from_file_location(name,vectors.FIRMWARE/'shared'/(name+'.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module


class Flash:
    """Explicit raw two-slot flash model; not physical power-loss qualification."""
    def __init__(self):
        self.slots = [b'\xff'*J.SIZE,b'\xff'*J.SIZE]
        self.writes = 0
        self.fail = False
    def read(self,slot,offset=0,length=None):
        if length is None: length = J.SIZE
        return self.slots[slot][offset:offset+length]
    def commit(self,slot,image):
        self.writes += 1
        if self.fail:
            self.slots[slot] = image[:100]+b'\xff'*(J.SIZE-100)
            raise OSError('injected torn flash write')
        self.slots[slot] = image


class Session:
    is_secondary = False
    hobbled_mode = False
    def is_successful(self): return True
    def is_deltamode(self): return False
    def get_tc_values(self): return (0,0)


class SearchModel:
    """No cryptography: models bounded engine ownership/clear and phase changes."""
    def __init__(self,params=None):
        self.borrowed = [] if params is None else [v for row in params['scalars'] for v in row]
        self.arena = bytearray(b'PUBLIC_SEARCH_MODEL')
        self.clears = 0
        self.status = 'done'
    def begin(self,params):
        self.borrowed = [v for row in params['scalars'] for v in row]
    def step(self,units):
        if type(units) is not int or not 1 <= units <= 64:
            raise ValueError('invalid bounded units')
        return {'status':self.status,'work':units}
    def result(self):
        self.clear()
        return {'PUBLIC_TEST_MODEL':True}
    def clear(self):
        self.arena[:] = bytes(len(self.arena))
        self.clears += 1


class SignerTests(unittest.TestCase):
    def setUp(self):
        J._last_attempt = None
        self.root = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        self.roots, self.keys, self.engines = [], [], []
        self.epoch = self.counter = 7
        self.generation = 0
        self.network = 'XRT'
        self.session = Session()
        self.flash = Flash()
        def active(version=1):
            value = bytearray(self.root); self.roots.append(value); return value
        self.context = types.SimpleNamespace(root_for_active=active,generation=lambda:self.generation,source_matches_primary=lambda:True,primary_source_binding=lambda:bytearray(b's'*32))
        self.patch = patch.dict(sys.modules,ngu=D.ngu,ubinascii=__import__('binascii'),
            stash=types.SimpleNamespace(blank_object=D.blank_object),pqsb_derive=D,pqsb_script=S,
            pqsb_journal=J,pqsb_psbt=P,pqsb_crypto=C,pqsb_context=self.context,
            chains=types.SimpleNamespace(current_chain=lambda:types.SimpleNamespace(ctype=self.network)),
            pincodes=types.SimpleNamespace(pa=self.session))
        self.patch.start(); self.addCleanup(self.patch.stop)
        self.authority = load('pqsb_authority')
        self.manager = self.authority.Coordinator(self.flash,bytes(range(12)),self.probe,self.key)
        self.authority._instance = self.manager
        self.extra = patch.dict(sys.modules,pqsb_authority=self.authority)
        self.extra.start(); self.addCleanup(self.extra.stop)
        wallet = load('pqsb_wallet')
        self.wallet_patch = patch.dict(sys.modules,pqsb_wallet=wallet,
                                       pqsb_policy=load('pqsb_policy'))
        self.wallet_patch.start(); self.addCleanup(self.wallet_patch.stop)
        self.signer = load('pqsb_signer')
        self.addCleanup(self.signer.cancel_active)
        def begin(params=None):
            engine = SearchModel(params); self.engines.append(engine); return engine
        self.engine_patch = patch.dict(sys.modules,_pqsb_engine=types.SimpleNamespace(begin=begin,reserve=begin))
        self.engine_patch.start(); self.addCleanup(self.engine_patch.stop)
        self.complete_patch = patch.object(C,'complete',side_effect=self.modeled_completion)
        self.complete_patch.start(); self.addCleanup(self.complete_patch.stop)
        self.fixture = device.DeviceTests(methodName='runTest')
        self.fixture.root = self.root
        self.fixture.prepare()
        # Fixture bootstrap represents an already authenticated, enrolled and
        # allocated journal at epoch7. Every subsequent transition is real code.
        self.flash.slots[0] = J.encode(self.fixture.state,b'k'*32,bytes(range(12)),7)
        self.manager.normal = True
        self.raw = self.fixture.psbt.serialize()
        self.addCleanup(lambda:D.blank_object(self.root))

    def probe(self): return self.counter,self.epoch,False
    def key(self,uid):
        self.assertEqual(uid,bytes(range(12)))
        key = bytearray(b'k'*32); self.keys.append(key); return key
    def login(self):
        token = self.manager.before()
        self.counter += 32; self.epoch = self.counter
        self.manager.after(token,self.session,True)
    def modeled_completion(self,material,tx,amount,claim,layout,scratch=None):
        self.assertEqual(len(scratch),10000)
        self.assertEqual(claim,{'PUBLIC_TEST_MODEL':True})
        final = copy.deepcopy(tx); final['locktime'] += 17
        marker = b'PUBLIC_TEST_ONLY_NOT_A_SIGNATURE'
        witness = [marker,layout.script] if layout.construction=='segwit-pins' else []
        script_sig = b'' if witness else S.push(marker)
        return dict(tx=final,witness=witness,script_sig=script_sig,raw=C.serialize(final,script_sig,witness))
    def found(self,raw=None):
        operation = self.signer.Signing(self.raw if raw is None else raw)
        operation.approve(operation.review()['binding'])
        self.assertTrue(all(not any(value) for value in self.engines[-1].borrowed))
        self.assertEqual(operation.step()['status'],'done')
        return operation
    def assert_secret_cleanup(self):
        self.assertTrue(all(not any(value) for value in self.roots+self.keys))
    def cannot_export(self,role=0,index=0):
        with self.assertRaises(ValueError): self.signer.export(self.fixture.wid,role,index)

    def test_commit_before_export_readonly_reexport_and_change_reservation(self):
        before = self.flash.writes
        self.cannot_export()
        operation = self.signer.Signing(self.raw)
        review = operation.review()
        self.assertEqual(review['fee'],1000)
        self.assertTrue(review['one_time']); self.assertFalse(review['replacement_supported'])
        with self.assertRaises(ValueError): operation.approve(bytes(32))
        self.assertEqual(operation.phase,'review')
        operation.approve(review['binding']); operation.step()
        self.cannot_export()
        self.assertEqual(operation.prepare_commit(),review['binding'])
        self.assertIsNone(operation.request)
        self.assertIsNone(operation.engine)
        self.assertEqual(self.flash.writes,before)
        self.cannot_export()
        with self.assertRaises(ValueError): operation.committed()
        self.login()
        self.assertTrue(operation.committed())
        signed = self.signer.export(self.fixture.wid,0,0)
        self.assertIn(b'PUBLIC_TEST_ONLY_NOT_A_SIGNATURE',signed)
        parsed = P.PSBT.parse(signed)
        self.assertEqual(parsed.global_map[P.proprietary(5)],b'\x01')
        raw = self.signer.export(self.fixture.wid,0,0,'T')
        self.assertIn(b'PUBLIC_TEST_ONLY_NOT_A_SIGNATURE',raw)
        writes = self.flash.writes
        self.assertEqual(self.signer.export(self.fixture.wid,0,0),signed)
        self.assertEqual(self.flash.writes,writes)
        state = self.manager.current().state
        records = {(v['role'],v['index']):v for v in state['vaults']}
        self.assertEqual(records[(0,0)]['state'],1)
        self.assertEqual(records[(1,0)]['state'],2)
        self.assertEqual(records[(1,0)]['request_hash'],review['binding'])
        operation.close()
        with self.assertRaises(ValueError): self.signer.Signing(self.raw)
        self.assert_secret_cleanup()

    def test_cancel_review_search_found_and_awaiting_pin_scrubs_and_never_exports(self):
        for phase in ('review','search','found','awaiting-pin'):
            with self.subTest(phase=phase):
                operation = self.signer.Signing(self.raw)
                if phase!='review': operation.approve(operation.binding)
                if phase in ('found','awaiting-pin'): operation.step()
                if phase=='awaiting-pin': operation.prepare_commit()
                identity = operation.identity
                operation.close()
                self.assertIsNone(self.signer._active)
                self.assertIsNone(self.manager.pending)
                self.assertIsNone(operation.request)
                self.assertFalse(any(identity))
                self.cannot_export()
        self.assertTrue(all(not any(e.arena) and e.clears for e in self.engines))
        self.assert_secret_cleanup()

    def test_wallet_generation_network_policy_and_authority_changes_stop_search(self):
        for change in ('generation','network','policy','authority','root'):
            with self.subTest(change=change):
                self.network='XRT';self.session.hobbled_mode=False;self.manager.normal=True
                operation=self.signer.Signing(self.raw);operation.approve(operation.binding)
                engine=self.engines[-1]
                if change=='generation':self.generation += 1
                if change=='network':self.network='BTC'
                if change=='policy':self.session.hobbled_mode=True
                if change=='authority':self.manager.normal=False
                if change=='root':
                    self.root[0] ^= 1
                    # The central context switch also bumps generation.
                    self.generation += 1
                with self.assertRaises(ValueError):operation.step()
                self.assertEqual(operation.phase,'closed')
                self.assertFalse(any(engine.arena))
                if change=='root':self.root[0] ^= 1
        self.assert_secret_cleanup()

    def test_request_and_epoch_mutations_rejected_before_prepare(self):
        for when in ('review','found'):
            operation=self.signer.Signing(self.raw)
            if when=='found':operation.approve(operation.binding);operation.step()
            operation.request.psbt.outputs[0][b'\xfa']=b'changed-after-review'
            with self.assertRaises(ValueError):
                operation.approve(operation.binding) if when=='review' else operation.prepare_commit()
            self.assertEqual(operation.phase,'closed')
            self.assertIsNone(self.manager.pending)
        # A self-consistent replacement packet still cannot replace the
        # separately retained user-approved binding during reconstruction.
        operation=self.found()
        operation.request.psbt.outputs[0][b'\xfa']=b'new-self-consistent-packet'
        operation.request.psbt.global_map[P.proprietary(2)]=P.request_binding(operation.request.psbt)
        with self.assertRaisesRegex(ValueError,'request changed during search'):
            operation.prepare_commit()
        self.assertEqual(operation.phase,'closed')
        self.assertIsNone(self.manager.pending)
        self.cannot_export()
        operation=self.signer.Signing(self.raw)
        self.login()
        with self.assertRaises(ValueError):operation.approve(operation.binding)
        self.assertEqual(operation.phase,'closed')
        self.assert_secret_cleanup()

    def test_review_policy_wrong_chain_and_preapproval_context_failures(self):
        self.session.hobbled_mode=True
        with self.assertRaises(ValueError): self.signer.Signing(self.raw)
        self.session.hobbled_mode=False;self.network='BTC'
        with self.assertRaises(ValueError): self.signer.Signing(self.raw)
        self.network='XRT'
        operation=self.signer.Signing(self.raw)
        # Empty storage may be reserved before review, but no secret material
        # enters the native operation before approval.
        self.assertTrue(all(not engine.borrowed for engine in self.engines))
        with patch.object(self.context,'root_for_active',side_effect=ValueError('fetch failure')):
            with self.assertRaises(ValueError):operation.approve(operation.binding)
        self.assertEqual(operation.phase,'closed')
        self.assertIsNone(self.signer._active)
        operation=self.found()
        self.login()
        with self.assertRaises(ValueError):operation.prepare_commit()
        self.assertEqual(operation.phase,'closed')
        self.assertFalse(any(self.engines[-1].arena))
        self.assert_secret_cleanup()

    def test_torn_commit_and_stale_history_never_export(self):
        operation=self.found(); operation.prepare_commit()
        backup=list(self.flash.slots)
        self.flash.fail=True
        self.login()
        self.assertFalse(self.manager.normal)
        with self.assertRaises(ValueError):operation.committed()
        self.cannot_export()
        operation.close()
        self.flash.fail=False;self.flash.slots=backup
        self.login()
        self.assertFalse(self.manager.normal)
        self.cannot_export()
        self.assert_secret_cleanup()

    def test_changed_context_at_completion_scrubs_engine(self):
        for change in ('root','network','policy','root-fetch'):
            with self.subTest(change=change):
                self.network='XRT';self.session.hobbled_mode=False
                operation=self.found(); engine=self.engines[-1]
                if change=='root':self.root[0] ^= 1
                if change=='network':self.network='BTC'
                if change=='policy':self.session.hobbled_mode=True
                if change=='root-fetch':
                    with patch.object(self.context,'root_for_active',side_effect=ValueError('fetch failure')):
                        with self.assertRaises(ValueError):operation.prepare_commit()
                else:
                    with self.assertRaises(ValueError):operation.prepare_commit()
                self.assertEqual(operation.phase,'closed')
                self.assertIsNone(self.signer._active)
                self.assertFalse(any(engine.arena))
                if change=='root':self.root[0] ^= 1
                operation.close()
        self.assert_secret_cleanup()

    def test_bound_change_is_spendable_but_never_reusable_as_change(self):
        operation=self.found();operation.prepare_commit();self.login();operation.committed();operation.close()
        state=self.manager.current().state
        with self.assertRaises(ValueError):
            J.reserve_change(state,self.fixture.wid,1,0,b'x'*32)
        # Real validator receives a second transaction funding the already-bound
        # change script. It may spend that vault, while selecting fresh change1.
        fixture=self.fixture
        next_coords=D.encode_coordinates('regtest','segwit-pins',64,fixture.change[6:38],'change',1)
        material=D.derive(self.root,next_coords)
        try:next_layout=S.build(material)
        finally:material.close()
        funding=P.serialize_unsigned(dict(version=2,prevout=b'\x33'*32+bytes(4),sequence=0xffffffff,
            outputs=[(10000,fixture.change_layout.script_pubkey)],locktime=0))
        tx=dict(version=2,prevout=P._dsha(funding)+bytes(4),sequence=P.SEQUENCE_MIN,
            outputs=[(8000,b'\x00\x14'+b'\x44'*20),(1000,next_layout.script_pubkey)],locktime=P.LOCKTIME_MIN)
        psbt=P.PSBT.parse(self.raw)
        psbt.global_map[b'\x00']=P.serialize_unsigned(tx)
        psbt.inputs[0][b'\x00']=funding
        psbt.inputs[0][b'\x01']=(10000).to_bytes(8,'little')+P.compact(len(fixture.change_layout.script_pubkey))+fixture.change_layout.script_pubkey
        psbt.inputs[0][b'\x05']=fixture.change_layout.script
        psbt.inputs[0][P.proprietary(1)]=fixture.change
        psbt.outputs[1][P.proprietary(1)]=next_coords
        psbt.global_map[P.proprietary(2)]=P.request_binding(psbt)
        request=P.validate(psbt.serialize(),state,self.root,'regtest')
        self.assertEqual(request.coordinates,fixture.change)
        second=self.found(psbt.serialize());second.prepare_commit();self.login();second.committed()
        records={(v['role'],v['index']):v for v in self.manager.current().state['vaults']}
        self.assertEqual(records[(1,0)]['state'],1)
        self.assertEqual(records[(1,1)]['state'],2)
        self.assertIn(b'PUBLIC_TEST_ONLY_NOT_A_SIGNATURE',self.signer.export(fixture.wid,1,0))
        self.assert_secret_cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--companion',required=True)
    args=parser.parse_args()
    app,V,_=vectors.fixtures(args.companion);D=vectors.load_firmware(app)
    D.ngu.hash.sha256d=lambda raw:hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    D.ngu.hmac.hmac_sha256=lambda k,v:hmac.digest(k,v,'sha256')
    with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii')):
        S=load('pqsb_script');J=load('pqsb_journal');P=load('pqsb_psbt')
        with patch.dict(sys.modules,pqsb_script=S):C=load('pqsb_crypto')
    device.D,device.S,device.J,device.P=D,S,J,P
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SignerTests))
    raise SystemExit(not result.wasSuccessful())
