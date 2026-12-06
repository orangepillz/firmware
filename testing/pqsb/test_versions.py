"""Versioned wire/signer/policy/coordinator; explicit public-fixture SE/search models."""
import argparse, hashlib, hmac, importlib.util, sys, types, unittest, subprocess
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2]
ROOT=BASE.parent
DRAFT=BASE
sys.path.insert(0,str(BASE/'testing/pqsb'))
import test_derivation as vectors
import test_psbt_device as device
import test_signer as lifecycle

def load(name):
    source=(DRAFT/'shared'/f'{name}.py')
    spec=importlib.util.spec_from_file_location(name,source)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

class V1(lifecycle.SignerTests):
    def setUp(self):
        # Actual policy is imported by signer after authority/context test doubles.
        super().setUp()
        original=self.context.root_for_active
        self.context.root_for_active=lambda version=1: original() if version==1 else (_ for _ in ()).throw(ValueError('wrong v1 root'))

class Versions(V1):
    # Avoid running inherited tests twice; added methods alone are selected below.
    def setup_protocol(self, construction="segwit-pins", network="regtest", change=False):
        from qsb2.coldcard import payment
        self.root[:]=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']),version=1)
        self.source=bytearray(b's'*32)
        self.session.tmp_value=None
        self.context.source_matches_primary=lambda:True
        self.context.primary_source_binding=lambda:bytearray(self.source)
        def root(version=1):
            if version!=1: raise ValueError('wrong root')
            value=bytearray(self.root);self.roots.append(value);return value
        self.context.root_for_active=root
        profile=64 if construction=='segwit-pins' else 92
        coords=D.encode_coordinates(network,construction,profile,bytes(32),'receive',0,version=1)
        tag=D.wallet_tag(self.root,coords)
        state,wid=J.enroll(J.provision(bytes(self.source),1),bytes(range(12)),7,network,construction,profile,0,tag,tag)
        state,_=J.allocate(state,wid,0)
        material=D.derive(self.root,coords)
        try: batch=material.public_batch(purpose='allocated')
        finally:material.close()
        wallet=dict(batch,vaults=[dict(batch['vaults'][0],state='available')])
        target=None
        if change:
            state,_=J.allocate(state,wid,1)
            other=D.derive(self.root,coords[:38]+b'\x01'+bytes(8))
            try: wallet['vaults'].append(dict(other.public_vault(),state='available'))
            finally:other.close()
            target=wallet['vaults'][-1]
        script=bytes.fromhex(payment.vault(wallet,'receive','0')['script_pubkey'])
        funding=payment.serialize_tx(dict(version=2,locktime=0,inputs=[dict(prevout=b'\x11'*32+bytes(4),script_sig=b'',witness=[],sequence=0xffffffff)],outputs=[(100000,script)]))
        from qsb2.tx import segwit_address
        self.raw=payment.build_payment(wallet,'receive','0',funding,0,segwit_address(network,0,b'\x22'*20),89000 if change else 99000,1000,target)
        self.fixture.wid=wid
        self.flash.slots[0]=J.encode(state,b'k'*32,bytes(range(12)),7)
        self.flash.slots[1]=b'\xff'*J.SIZE
        self.manager.normal=True
        return state
    def test_protocol_lifecycle_and_exact_reexport(self):
        self.setup_protocol()
        op=self.found();self.assertEqual(op.version,1)
        with self.assertRaises(AttributeError): op.version=1
        op.prepare_commit();self.login()
        self.context.source_matches_primary=lambda:False
        with self.assertRaisesRegex(ValueError,'provenance'):op.committed()
        self.context.source_matches_primary=lambda:True
        self.assertTrue(op.committed())
        raw=self.signer.export(self.fixture.wid,0,0)
        self.assertEqual(P.peek_version(raw),1)
        self.assertEqual(raw,self.signer.export(self.fixture.wid,0,0))
        self.context.source_matches_primary=lambda:False
        with self.assertRaises(ValueError):self.signer.export(self.fixture.wid,0,0)
        with self.assertRaises(ValueError):op.committed()
    def test_protocol_no_provenance_no_root_or_search(self):
        state=self.setup_protocol();state.pop('provenance')
        self.manager.current=lambda:types.SimpleNamespace(state=state,epoch=7)
        before=len(self.roots)
        with self.assertRaises(ValueError):self.signer.Signing(self.raw)
        self.assertEqual(len(self.roots),before)
        self.assertFalse(self.engines[-1].borrowed)
    def test_protocol_source_change_blocks_approval_and_completion(self):
        self.setup_protocol();op=self.signer.Signing(self.raw)
        self.context.source_matches_primary=lambda:False
        with self.assertRaises(ValueError):op.approve(op.binding)
        self.assertEqual(op.phase,'closed')
        self.context.source_matches_primary=lambda:True
        op=self.found();self.context.source_matches_primary=lambda:False
        with self.assertRaises(ValueError):op.prepare_commit()
        self.assertEqual(op.phase,'closed');self.assertIsNone(self.manager.pending)
    def test_version_and_coordinate_mismatch(self):
        state=self.setup_protocol();psbt=P.PSBT.parse(self.raw)
        self.assertEqual(P.peek_version(self.raw),1)
        request=P.validate(self.raw,state,self.root,'regtest',expected_version=1)
        from qsb2.coldcard.payment import inspect_request
        self.assertEqual(request.binding.hex(),inspect_request(self.raw)['binding'])
        with self.assertRaises(ValueError):P.validate(self.raw,state,self.root,'regtest',expected_version=2)
        psbt.inputs[0][P.proprietary(1)]=b'\0\2'+request.coordinates[2:]
        psbt.global_map[P.proprietary(2)]=P.request_binding(psbt)
        with self.assertRaisesRegex(ValueError,'version mismatch'):P.validate(psbt.serialize(),state,self.root,'regtest')
    def test_protocol_both_constructions_networks_and_change_version(self):
        from qsb2.coldcard.payment import inspect_request
        for construction in ('segwit-pins','legacy'):
            for network in ('main','regtest'):
                state=self.setup_protocol(construction,network,change=True)
                request=P.validate(self.raw,state,self.root,network,expected_version=1)
                self.assertEqual(request.binding.hex(),inspect_request(self.raw)['binding'])
                self.assertEqual(request.change[:2],b'\0\1')
                psbt=P.PSBT.parse(self.raw)
                psbt.outputs[1][P.proprietary(1)]=b'\0\2'+request.change[2:]
                psbt.global_map[P.proprietary(2)]=P.request_binding(psbt)
                with self.assertRaisesRegex(ValueError,'change coordinate version'):
                    P.validate(psbt.serialize(),state,self.root,network)

    def test_peek_is_bounded_and_skips_large_values(self):
        raw=self.raw
        original=P.Reader.take;seen=[]
        def take(reader,n):seen.append(n);return original(reader,n)
        with patch.object(P.Reader,'take',take):self.assertEqual(P.peek_version(raw),1)
        self.assertLessEqual(max(seen),P.MAX_KEY)
        key=P.proprietary(1)
        record=lambda k,v:P.compact(len(k))+k+P.compact(len(v))+v
        for bad in (b'',P.MAGIC+b'\0',P.MAGIC+record(key,b'\0\3')+b'\0',
                    P.MAGIC+record(key,b'\0\1')+record(key,b'\0\2')+b'\0',
                    P.MAGIC+record(P.proprietary(1,b'x'),b'\0\1')+b'\0',
                    P.MAGIC+record(key,b'\0\1')+record(b'\xfa',b'x')[:-1],
                    P.MAGIC+record(key,b'\0\1')+b'x'*P.MAX_REQUEST_BYTES):
            with self.assertRaises(ValueError):P.peek_version(bad)
        huge=P.MAGIC+record(key,b'\0\1')+record(b'\xfa',b'x'*40000)+b'\0'
        with self.assertRaises(ValueError):P.peek_version(huge)
        with patch.object(P.Reader,'take',take):self.assertEqual(P.peek_version(huge,maximum=P.MAX_BYTES),1)
        self.assertLessEqual(max(seen),P.MAX_KEY)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--companion',type=Path,default=ROOT/'pqsb');parser.add_argument('--simulator',type=Path);parser.add_argument('--consensus-verifier');args=parser.parse_args()
    app,V,_=vectors.fixtures(args.companion)
    vectors.FIRMWARE=BASE;D=vectors.load_firmware(app)
    D.ngu.hash.sha256d=lambda raw:hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    D.ngu.hmac.hmac_sha256=lambda k,v:hmac.digest(k,v,'sha256')
    with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii')):
        S=load('pqsb_script');J=load('pqsb_journal');P=load('pqsb_psbt')
        with patch.dict(sys.modules,pqsb_script=S):C=load('pqsb_crypto')
    for module in (device,lifecycle):
        module.D,module.S,module.J,module.P=D,S,J,P
    lifecycle.V=V;lifecycle.C=C
    # Load actual policy after lifecycle creates its actual coordinator.
    def lifecycle_load(name):
        if name=='pqsb_signer':sys.modules['pqsb_policy']=load('pqsb_policy')
        return load(name)
    lifecycle.load=lifecycle_load
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(V1)
    for name in Versions.__dict__:
        if name.startswith('test_'):suite.addTest(Versions(name))
    success=unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    if args.simulator:
        code = "import sys; sys.path.insert(0,%r); import pqsb_psbt as p; key=p.proprietary(1); raw=p.MAGIC+p.compact(len(key))+key+b'\\x02\\x00\\x01'+b'\\x01\\xfa'+p.compact(40000)+b'x'*40000+b'\\x00'; assert p.peek_version(raw,maximum=p.MAX_BYTES)==1; print('PASS native512 large-value version peek')" % str(DRAFT/'shared')
        subprocess.run([str(args.simulator.resolve()),'-X','heapsize=512K','-c',code],check=True)
    if args.consensus_verifier:
        import test_crypto as crypto_tests
        crypto_tests.D,crypto_tests.S,crypto_tests.C,crypto_tests.V=D,S,C,V
        crypto_tests.ROOT=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        crypto_tests.CONSENSUS=args.consensus_verifier
        native=crypto_tests.native_shim()
        crypto_tests.NATIVE=native
        try:
            with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,pqsb_script=S,stash=types.SimpleNamespace(blank_object=D.blank_object),_pqsb_engine=native):
                success=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(crypto_tests.CryptoTests)).wasSuccessful() and success
        finally:D.blank_object(crypto_tests.ROOT)
    raise SystemExit(not success)
