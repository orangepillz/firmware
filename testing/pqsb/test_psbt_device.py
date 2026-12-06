"""Real device PSBT/parser/ownership layer with public compromised BIP39 fixtures."""
import argparse
import copy
import hashlib
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import test_derivation as vectors


def load(name):
    spec=importlib.util.spec_from_file_location(name,vectors.FIRMWARE/'shared'/(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


class DeviceTests(unittest.TestCase):
    def setUp(self):
        self.root=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        self.addCleanup(lambda:D.blank_object(self.root))
        self.mods=patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,pqsb_script=S,pqsb_journal=J,
                            stash=types.SimpleNamespace(blank_object=D.blank_object))
        self.mods.start();self.addCleanup(self.mods.stop)
        self.prepare()
    def prepare(self,construction='segwit-pins',network='regtest'):
        self.network,self.construction=network,construction
        profile=64 if construction=='segwit-pins' else 92
        account=D.enumerable_account(0)
        self.coords=D.encode_coordinates(network,construction,profile,account,'receive',0)
        self.change=D.encode_coordinates(network,construction,profile,account,'change',0)
        tag=D.wallet_tag(self.root,self.coords)
        self.state,self.wid=J.enroll(J.provision(b's'*32,7),bytes(range(12)),7,network,construction,profile,0,tag,tag)
        self.state,_=J.allocate(self.state,self.wid,0,1)
        self.state,_=J.allocate(self.state,self.wid,1,2)
        material=D.derive(self.root,self.coords)
        try:self.layout=S.build(material)
        finally:material.close()
        material=D.derive(self.root,self.change)
        try:self.change_layout=S.build(material)
        finally:material.close()
        self.funding=P.serialize_unsigned(dict(version=2,prevout=b'\x11'*32+bytes(4),sequence=0xffffffff,
            outputs=[(100000,self.layout.script_pubkey)],locktime=0))
        self.tx=dict(version=2,prevout=P._dsha(self.funding)+bytes(4),sequence=P.SEQUENCE_MIN,
            outputs=[(89000,b'\x00\x14'+b'\x22'*20),(10000,self.change_layout.script_pubkey)],locktime=P.LOCKTIME_MIN)
        global_map={b'\x00':P.serialize_unsigned(self.tx),P.proprietary(1):b'\x00\x01',P.proprietary(3):P.POLICY,
                    P.proprietary(4):self.wid,P.proprietary(5):b'\x00',b'\xfa\x01':b'unknown-global'}
        inp={b'\x00':self.funding,b'\x03':b'\x01\x00\x00\x00',P.proprietary(1):self.coords,
             P.proprietary(7,prefix=b'other-app'):b'unknown-input'}
        if construction=='segwit-pins':
            inp[b'\x01']=(100000).to_bytes(8,'little')+P.compact(len(self.layout.script_pubkey))+self.layout.script_pubkey
            inp[b'\x05']=self.layout.script
        self.psbt=P.PSBT(global_map,[inp],[{b'\xfa':b'recipient-unknown'},{P.proprietary(1):self.change,b'\xfa':b'change-unknown'}])
        self.bind()
    def bind(self):self.psbt.global_map[P.proprietary(2)]=P.request_binding(self.psbt)
    def validate(self):return P.validate(self.psbt.serialize(),self.state,self.root,self.network)
    def test_both_constructions_networks_owned_input_change_and_fee(self):
        from qsb2.coldcard.psbt import PSBT as Companion
        for construction in ('segwit-pins','legacy'):
            for network in ('main','regtest'):
                with self.subTest(construction=construction,network=network):
                    self.prepare(construction,network)
                    req=self.validate()
                    self.assertEqual((req.amount,req.fee),(100000,1000))
                    self.assertEqual(req.outputs[0]['kind'],'p2wpkh')
                    self.assertEqual(req.outputs[1]['kind'],'pqsb-change')
                    self.assertEqual(Companion.parse(self.psbt.serialize()).serialize(),self.psbt.serialize())
                    reference = Companion.parse(self.psbt.serialize())
                    reference.global_map.pop(P.proprietary(2))
                    expected = hashlib.sha256(b'PQSB/REQUEST\0\0\x01'+reference.serialize()).digest()
                    # Binding must stream canonical chunks, without serializing
                    # a second full PSBT into a temporary heap allocation.
                    with patch.object(P.PSBT, 'serialize', side_effect=AssertionError('whole PSBT binding copy')):
                        self.assertEqual(P.request_binding(self.psbt), expected)
                    self.assertEqual(req.layout.script,self.layout.script)
    def test_final_wire_preserves_all_unknowns_and_only_allowed_edits(self):
        for kind in ('segwit-pins','legacy'):
            self.prepare(kind)
            req=self.validate();final=copy.deepcopy(req.tx)
            final['locktime']+=17;final['sequence']+=3
            signed=P.PSBT.parse(P.finalized_psbt(req,final,b'PUBLIC-TEST-ONLY-NOT-A-VALID-WITNESS'))
            self.assertEqual(signed.global_map[b'\xfa\x01'],b'unknown-global')
            self.assertEqual(signed.inputs[0][P.proprietary(7,prefix=b'other-app')],b'unknown-input')
            self.assertEqual(signed.outputs,req.psbt.outputs)
            self.assertEqual(signed.global_map[P.proprietary(2)],req.binding)
            self.assertIn(b'\x08' if kind=='segwit-pins' else b'\x07',signed.inputs[0])
            for field,value in [('locktime',P.LOCKTIME_MAX+1),('sequence',0xffffffff),('version',1),('prevout',b'\x33'*36),('outputs',[(88000,b'\x00\x14'+b'\x44'*20)])]:
                changed=copy.deepcopy(final);changed[field]=value
                with self.assertRaises(ValueError):P.finalized_psbt(req,changed,b'x')
            req.psbt.outputs[0][b'\xfa']=b'mutated after review'
            with self.assertRaises(ValueError):P.finalized_psbt(req,final,b'x')
    def test_binding_presigned_and_namespace_scope_mutations(self):
        original=self.psbt.serialize()
        for scope,key,value in [('global',P.proprietary(9),b'x'),('input',P.proprietary(2),b'x'),
            ('output',P.proprietary(2),b'x'),('input',P.proprietary(1,b'extra'),self.coords),
            ('input',b'\x02'+b'\x02'*33,b'partial-signature'),('input',b'\x07',b'final'),
            ('input',b'\x17',b'\x01'*32),('global',b'\x01'+b'x'*78,b'x'),('output',b'\x02'+b'x'*33,b'x')]:
            with self.subTest(scope=scope,key=key):
                self.psbt=P.PSBT.parse(original)
                mapping=self.psbt.global_map if scope=='global' else self.psbt.inputs[0] if scope=='input' else self.psbt.outputs[0]
                mapping[key]=value;self.bind()
                with self.assertRaises(ValueError):self.validate()
        self.psbt=P.PSBT.parse(original);self.psbt.outputs[0][b'\xfa']=b'tampered'
        with self.assertRaises(ValueError):self.validate()
    def test_funding_script_prevout_amount_and_change_substitutions(self):
        original=self.psbt.serialize()
        for mutate in (lambda p:p.inputs[0].__setitem__(b'\x00',self.funding[:-1]+b'\x01'),
                       lambda p:p.inputs[0].__setitem__(b'\x01',b'\x00'*43),
                       lambda p:p.inputs[0].__setitem__(b'\x05',self.layout.script+b'\x51'),
                       lambda p:p.outputs[1].__setitem__(P.proprietary(1),self.coords),
                       lambda p:p.outputs[1].__setitem__(P.proprietary(1),self.change[:-1]+b'\x07')):
            self.psbt=P.PSBT.parse(original);mutate(self.psbt);self.bind()
            with self.assertRaises(ValueError):self.validate()
        for amount,script in [(100001,self.change_layout.script_pubkey),(10000,b'\x00\x20'+b'\x55'*32)]:
            self.psbt=P.PSBT.parse(original);tx=copy.deepcopy(self.tx);tx['outputs'][1]=(amount,script)
            self.psbt.global_map[b'\x00']=P.serialize_unsigned(tx);self.bind()
            with self.assertRaises(ValueError):self.validate()
    def test_wrong_network_active_seed_missing_history_and_change_reuse(self):
        with self.assertRaises(ValueError):P.validate(self.psbt.serialize(),self.state,self.root,'main')
        other=bytearray(b'\x77'*64)
        with self.assertRaises(ValueError):P.validate(self.psbt.serialize(),self.state,other,self.network)
        with self.assertRaises(ValueError):P.validate(self.psbt.serialize(),J.empty(),self.root,self.network)
        reserved=J.reserve_change(self.state,self.wid,1,0,b'r'*32)
        with self.assertRaises(ValueError):P.validate(self.psbt.serialize(),reserved,self.root,self.network)
        spent=J.authorize(self.state,self.wid,0,0,b'r'*32,b'already-spent')
        with self.assertRaises(ValueError):P.validate(self.psbt.serialize(),spent,self.root,self.network)
    def test_duplicate_minimal_lengths_version_and_admission(self):
        raw=self.psbt.serialize()
        duplicate=b'psbt\xff'+P.write_map(self.psbt.global_map)[:-1]+P.compact(1)+b'\x00'+P.compact(len(self.psbt.global_map[b'\x00']))+self.psbt.global_map[b'\x00']+b'\x00'+b''.join(P.write_map(m) for m in self.psbt.inputs+self.psbt.outputs)
        with self.assertRaises(ValueError):P.PSBT.parse(duplicate)
        with self.assertRaises(ValueError):P.PSBT.parse(raw+b'\x00')
        with self.assertRaises(ValueError):P.PSBT.parse(b'psbt\xff\xfd\x01\x00'+raw[6:])
        self.psbt.global_map[b'\xfb']=(2).to_bytes(4,'little')
        with self.assertRaises(ValueError):self.psbt.serialize()
        with self.assertRaises(ValueError):P.validate(b'x'*(P.MAX_REQUEST_BYTES+1),self.state,self.root,self.network)
    def test_funding_witness_txid_and_flag_validation(self):
        raw=self.funding
        witness=raw[:4]+b'\x00\x01'+raw[4:-4]+b'\x01\x02xx'+raw[-4:]
        txid,out=P.funding_output(witness,0)
        self.assertEqual(txid,P._dsha(raw));self.assertEqual(out,(100000,self.layout.script_pubkey))
        with self.assertRaises(ValueError):P.funding_output(raw[:4]+b'\x00\x01'+raw[4:-4]+b'\x00'+raw[-4:],0)
        with self.assertRaises(ValueError):P.funding_output(raw[:4]+b'\x00\x03'+raw[4:],0)
        with self.assertRaises(ValueError):P.funding_output(witness,1)

    def test_maximum_funding_script_streamed_txid(self):
        tx = P.parse_unsigned(self.funding)
        tx['outputs'] = [(100000, b'\x42' * 10000), (1, b'\x51')]
        raw = P.serialize_unsigned(tx)
        witness = raw[:4] + b'\x00\x01' + raw[4:-4] + b'\x01\x02xx' + raw[-4:]
        for wire in (raw, witness):
            for index in (0, 1):
                txid, output = P.funding_output(wire, index)
                self.assertEqual(txid, P._dsha(raw))
                self.assertEqual(output, tx['outputs'][index])

    def test_bounded_script_checks_without_discarded_copies(self):
        tx = P.parse_unsigned(self.funding)
        script = b'\x42' * 10000
        tx['outputs'] = [(100000, script), (1, b'\x51')]
        raw = P.serialize_unsigned(tx)
        take = P.Reader.take
        def bounded_take(reader, size):
            self.assertLessEqual(size, 36, 'discarded script was copied')
            return take(reader, size)
        with patch.object(P.Reader, 'take', bounded_take):
            self.assertEqual(P.unsigned_shape(raw), (1, 2))
            txid, output = P.funding_output(raw, 0, expected_script=script)
            self.assertEqual(txid, P._dsha(raw))
            self.assertIs(output[1], script)
            with self.assertRaises(ValueError):
                P.funding_output(raw, 0, expected_script=script[:-1]+b'\x43')
            self.assertEqual(P.funding_output(raw, 1, expected_script=b'\x51')[1], (1, b'\x51'))
        for blob, maximum in ((b'\x03ab', 10), (b'\x03abc', 2),
                              (b'\xfd\x01\x00x', 10), (b'\xfd', 10000)):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                P.Reader(blob).skip_blob(maximum)
        reader = P.Reader(b'\x03abc')
        self.assertEqual(reader.skip_blob(3), 3)
        reader.end()
        for bad in (raw[:-5], raw+b'x'):
            with self.assertRaises(ValueError): P.unsigned_shape(bad)
            with self.assertRaises(ValueError): P.funding_output(bad, 0, expected_script=script)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--companion',required=True)
    args=parser.parse_args()
    app,V,_=vectors.fixtures(args.companion)
    D=vectors.load_firmware(app)
    with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii')):
        S=load('pqsb_script');J=load('pqsb_journal');P=load('pqsb_psbt')
    unittest.main(argv=[sys.argv[0]],verbosity=2)
