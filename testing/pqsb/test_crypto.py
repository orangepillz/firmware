#!/usr/bin/env python3
"""Pinned public-vector script/digest/completion checks; no production key input.

--companion selects the pinned C0 fixtures (verified by test_derivation).
No successful fresh search/consensus claim is implied by digest or helper tests.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_derivation as vectors


def load(name):
    spec = importlib.util.spec_from_file_location(name, vectors.FIRMWARE / 'shared' / (name+'.py'))
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result)
    return result


def transaction():
    return dict(version=2, prevout=bytes.fromhex('11'*32+'03000000'), sequence=0x80000000,
                outputs=[(90000,b'\x00\x14'+bytes.fromhex('22'*20))], locktime=500000000)


def reference_tx(tx):
    from qsb2.tx import Tx, Input
    result = Tx(tx['version'],tx['locktime'])
    result.inputs = [Input(tx['prevout'][:32][::-1].hex(),int.from_bytes(tx['prevout'][32:],'little'),tx['sequence'])]
    result.outputs = list(tx['outputs'])
    return result


class CryptoTests(unittest.TestCase):
    def test_nonadjacent_and_cross_pool_duplicate_commitments_rejected(self):
        for legacy in (False, True):
            material, _ = self.material(legacy=legacy)
            material.commitments[-1][-1] = material.commitments[0][0]
            with self.assertRaisesRegex(ValueError, 'repeated vault commitment'):
                S.build(material)
        material, _ = self.material(legacy=True)
        material.aux_commitments[-1] = material.commitments[0][0]
        with self.assertRaisesRegex(ValueError, 'repeated vault commitment'):
            S.build(material)

    def test_commitment_dimensions_rejected_before_entry_iteration(self):
        class NoEntries(list):
            def __iter__(self):
                raise AssertionError('commitment comparison before shape rejection')
        for change in ('row-count', 'row-size', 'aux-size'):
            material, _ = self.material(legacy=True)
            material.commitments = [NoEntries(row) for row in material.commitments]
            if change == 'row-count':
                material.commitments.append(NoEntries([]))
            elif change == 'row-size':
                material.commitments[-1].append(b'x' * 20)
            else:
                material.aux_commitments.append(b'x' * 20)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'shape'):
                S.build(material)

    def test_commitment_type_length_der_and_aux_duplicate_rejected(self):
        der = bytes([48, 17, 2, 1, 1, 2, 12]) + b'\x01' * 12 + b'\x01'
        self.assertEqual(len(der), 20)
        self.assertTrue(D._strict_der(der))
        for value, reason in ((bytearray(20), 'twenty'), (b'x' * 19, 'twenty'), (der, 'DER')):
            material, _ = self.material(legacy=True)
            material.aux_commitments[-1] = value
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                S.build(material)
        material, _ = self.material(legacy=True)
        material.aux_commitments[-1] = material.aux_commitments[0]
        with self.assertRaisesRegex(ValueError, 'repeated vault commitment'):
            S.build(material)

    def test_symbolic_slots_across_chunks_and_capacity(self):
        expected = [('commit', 0, i) for i in range(700)]
        labels = S._Labels(expected, 700)
        self.assertEqual(list(labels), expected)
        self.assertTrue(all(len(chunk) <= 64 for chunk in labels.items.chunks))
        with self.assertRaisesRegex(ValueError, 'bound'):
            labels.append(('dummy', 1))
        self.assertEqual(labels.pop(), expected.pop())
        labels.remove(expected[63]); expected.pop(63)
        labels.append(('dummy', 1)); expected.append(('dummy', 1))
        self.assertEqual(list(labels), expected)
        self.assertEqual(labels.index(('commit', 0, 64)), 63)
        self.assertEqual(labels.first('commit', 0), 0)
        labels.clear()
        self.assertEqual(len(labels), 0)
        with self.assertRaisesRegex(ValueError, 'underflow'):
            labels.pop()

    def test_public_reconstruction_wipes_secrets_before_building(self):
        material, vector = self.material(legacy=True)
        original = S.build
        def checked(public, **kwargs):
            self.assertTrue(material.closed)
            self.assertTrue(all(not any(s) for row in material.scalars for s in row))
            self.assertTrue(all(not any(s) for s in material.auxiliary))
            self.assertFalse(any(material.cosigner))
            for field in ('scalars', 'auxiliary', 'cosigner'):
                self.assertFalse(hasattr(public, field))
            return original(public, **kwargs)
        with patch.object(D, 'derive', return_value=material), patch.object(S, 'build', side_effect=checked):
            layout = S.build_from_root(ROOT, bytes.fromhex(vector['coordinates_hex']))
        self.assertEqual(layout.script.hex(), vector['script_hex'])

    def material(self, legacy=False, profile=None, network='regtest'):
        vector = next(v for v in V['vectors'] if (v['construction']=='legacy') == legacy
                      and v['network']==network and (profile is None or v['profile']==profile))
        material = D.derive(ROOT,bytes.fromhex(vector['coordinates_hex']))
        self.addCleanup(material.close)
        return material,vector

    def test_all_26_scripts_and_all_suffix_digests(self):
        from qsb2 import script as reference_script
        for vector in V['vectors']:
            with self.subTest(network=vector['network'],profile=vector['profile']):
                material = D.derive(ROOT,bytes.fromhex(vector['coordinates_hex']))
                try:
                    # Script building must not materialize the full hex export:
                    # Legacy carries hundreds of commitments on a bounded heap.
                    with patch.object(D.Material, 'public_vault', side_effect=AssertionError('full public export during build')):
                        layout = S.build(material)
                    self.assertEqual(layout.script.hex(),vector['script_hex'])
                    projected = S.build_from_root(ROOT, bytes.fromhex(vector['coordinates_hex']))
                    self.assertEqual(projected.script, layout.script)
                    scratch = bytearray(10000)
                    rebuilt = S.build(material, scratch=scratch, expected_script=layout.script)
                    self.assertIs(rebuilt.script, layout.script)
                    scratch[:] = bytes(len(scratch))
                    self.assertEqual(rebuilt.script, layout.script)
                    with self.assertRaises(ValueError):
                        S.build(material, scratch=scratch, expected_script=layout.script[:-1]+b'\x00')
                    tx = transaction()
                    for sequence,locktime in ((0x80000000,500000000),(0xfffffffd,1036870911)):
                        tx.update(sequence=sequence,locktime=locktime)
                        oracle = reference_tx(tx)
                        self.assertEqual(C.serialize(tx),oracle.serialize())
                        if layout.construction == 'segwit-pins':
                            self.assertEqual(layout.script_pubkey,b'\x00\x20'+hashlib.sha256(layout.script).digest())
                            for start in layout.codes:
                                self.assertEqual(C.bip143_preimage(tx,layout.script[start:],100000),oracle.bip143_preimage(0,layout.script[start:],100000))
                        else:
                            self.assertEqual(layout.script_pubkey,layout.script)
                            for component,(start,end) in enumerate(layout.pairs):
                                dummies = [S.dummy_signature(i) for i in range(layout.subset_sizes[component-1])] if component else []
                                code = layout.script[start:]
                                for dummy in dummies:
                                    code = reference_script.find_and_delete(code,dummy)
                                code = reference_script.strip_separators(code)
                                self.assertEqual(C.legacy_preimage(tx,layout.script,start,dummies),oracle.legacy_preimage(0,code))
                                stripped = reference_script.strip_separators(layout.script[end:])
                                self.assertEqual(C.legacy_digest(tx,layout.script,end),oracle.legacy_digest(0,stripped).to_bytes(32,'big'))
                finally:
                    material.close()

    def test_native_borrowed_outputs_are_checked_byte_for_byte(self):
        for legacy in (False, True):
            material, _ = self.material(legacy)
            layout = S.build(material)
            tx = transaction()
            tx['outputs'].append((10000, layout.script_pubkey))
            raw = C.serialize(tx)
            view = memoryview(raw)[46:-4]
            with patch.object(C, 'outputs_bytes', side_effect=AssertionError('copied transaction outputs')):
                params = C.native_parameters(material, tx, 100000, layout, output_data=view, scratch=bytearray(10000))
            self.assertIs(params['outputs'], view)
            self.assertEqual(bytes(view), C.outputs_bytes(tx))
            for wrong in (bytes(view)[:-1], bytes(view)+b'x', bytes(view)[:-1]+bytes((view[-1]^1,))):
                with self.assertRaises(ValueError):
                    C.native_parameters(material, tx, 100000, layout, output_data=memoryview(wrong))
            with self.assertRaises(ValueError):
                C.native_parameters(material, tx, 100000, layout, output_data=bytearray(view))

    def test_streamed_legacy_digest_with_maximum_script_change(self):
        material, _ = self.material(True, 132)
        layout = S.build(material)
        self.assertEqual(len(layout.script), 10000)
        tx = transaction()
        tx['outputs'].append((10000, layout.script_pubkey))
        for start, end in layout.pairs:
            for offset in (start, end):
                for deleted in ((), (S.dummy_signature(0), S.dummy_signature(229))):
                    preimage = C.legacy_preimage(tx, layout.script, offset, deleted)
                    self.assertEqual(C.legacy_digest(tx, layout.script, offset, deleted),
                                     hashlib.sha256(hashlib.sha256(preimage).digest()).digest())
        self.assertEqual(C.serialize(tx), reference_tx(tx).serialize())

    def test_opcode_aware_deletions_separator_payloads_and_boundaries(self):
        signature = S.dummy_signature(0)
        embedded = b'\x01\xab'+S.push(signature)
        code = S.push(embedded)+bytes([S.SEP])+S.push(signature)+S.push(signature)+b'\x51'
        self.assertEqual(S.legacy_code(code,signatures=[signature]),S.push(embedded)+b'\x51')
        self.assertEqual(S.legacy_code(b'\x01\xab\xab'),b'\x01\xab')
        for malformed in (b'\x02\x01',b'\x4c',b'\x4d\x01',b'\x4e\x01\x00\x00'):
            with self.assertRaises(ValueError): list(S.instructions(malformed))
        with self.assertRaises(ValueError): S.legacy_code(code,1)
        for length in (252,253,254):
            body = b'\x61'*length
            expected = reference_tx(transaction()).legacy_preimage(0,body)
            self.assertEqual(C.legacy_preimage(transaction(),body),expected)

    def test_native_parameter_offsets_and_legacy_selection_independence(self):
        for legacy in (False,True):
            material,_ = self.material(legacy)
            layout = S.build(material)
            params = C.native_parameters(material,transaction(),100000)
            self.assertEqual(params['prevout'],transaction()['prevout'])
            self.assertEqual(params['outputs'],C.outputs_bytes(transaction()))
            self.assertIs(params['scalars'],material.scalars)
            if legacy:
                for entry,offset in enumerate(params['dummy_offsets']):
                    self.assertEqual(params['script'][offset:offset+10],S.push(S.dummy_signature(entry)))
                for pair,original in zip(params['starts'],layout.pairs):
                    for offset,start in zip(pair,original):
                        self.assertEqual(params['script'][offset:],S.legacy_code(layout.script,start))
                picks = [len(row)-1 for row in material.scalars]
                cursor = len(material.auxiliary)-1
                subsets = []
                for size in layout.subset_sizes:
                    subsets.append(list(range(cursor,cursor-size,-1))); cursor -= size
                selectors,labels = S.legacy_selectors(material,layout,picks,subsets)
                self.assertTrue(all(type(n) is int and n>=0 for n in selectors.values()))
                self.assertEqual(labels,layout.labels)
            else:
                self.assertEqual(params['starts'],layout.codes)
            bad = transaction();bad['sequence'] += 1
            with self.assertRaises(ValueError): C.native_parameters(material,bad,100000)

    def test_pin_counting_matches_reference_and_rejects_invalid_indices(self):
        from qsb2 import p2wsh_pins as ref
        rng = random.Random(178)
        for n,h,k,cutoff in ((79,9,4,120),(88,8,6,2)):
            for _ in range(150):
                entries = rng.sample(range(n),h)
                oracle = ref.picks(n,k,entries)
                if oracle is None:
                    with self.assertRaises(ValueError): C.pin_selection(n,k,entries)
                else:
                    indices,tags = C.pin_selection(n,k,entries)
                    self.assertEqual((indices,tags),oracle)
                    self.assertEqual(C.arrangements(n,k,entries,tags,cutoff)>cutoff,ref.arrangements(n,h,k,entries,tags)>cutoff)
        with self.assertRaises(ValueError): C.pin_selection(79,4,[True,2])

    def test_full_profile_completion_matches_native_fixture_and_consensus(self):
        fixture = json.loads(Path(__file__).with_name('crypto-v1-spends.json').read_text())
        self.assertEqual(fixture['companion_commit'],vectors.PIN)
        self.assertEqual(len(fixture['cases']),2)
        for case in fixture['cases']:
            with self.subTest(construction=case['construction']):
                material = D.derive(ROOT,bytes.fromhex(case['coordinates']))
                try:
                    tx=load('pqsb_psbt').parse_unsigned(bytes.fromhex(case['transaction']))
                    claim = copy.deepcopy(case['claim'])
                    claim['digests'] = [tuple(bytes.fromhex(d) for d in pair) for pair in claim['digests']]
                    completed = C.complete(material,tx,case['amount'],claim)
                    self.assertEqual(completed['raw'].hex(),case['reference_raw'])
                    self.assertEqual(S.build(material).script.hex(),case['reference_script'])
                    if CONSENSUS:
                        script = S.build(material).script_pubkey
                        self.consensus(script,case['amount'],completed['raw'],True)
                        mutated = dict(completed['tx']); mutated['outputs'] = [(89999,mutated['outputs'][0][1])]
                        bad = C.serialize(mutated,completed['script_sig'],completed['witness'])
                        self.consensus(script,case['amount'],bad,False)
                    changed = copy.deepcopy(claim)
                    changed['digests'][0] = (bytes(32),changed['digests'][0][1])
                    with self.assertRaises(ValueError): C.complete(material,tx,case['amount'],changed)
                    changed = copy.deepcopy(claim)
                    entry,sign = changed['picks'][0]; changed['picks'][0] = (entry,-sign)
                    with self.assertRaises(ValueError): C.complete(material,tx,case['amount'],changed)
                    if case['construction']=='legacy':
                        changed = copy.deepcopy(claim); changed['subsets'][1][0] = changed['subsets'][0][0]
                        with self.assertRaises(ValueError): C.complete(material,tx,case['amount'],changed)
                finally:
                    material.close()

    def consensus(self, script, amount, raw, expected):
        response = subprocess.run([CONSENSUS],input=f'{script.hex()} {amount} {raw.hex()} 0\n',
                                  text=True,capture_output=True,check=True,timeout=30)
        self.assertEqual(response.stdout.strip(),str(int(expected)),response.stderr)

    def test_exact_gate_boundaries_four_checks_and_false_claim_rejection(self):
        from qsb2 import predicate as pr
        material,_ = self.material()
        scalar = material.scalars[0][0]
        s = int.from_bytes(scalar,'big')
        for length in (55,56,57,58,59):
            low,high = 1 << (8*(length-28)-9),(1 << (8*(length-28)-1))-1
            for target in (low-1,low,high,high+1):
                for sign in (-1,1):
                    z1 = 123456789
                    z0 = (z1+(target-sign*s)*pr.K) % pr.N
                    args = (NATIVE,z0.to_bytes(32,'big'),z1.to_bytes(32,'big'),scalar,sign,length,material.commitments[0][0],False)
                    if low<=target<=high:
                        short,a,opening,b = C._gate(*args)
                        self.assertEqual(len(short),length)
                        self.assertEqual((short,a,b),pr.items(z0,z1,s,sign))
                        with patch.object(NATIVE,'verify_sig',return_value=False):
                            with self.assertRaises(ValueError): C._gate(*args)
                    else:
                        with self.assertRaises(ValueError): C._gate(*args)
        claim = dict(locktime=500000000,sequence=0x80000000,picks=[(0,1)]*9,subsets=[],digests=[(bytes(32),bytes(32))]*9)
        with self.assertRaises(ValueError): C.complete(material,transaction(),100000,claim)
        for key,value in (('locktime',True),('sequence',0xffffffff)):
            bad = copy.deepcopy(claim); bad[key]=value
            with self.assertRaises(ValueError): C.complete(material,transaction(),100000,bad)


def native_shim():
    from qsb2 import ecc,predicate,legacy
    def verify(pub,der,digest):
        parsed = ecc.parse_der(der+b'\x01')
        return bool(parsed and ecc.verify(ecc.decompress(pub),int.from_bytes(digest,'big'),parsed[0],parsed[1]))
    return types.SimpleNamespace(
        gate_items=lambda z0,z1,s,e: predicate.items(int.from_bytes(z0,'big'),int.from_bytes(z1,'big'),int.from_bytes(s,'big'),e),
        verify_sig=verify,
        dummy_recover=lambda dummy,digest: legacy._dummy_key(dummy,int.from_bytes(digest,'big')),
        cosign=lambda secret,digest: ecc.der(*ecc.sign(int.from_bytes(secret,'big'),int.from_bytes(digest,'big'))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion',required=True)
    parser.add_argument('--consensus-verifier',help='explicit built qsb_verify/libbitcoinconsensus executable')
    parser.add_argument('--simulator',help='native MicroPython binary including _pqsb_engine helpers')
    args = parser.parse_args()
    CONSENSUS = args.consensus_verifier
    if CONSENSUS and not Path(CONSENSUS).is_file():
        raise SystemExit('consensus verifier missing')
    app,V,P = vectors.fixtures(args.companion)
    D = vectors.load_firmware(app)
    D.ngu.hash.sha256d = lambda raw: hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    ROOT = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
    NATIVE = native_shim()
    try:
        with patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii'),_pqsb_engine=NATIVE):
            S = load('pqsb_script')
            with patch.dict(sys.modules,pqsb_script=S):
                C = load('pqsb_crypto')
                result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CryptoTests))
        if result.wasSuccessful() and args.simulator:
            cases = json.loads(Path(__file__).with_name('crypto-v1-spends.json').read_text())['cases']
            with tempfile.TemporaryDirectory(prefix='pqsb-public-crypto-') as folder:
                bundle = Path(folder) / 'checks.jsonl'
                with bundle.open('w') as stream:
                    stream.write(json.dumps(dict(root=V['root_hex']))+'\n')
                    for vector in V['vectors']:
                        material = D.derive(ROOT,bytes.fromhex(vector['coordinates_hex']))
                        try:
                            layout = S.build(material)
                            digests = []
                            tx = transaction()
                            for sequence,locktime in ((0x80000000,500000000),(0xfffffffd,1036870911)):
                                tx.update(sequence=sequence,locktime=locktime)
                                if layout.construction=='segwit-pins':
                                    digests.extend(C.bip143_digest(tx,layout.script[start:],100000).hex() for start in layout.codes)
                                else:
                                    for component,(start,end) in enumerate(layout.pairs):
                                        deleted=[S.dummy_signature(i) for i in range(layout.subset_sizes[component-1])] if component else []
                                        digests.append(C.legacy_digest(tx,layout.script,start,deleted).hex())
                                        digests.append(C.legacy_digest(tx,layout.script,end).hex())
                            native=C.native_parameters(material,transaction(),100000)
                            row=dict(coords=vector['coordinates_hex'],script_hash=vector['script_sha256'],digests=digests,
                                     native_script_hash=hashlib.sha256(native['script']).hexdigest())
                            for case in cases:
                                if case['coordinates']==vector['coordinates_hex']:
                                    row['case']={k:case[k] for k in ('claim','reference_raw','transaction')}
                            stream.write(json.dumps(row)+'\n')
                        finally:
                            material.close()
                subprocess.run([str(Path(args.simulator).resolve()),str(Path(__file__).with_name('crypto_sim.py')),
                                str(bundle),str(vectors.FIRMWARE/'shared')],check=True)
        print('Consensus: REQUIRED and checked' if CONSENSUS else 'Consensus: NOT requested')
        raise SystemExit(not result.wasSuccessful())
    finally:
        D.blank_object(ROOT)
