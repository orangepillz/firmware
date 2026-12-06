#!/usr/bin/env python3
"""Public fixture facade tests; optional pinned companion public-import checks.

Run with --companion /path/to/pqsb. Test-only coordination doubles never create
real signing authority; commit() below models the separate fresh-PIN transition.
"""
import argparse
import copy
import importlib.util
from pathlib import Path
import sys
import subprocess
import tempfile
import json
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_derivation as vectors


def module(name):
    spec = importlib.util.spec_from_file_location(name, vectors.FIRMWARE / 'shared' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


class WalletTests(unittest.TestCase):
    def setUp(self):
        self.roots = []
        self.master = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        def active():
            value = bytearray(self.master)
            self.roots.append(value)
            return value
        self.root_patch = patch.dict(sys.modules, ngu=D.ngu,
            stash=types.SimpleNamespace(blank_object=D.blank_object), ubinascii=__import__('binascii'),
            pqsb_derive=D, pqsb_context=types.SimpleNamespace(root_for_active=active))
        self.root_patch.start(); self.addCleanup(self.root_patch.stop)
        self.journal = module('pqsb_journal')
        self.journal_patch = patch.dict(sys.modules, pqsb_journal=self.journal)
        self.journal_patch.start(); self.addCleanup(self.journal_patch.stop)
        uid, epoch = bytes(range(12)), 7
        account = D.enumerable_account(0)
        coords = D.encode_coordinates('regtest', 'segwit-pins', 64, account, 'receive', 0)
        state, self.wid = self.journal.enroll(self.journal.provision(bytes(32),epoch), uid, epoch, 'regtest', 'segwit-pins', 64,
                                            0,D.wallet_tag(self.master, coords),D.wallet_tag(self.master, coords))
        class Manager:
            pending = None
            busy = False
            def __init__(inner): inner.state = state
            def current(inner): return types.SimpleNamespace(state=copy.deepcopy(inner.state))
            def prepare_state(inner, candidate): inner.pending = copy.deepcopy(candidate)
            def commit(inner):
                assert inner.pending is not None
                inner.state, inner.pending = inner.pending, None
        self.manager = Manager()
        self.manager_patch = patch.dict(sys.modules, pqsb_authority=types.SimpleNamespace(coordinator=lambda: self.manager,require_provenance=lambda state:None))
        self.manager_patch.start(); self.addCleanup(self.manager_patch.stop)
        self.policy_patch=patch.dict(sys.modules,pqsb_policy=module('pqsb_policy'));self.policy_patch.start();self.addCleanup(self.policy_patch.stop)
        self.wallet = module('pqsb_wallet')
        self.addCleanup(lambda: D.blank_object(self.master))

    def assert_wiped(self):
        self.assertTrue(self.roots)
        self.assertTrue(all(not any(v) for v in self.roots))

    def allocate(self, count=1, role='receive'):
        indices = self.wallet.prepare_allocate(self.wid, role, count)
        self.manager.commit()
        return indices

    def test_preparation_requires_separate_commit_before_public_export(self):
        original = copy.deepcopy(self.manager.state)
        self.assertEqual(self.wallet.prepare_allocate(self.wid.hex(), 'receive', 2), [0, 1])
        self.assertEqual(self.manager.state, original)
        with self.assertRaises(ValueError):
            self.wallet.export_batch(self.wid, 'receive', [0])
        with self.assertRaises(ValueError):
            self.wallet.prepare_allocate(self.wid, 'receive', 1)
        self.manager.commit()
        self.assertEqual(self.wallet.accounts()[0]['allocated_receive'], 2)
        batch = self.wallet.export_batch(self.wid, 'receive', [1, 0])
        self.assertEqual([v['index'] for v in batch['vaults']], ['0', '1'])
        self.assert_wiped()

    def test_exact_readonly_export_and_companion_import(self):
        from qsb2.coldcard.public import parse_public, encode_public, reconstruct_public
        self.allocate(2)
        state = copy.deepcopy(self.manager.state)
        first = self.wallet.export_batch(self.wid, 'receive', [0, 1])
        again = self.wallet.export_batch(self.wid.hex(), 'receive', [1, 0])
        self.assertEqual(first, again)
        self.assertEqual(self.manager.state, state)
        self.assertIsNone(self.manager.pending)
        parsed = parse_public(encode_public(first))
        public_fixture = next(b for b in P if b['wallet_id'] == self.wid.hex())
        self.assertEqual(first['vaults'][0], public_fixture['vaults'][0])
        funding = reconstruct_public(parsed)
        self.assertEqual(len(funding), 2)
        self.assertTrue(all(item['address'].startswith('bcrt1') for item in funding))
        self.assertNotEqual(funding[0]['script_pubkey'], funding[1]['script_pubkey'])
        self.assertEqual(set(first['vaults'][0]), {'role', 'index', 'cosigner', 'scalar_commitments', 'auxiliary_commitments'})
        self.assert_wiped()

    def test_all_profiles_public_batches_and_spent_funding_reexport(self):
        from qsb2.coldcard.public import parse_public, encode_public
        for expected in P:
            with self.subTest(network=expected['network'], profile=expected['profile']):
                self.manager.state, wid = self.journal.enroll(self.journal.provision(bytes(32),7), bytes(range(12)), 7,
                    expected['network'], expected['construction'], expected['profile'], 0,bytes.fromhex(expected['wallet_tag']),bytes.fromhex(expected['wallet_tag']))
                self.wallet.prepare_allocate(wid, 'receive', 1)
                self.manager.commit()
                # A spent vault may still re-export its public funding batch,
                # but its committed spend-enabling result must not leak here.
                batch = self.wallet.export_batch(wid, 'receive', [0])
                self.assertEqual(batch, expected)
                self.assertEqual(parse_public(encode_public(batch)), expected)
                self.assertNotIn('NO_SPEND_RESULT_EXPORT', repr(batch))
        self.assert_wiped()

    def test_other_active_passphrase_unknown_wallet_and_unallocated_rejected(self):
        self.allocate()
        self.master[0] ^= 1
        self.assertEqual(self.wallet.accounts(), [])
        for operation in (lambda: self.wallet.prepare_allocate(self.wid, 'receive'),
                          lambda: self.wallet.export_batch(self.wid, 'receive', [0])):
            with self.assertRaises(ValueError): operation()
        self.master[0] ^= 1
        for wid, role, indices in ((bytes(32), 'receive', [0]), (self.wid, 'change', [0]),
                                   (self.wid, 'receive', [1])):
            with self.assertRaises(ValueError):
                self.wallet.export_batch(wid, role, indices)
        self.assert_wiped()

    def test_malformed_requests_capacity_and_root_cleanup_on_error(self):
        for count in (0, 17, True, -1, '1'):
            with self.assertRaises(ValueError): self.wallet.prepare_allocate(self.wid, 'receive', count)
        self.allocate(16)
        with self.assertRaises(ValueError): self.wallet.prepare_allocate(self.wid, 'change', 1)
        for indices in ([], [0, 0], [True], [-1], [1 << 64], list(range(17)), '0'):
            with self.assertRaises(ValueError): self.wallet.export_batch(self.wid, 'receive', indices)
        for wid in (True, self.wid.hex().upper(), '00', bytes(31)):
            with self.assertRaises(ValueError): self.wallet.export_batch(wid, 'receive', [0])
        for role in (True, 0, 'unknown'):
            with self.assertRaises(ValueError): self.wallet.export_batch(self.wid, role, [0])
        with patch.object(D, 'derive', side_effect=RuntimeError('injected derivation failure')):
            with self.assertRaises(RuntimeError): self.wallet.export_batch(self.wid, 'receive', [0])
        self.assert_wiped()

    def test_material_closed_if_public_export_raises(self):
        self.allocate()
        material = D.derive(self.master, self.manager.state['accounts'][0]['context'] + bytes(9))
        with patch.object(D, 'derive', return_value=material), patch.object(material, 'public_batch', side_effect=RuntimeError('public failure')):
            with self.assertRaises(RuntimeError): self.wallet.export_batch(self.wid, 'receive', [0])
        self.assertTrue(material.closed)
        self.assertFalse(any(material.cosigner))
        self.assertTrue(all(not any(v) for row in material.scalars for v in row))
        self.assert_wiped()


NATIVE = r"""
import sys, ngu, uctypes, json
from ubinascii import unhexlify
shared, fixture_file = sys.argv[1:]
sys.path.insert(0, shared)
source = open(shared + '/stash.py').read()
ns = {'ngu': ngu, 'uctypes': uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')], ns)
blank = ns['blank_object']
sys.modules['stash'] = type('Stash', (), {'blank_object': staticmethod(blank)})
with open(fixture_file) as stream:
    fixture = json.load(stream)
root = bytearray(unhexlify(fixture['root']))
issued_roots = []
def active():
    value = bytearray(root)
    issued_roots.append(value)
    return value
sys.modules['pqsb_context'] = type('Context', (), {'root_for_active': staticmethod(active)})
import pqsb_derive as d
import pqsb_journal as j
uid, epoch = bytes(range(12)), 7
coords = d.encode_coordinates('regtest', 'segwit-pins', 64, d.enumerable_account(0), 'receive', 0)
state, wid = j.enroll(j.provision(bytes(32),epoch), uid, epoch, 'regtest', 'segwit-pins', 64, 0,d.wallet_tag(root, coords),d.wallet_tag(root, coords))
class Manager:
    pending = None
    busy = False
    def current(self):
        return j.Snapshot(0, epoch, b'', state)
    def prepare_state(self, candidate):
        self.pending = candidate
manager = Manager()
sys.modules['pqsb_authority'] = type('Authority', (), {'coordinator': staticmethod(lambda: manager),'require_provenance':staticmethod(lambda state: None)})
import pqsb_wallet as wallet
assert wallet.prepare_allocate(wid, 'receive', 1) == [0]
try:
    wallet.export_batch(wid, 'receive', [0])
    raise AssertionError('uncommitted export')
except ValueError:
    pass
state, manager.pending = manager.pending, None
batch = wallet.export_batch(wid, 'receive', [0])
assert batch == fixture['batch']
assert wallet.export_batch(wid, 'receive', [0]) == batch
root[0] ^= 1
assert wallet.accounts() == []
assert all(not any(value) for value in issued_roots)
blank(root)
print('PASS: native wallet facade allocation gate/public batch/read-only repeat/context isolation')
"""

class PurposeTests(unittest.TestCase):
    def setUp(self):
        WalletTests.setUp(self)
        self.master=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']),version=1)
        def active(version=1):
            self.assertEqual(version,1)
            value=bytearray(self.master);self.roots.append(value);return value
        self.context=types.SimpleNamespace(root_for_active=active)
        self.patch=patch.dict(sys.modules,pqsb_context=self.context);self.patch.start();self.addCleanup(self.patch.stop)
        def require(state):
            if 'provenance' not in state:raise ValueError('no provenance')
        sys.modules['pqsb_authority'].require_provenance=require
        policy=module('pqsb_policy')
        self.policy_patch=patch.dict(sys.modules,pqsb_policy=policy);self.policy_patch.start();self.addCleanup(self.policy_patch.stop)
        coords=D.encode_coordinates('regtest','segwit-pins',64,bytes(32),'receive',0,version=1)
        tag=D.wallet_tag(self.master,coords)
        self.manager.state,self.wid=self.journal.enroll(self.journal.provision(bytes(32),7),bytes(range(12)),7,'regtest','segwit-pins',64,0,tag,tag)
        self.wallet=module('pqsb_wallet')
    def test_public_purpose_and_version_match_companion(self):
        from qsb2.coldcard.public import parse_public,encode_public
        self.assertEqual(self.wallet.accounts()[0]['derivation_version'],1)
        self.assertEqual(self.wallet.prepare_allocate(self.wid,'receive'),[0]);self.manager.commit()
        batch=self.wallet.export_batch(self.wid,'receive',[0])
        self.assertEqual((batch['version'],batch['purpose']),(1,'allocated'))
        self.assertEqual(parse_public(encode_public(batch)),batch)
        self.assertTrue(all(not any(r) for r in self.roots))
    def test_spent_or_missing_provenance_never_exports_allocated(self):
        self.wallet.prepare_allocate(self.wid,'receive');self.manager.commit()
        self.manager.state['vaults'][0]['state']=1
        with self.assertRaises(ValueError):self.wallet.export_batch(self.wid,'receive',[0])
        del self.manager.state['provenance']
        with self.assertRaises(ValueError):self.wallet.export_batch(self.wid,'receive',[0])
    def test_frozen_discovery_namespace_cannot_allocate(self):
        self.manager.state=self.journal.freeze_allocations(self.manager.state)
        with self.assertRaises(ValueError):self.wallet.prepare_allocate(self.wid,'receive')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion', required=True)
    parser.add_argument('--simulator')
    args = parser.parse_args()
    app, V, P = vectors.fixtures(args.companion)
    D = vectors.load_firmware(app)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(WalletTests), unittest.defaultTestLoader.loadTestsFromTestCase(PurposeTests)]))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.simulator:
        with tempfile.TemporaryDirectory(prefix='pqsb-public-wallet-') as folder:
            script, fixture = Path(folder) / 'native_wallet.py', Path(folder) / 'public_fixture.json'
            script.write_text(NATIVE)
            fixture.write_text(json.dumps(dict(root=V['root_hex'], batch=next(b for b in P if b['network'] == 'regtest' and b['construction'] == 'segwit-pins' and b['profile'] == 64))))
            subprocess.run([str(Path(args.simulator).resolve()), str(script), str(vectors.FIRMWARE / 'shared'), str(fixture)], check=True)
