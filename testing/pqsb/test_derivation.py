#!/usr/bin/env python3
"""Public compromised C0 vectors; CPython shim tests the actual firmware module.

Run: python testing/pqsb/test_derivation.py --companion /path/to/pqsb
The shim is test-only. MicroPython native ngu is separately exercised by
--simulator /path/to/coldcard-mpy, using derivation_sim.py.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

# Sole-v1 protocol fixture bytes at the reviewed companion merge.
PIN = '9c1ce3377684ed201f8484942a4f521a90852c14'
HASHES = {'derivation-v1-vectors.json': 'd726382fa5e774ec890214d8ca78c089255b5984b4f1c054483844a605c4c8e7', 'public-v1-vectors.json': '21644539a438bea3cf88c2ebda57a45f57bcb53ba354747961f7a451c1248cdd'}
FIRMWARE = Path(__file__).resolve().parents[2]


def fixtures(companion):
    base = Path(companion).resolve()
    app = base / 'pqai-btc-everything' / 'implementation-app'
    subprocess.run(['git', '-C', str(base), 'cat-file', '-e', PIN + '^{commit}'], check=True, capture_output=True)
    result = []
    for name, digest in HASHES.items():
        rel = 'pqai-btc-everything/implementation-app/tests/coldcard/' + name
        pinned = subprocess.check_output(['git', '-C', str(base), 'show', PIN + ':' + rel])
        current = (app / 'tests' / 'coldcard' / name).read_bytes()
        if hashlib.sha256(pinned).hexdigest() != digest or current != pinned:
            raise ValueError('companion fixture does not match pinned protocol: ' + name)
        result.append(json.loads(current))
    return app, result[0], result[1]


def load_firmware(app):
    sys.path.insert(0, str(app))
    from qsb2 import ecc
    class HDNode:
        def from_chaincode_privkey(self, chain, scalar):
            assert chain == bytes(32)
            self.scalar = bytearray(scalar)
            return self
        def pubkey(self):
            return ecc.compress(ecc.mul(int.from_bytes(self.scalar, 'big')))
        def blank(self):
            if hasattr(self, 'scalar'):
                self.scalar[:] = bytes(len(self.scalar))
    def blank(value):
        # CPython cannot safely overwrite immutable bytes; device stash can.
        if isinstance(value, bytearray):
            value[:] = bytes(len(value))
        elif value is not None and not isinstance(value, bytes):
            value.blank()
    shim = types.SimpleNamespace(
        hmac=types.SimpleNamespace(hmac_sha512=lambda k, m: hmac.digest(k, m, 'sha512')),
        hash=types.SimpleNamespace(sha256s=lambda x: hashlib.sha256(x).digest(),
            hash160=lambda x: hashlib.new('ripemd160', hashlib.sha256(x).digest()).digest()),
        hdnode=types.SimpleNamespace(HDNode=HDNode))
    spec = importlib.util.spec_from_file_location('pqsb_derive', FIRMWARE / 'shared' / 'pqsb_derive.py')
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, ngu=shim, stash=types.SimpleNamespace(blank_object=blank),
                    ubinascii=__import__('binascii')):
        spec.loader.exec_module(module)
    return module


class DerivationTests(unittest.TestCase):
    def test_all_26_secret_public_tag_and_script_vectors(self):
        from qsb2.coldcard.public import reconstruct_public, parse_public, encode_public
        root = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        self.assertIsInstance(root, bytearray)
        self.assertEqual(root.hex(), V['root_hex'])
        self.assertEqual(len(V['vectors']), 26)
        for vector, public in zip(V['vectors'], P):
            with self.subTest(network=vector['network'], profile=vector['profile']):
                coords = D.encode_coordinates(vector['network'], vector['construction'], vector['profile'],
                                              bytes.fromhex(vector['account']), vector['role'], vector['index'])
                self.assertEqual(coords.hex(), vector['coordinates_hex'])
                self.assertEqual(D.wallet_tag(root, coords).hex(), vector['wallet_tag'])
                material = D.derive(root, coords)
                try:
                    self.assertEqual([[x.hex() for x in row] for row in material.scalars], vector['scalars'])
                    self.assertEqual([x.hex() for x in material.auxiliary], vector['auxiliary'])
                    self.assertEqual(material.cosigner.hex(), vector['cosigner'])
                    batch = material.public_batch(purpose='allocated')
                    self.assertEqual(batch, public)
                    self.assertEqual(reconstruct_public(parse_public(encode_public(batch)))[0]['script'], vector['script_hex'])
                finally:
                    material.close()
                self.assertTrue(all(not any(x) for row in material.scalars for x in row))
                self.assertTrue(all(not any(x) for x in material.auxiliary))
                self.assertFalse(any(material.cosigner))
                with self.assertRaises(ValueError):
                    material.public_batch(purpose='allocated')
        D.blank_object(root)
        self.assertFalse(any(root))

    def test_boundaries_domains_sha1_der_and_rejection(self):
        account = D.enumerable_account(0)
        self.assertEqual(account.hex(), V['vectors'][0]['account'])
        root = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        receive = D.encode_coordinates('regtest', 'segwit-pins', 64, account, 'receive', 0)
        change = D.encode_coordinates('regtest', 'segwit-pins', 64, account, 'change', (1 << 64)-1)
        self.assertEqual(D.wallet_tag(root, receive), D.wallet_tag(root, change))
        for size in (0, 1, 55, 56, 63, 64, 73):
            data = bytes(range(size))
            self.assertEqual(D._sha1_opening(data), hashlib.sha1(data).digest())
        self.assertTrue(D._strict_der(bytes.fromhex('300602010102010101')))
        self.assertFalse(D._strict_der(bytes.fromhex('300602018002010101')))
        for index in (-1, 1 << 64, True):
            with self.assertRaises(ValueError):
                D.encode_coordinates('regtest', 'segwit-pins', 64, account, 'receive', index)
        for seed in (b'', bytes(63), bytes(65)):
            with self.assertRaises(ValueError):
                D.root_from_binary_seed(seed)
        for epoch in (-1, 1 << 32, True):
            with self.assertRaises(ValueError):
                D.enumerable_account(epoch)
        bad = bytearray(receive); bad[0] = 1
        with self.assertRaises(ValueError):
            D.derive(root, bad)
        stream = D._Stream(root, receive, b'test')
        try:
            self.assertEqual(stream.uniform(1), 0)
            with patch.object(D, 'MAX_ATTEMPTS', 3), patch.object(stream, 'read', return_value=bytearray(b'\xff')):
                # A new buffer per rejection, since production wipes it.
                with patch.object(stream, 'read', side_effect=lambda n: bytearray(b'\xff')):
                    with self.assertRaises(RuntimeError):
                        stream.uniform(3)
        finally:
            stream.close()
            D.blank_object(root)
        self.assertFalse(any(stream.block))

    def test_legacy_strict_der_and_duplicate_rejection(self):
        root = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        vector = next(v for v in V['vectors'] if v['construction'] == 'legacy')
        coords = bytes.fromhex(vector['coordinates_hex'])
        structural_der = bytes.fromhex('3011020101020c') + bytes([1]) * 12 + b'\x01'
        self.assertEqual(len(structural_der), 20)
        self.assertTrue(D._strict_der(structural_der))
        original = D._commit_scalar
        first_row_size = D.LEGACY[vector['profile']][3][0]
        first = None
        calls = 0
        def reject_twice(value, legacy):
            nonlocal first, calls
            calls += 1
            actual = original(value, legacy)
            if calls == 1:
                return structural_der
            if calls == 2:
                first = actual
            if calls in (3, first_row_size + 3):
                return first   # same-row then cross-row accepted scalar
            return actual
        auxiliary_calls = 0
        first_auxiliary = None
        original_aux = D._commit_aux
        def auxiliary_collision(value):
            nonlocal auxiliary_calls, first_auxiliary
            auxiliary_calls += 1
            if auxiliary_calls == 1:
                return first   # auxiliary collision with scalar pool
            if auxiliary_calls == 3:
                return first_auxiliary
            actual = original_aux(value)
            if auxiliary_calls == 2:
                first_auxiliary = actual
            return actual
        try:
            with patch.object(D, '_commit_scalar', side_effect=reject_twice), patch.object(D, '_commit_aux', side_effect=auxiliary_collision):
                material = D.derive(root, coords)
            try:
                commitments = [v for row in material.commitments for v in row] + material.aux_commitments
                self.assertEqual(len(set(commitments)), len(commitments))
                self.assertNotIn(structural_der, commitments)
                self.assertEqual(calls, sum(map(len, material.scalars)) + 3)
                self.assertEqual(auxiliary_calls, len(material.auxiliary) + 2)
                self.assertNotEqual(material.scalars[0][0].hex(), vector['scalars'][0][0])
                self.assertNotEqual(material.auxiliary[0].hex(), vector['auxiliary'][0])
            finally:
                material.close()
        finally:
            D.blank_object(root)

    def test_invalid_coordinates_are_rejected_before_derivation(self):
        root = bytearray(64)
        for encoded in (47, None, [], bytes(46), bytes(48)):
            with self.assertRaises(ValueError):
                D.derive(root, encoded)
        values = ['main', 'segwit-pins', 64, bytes(32), 'receive', 0]
        for offset, invalid in ((0, 'testnet'), (1, 'other'), (2, True), (2, 65),
                                (3, bytes(31)), (4, 'other'), (5, 1 << 64)):
            candidate = values[:]
            candidate[offset] = invalid
            with self.assertRaises(ValueError):
                D.encode_coordinates(*candidate)
        self.assertEqual(root, bytearray(64))

    def test_partial_derivation_is_cleared_on_failure(self):
        root = D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
        coords = bytes.fromhex(V['vectors'][0]['coordinates_hex'])
        objects = []
        original = D.Material
        def capture(*args):
            result = original(*args)
            objects.append(result)
            return result
        commit = D._commit_scalar
        calls = 0
        def fail(value, legacy):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise RuntimeError('injected')
            return commit(value, legacy)
        try:
            with patch.object(D, 'Material', side_effect=capture), patch.object(D, '_commit_scalar', side_effect=fail):
                with self.assertRaisesRegex(RuntimeError, 'injected'):
                    D.derive(root, coords)
            self.assertTrue(objects[0].closed)
            self.assertEqual(len(objects[0].scalars[0]), 2)
            self.assertTrue(all(not any(x) for x in objects[0].scalars[0]))
        finally:
            D.blank_object(root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion', required=True)
    parser.add_argument('--simulator')
    args = parser.parse_args()
    app, V, P = fixtures(args.companion)
    D = load_firmware(app)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DerivationTests))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.simulator:
        # Stream compact public expected digests one vector at a time, so the
        # simulator doesn't need to retain 26 entire secret/public JSON fixtures.
        with tempfile.TemporaryDirectory(prefix='pqsb-public-vectors-') as folder:
            bundle = Path(folder) / 'vectors.jsonl'
            with bundle.open('w') as out:
                out.write(json.dumps(dict(seed=V['binary_seed_hex'], root=V['root_hex'])) + '\n')
                for vector, batch in zip(V['vectors'], P):
                    secret = hashlib.sha256()
                    for row in vector['scalars']:
                        for item in row:
                            secret.update(bytes.fromhex(item))
                    for item in vector['auxiliary']:
                        secret.update(bytes.fromhex(item))
                    secret.update(bytes.fromhex(vector['cosigner']))
                    visible = hashlib.sha256()
                    vault = batch['vaults'][0]
                    for item in (batch['wallet_id'], vault['cosigner']):
                        visible.update(bytes.fromhex(item))
                    for row in vault['scalar_commitments']:
                        for item in row:
                            visible.update(bytes.fromhex(item))
                    for item in vault['auxiliary_commitments']:
                        visible.update(bytes.fromhex(item))
                    out.write(json.dumps(dict(coords=vector['coordinates_hex'], tag=vector['wallet_tag'],
                                              secret=secret.hexdigest(), public=visible.hexdigest())) + '\n')
            subprocess.run([str(Path(args.simulator).resolve()), str(FIRMWARE / 'testing/pqsb/derivation_sim.py'),
                            str(bundle), str(FIRMWARE / 'shared')], check=True)
