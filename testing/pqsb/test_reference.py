"""Offline contract tests; only public transactions and unsafe deterministic test keys."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import struct
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/pqsb'))
import reference
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ctransaction import CTransaction, hash256
from serialize import ser_string


class ReferenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.environ.get('PQSB_REFERENCE')
        if not source:
            raise RuntimeError('set PQSB_REFERENCE to the pinned external checkout')
        cls.app = reference.load_reference(source)
        from qsb2 import p2wsh_pins, script, model, tx
        cls.pins, cls.script, cls.model, cls.tx = p2wsh_pins, script, model, tx

    def test_pin_rejects_wrong_commit_and_dirty_tree(self):
        for results in [('0' * 40,), (reference.REFERENCE_COMMIT, ' M qsb2/tx.py'),
                        (reference.REFERENCE_COMMIT, '', 'qsb2/untracked.py')]:
            with patch('reference.subprocess.check_output', side_effect=results), self.assertRaises(ValueError):
                reference.load_reference(os.environ['PQSB_REFERENCE'])

    def test_all_parameter_vectors(self):
        expected = json.loads(reference.FIXTURES.read_text())
        # JSON roundtrip normalizes tuples in the generated structure.
        self.assertEqual(expected, json.loads(json.dumps(reference.snapshot())))
        self.assertEqual(len(expected['locks']), 13)

    def test_commitments_and_networks(self):
        lock = reference.fixture_lock('segwit-pins', 80)
        for opening, commitment in zip(lock.openings, lock.coms):
            digest = hashlib.new('ripemd160', hashlib.sha256(opening).digest()).digest()
            self.assertEqual(digest, commitment)
        for network in ('main', 'regtest'):
            address = self.tx.p2wsh_address(network, lock.script)
            self.assertEqual(self.tx.script_of_address(address, network), b'\x00\x20' + hashlib.sha256(lock.script).digest())
            wrong = 'main' if network == 'regtest' else 'regtest'
            with self.assertRaises(ValueError):
                self.tx.script_of_address(address, wrong)

    def test_coldcard_transaction_serialization(self):
        # Existing Coldcard test serializers provide an independent implementation.
        for prefix in ('pins-88-1', 'legacy-124-1'):
            for tx in reference.public_case(self.app, prefix):
                raw = tx.serialize()
                cc = CTransaction()
                cc.deserialize(io.BytesIO(raw))
                self.assertEqual(cc.serialize_with_witness(), raw)
                self.assertEqual(cc.serialize_without_witness(), tx.serialize(False))

    def test_digests_against_coldcard_primitives(self):
        tx = reference.fixture_tx()
        cc = CTransaction()
        cc.deserialize(io.BytesIO(tx.serialize()))
        lock = reference.fixture_lock('segwit-pins', 80)
        for position in lock.codes:
            code = lock.script[position:]
            # BIP143 SIGHASH_ALL, independently assembled from Coldcard's objects.
            fields = [struct.pack('<i', cc.nVersion),
                      hash256(b''.join(item.prevout.serialize() for item in cc.vin)),
                      hash256(b''.join(struct.pack('<I', item.nSequence) for item in cc.vin)),
                      cc.vin[0].prevout.serialize(), ser_string(code), struct.pack('<q', 100_000),
                      struct.pack('<I', cc.vin[0].nSequence),
                      hash256(b''.join(item.serialize() for item in cc.vout)),
                      struct.pack('<II', cc.nLockTime, 1)]
            self.assertEqual(int.from_bytes(hash256(b''.join(fields)), 'big'),
                             tx.bip143_digest(0, code, 100_000))
        legacy = reference.fixture_lock('legacy', 124)
        for positions in legacy.seps:
            for position in positions:
                code = self.script.strip_separators(legacy.script[position:])
                signing = CTransaction(cc)
                signing.vin[0].scriptSig = code
                digest = hash256(signing.serialize_without_witness() + struct.pack('<I', 1))
                self.assertEqual(int.from_bytes(digest, 'big'), tx.legacy_digest(0, code))

    def test_segwit_public_script_rebuild(self):
        funding, spend = reference.public_case(self.app, 'pins-88-1')
        witness = spend.inputs[0].witness
        code = witness[-1]
        limits, count, pins = self.pins.LEVELS[88]
        pushes = list(self.script.parse(code))
        commitments = [self.script.push_value(*item) for item in pushes[:count]][::-1]
        pubkey = self.script.push_value(*pushes[-2])
        self.assertEqual(self.pins.script_of(commitments, pubkey, limits, pins), code)
        self.assertEqual(funding.outputs[spend.inputs[0].vout][1], b'\x00\x20' + hashlib.sha256(code).digest())
        self.assertEqual(self.model.p2wsh_relay_rules(witness), [])
        groups, cursor = {}, 1
        for position in reversed(range(len(limits))):
            length = 6 if position < pins else 5
            groups[position] = witness[cursor:cursor + length]
            cursor += length
        self.assertEqual(cursor, len(witness) - 1)
        pool, entries, tags = list(range(count)), [], []
        for position in range(len(limits)):
            group = groups[position]
            index = int.from_bytes(group[-1], 'little')
            entries.append(pool.pop(index))
            self.assertEqual(len(group[-5]), limits[position])
            self.assertEqual(self.script.hash160(group[-3]), commitments[entries[-1]])
            if position < pins:
                tags.append(pool.pop(index + position))
                self.assertEqual(hashlib.new('ripemd160', group[0]).digest(), commitments[tags[-1]])
        self.assertEqual(self.pins.arrangements(count, len(limits), pins, entries, tags), 120)

    def judge(self, funding, spend, legacy, expected):
        amount, output = funding.outputs[spend.inputs[0].vout]
        if legacy:
            code = output
            stack = [self.script.push_value(*item) for item in self.script.parse(spend.inputs[0].script_sig)]
        else:
            code = spend.inputs[0].witness[-1]
            stack = spend.inputs[0].witness[:-1]
        good, why, _ = self.model.run(code, stack, spend, 0, amount, legacy=legacy)
        self.assertEqual(good, expected, why)
        if os.environ.get('PQSB_CONSENSUS') == '1':
            reference.verify_consensus(self.app, funding, spend, expected)

    def test_public_valid_and_mutated_spends(self):
        for prefix, legacy in [('pins-88-1', False), ('legacy-124-1', True)]:
            funding, spend = reference.public_case(self.app, prefix)
            with self.subTest(construction=prefix, mutation='none'):
                self.assertEqual(spend.inputs[0].txid, funding.txid())
                raw = (self.app / 'mainnet' / (prefix + '-spend.hex')).read_text().strip()
                self.assertEqual(spend.serialize().hex(), raw)
                self.judge(funding, spend, legacy, True)
            for mutation in ('amount', 'recipient', 'outpoint', 'sequence', 'locktime', 'signature'):
                changed = copy.deepcopy(spend)
                if mutation == 'amount':
                    value, script = changed.outputs[0]
                    changed.outputs[0] = (value - 1, script)
                elif mutation == 'recipient':
                    value, script = changed.outputs[0]
                    changed.outputs[0] = (value, script[:-1] + bytes([script[-1] ^ 1]))
                elif mutation == 'outpoint':
                    changed.inputs[0].txid = '00' * 32
                elif mutation == 'sequence':
                    changed.inputs[0].sequence ^= 1
                elif mutation == 'locktime':
                    changed.locktime ^= 1
                elif legacy:
                    original = changed.inputs[0].script_sig
                    changed.inputs[0].script_sig = original[:-2] + bytes([original[-2] ^ 1]) + original[-1:]
                else:
                    original = changed.inputs[0].witness[0]
                    changed.inputs[0].witness[0] = original[:-2] + bytes([original[-2] ^ 1]) + original[-1:]
                with self.subTest(construction=prefix, mutation=mutation):
                    self.judge(funding, changed, legacy, False)

    def test_segwit_pin_index_and_opening_mutations(self):
        funding, spend = reference.public_case(self.app, 'pins-88-1')
        witness = spend.inputs[0].witness
        pin_index = next(i for i, value in enumerate(witness[:-1]) if len(value) == 32)
        for index in (pin_index, pin_index + 3, pin_index + 5):
            changed = copy.deepcopy(spend)
            value = changed.inputs[0].witness[index]
            changed.inputs[0].witness[index] = bytes([value[0] ^ 1]) + value[1:] if value else b'\x01'
            with self.subTest(witness_index=index):
                self.judge(funding, changed, False, False)

    def test_consensus_requirement_fails_closed(self):
        funding, spend = reference.public_case(self.app, 'pins-88-1')
        with patch.object(Path, 'is_file', return_value=False), self.assertRaises(RuntimeError):
            reference.verify_consensus(self.app, funding, spend, True)


if __name__ == '__main__':
    unittest.main()
