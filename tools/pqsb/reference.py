#!/usr/bin/env python3
"""Offline protocol reference harness. NOT a wallet or a production signer."""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
from unittest.mock import patch

REFERENCE_COMMIT = '944bc932151ea61bfd4774b6855a36a2b96b62bb'
ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'testing/pqsb/reference-v1.json'


def load_reference(path):
    if sys.version_info < (3, 12):
        raise RuntimeError('the pinned PQSB reference requires Python 3.12 or later')
    path = Path(path).resolve()
    def git(*args):
        return subprocess.check_output(['git', '-C', str(path), *args], text=True).strip()
    if git('rev-parse', 'HEAD') != REFERENCE_COMMIT:
        raise ValueError('PQSB reference commit does not match the pin')
    if git('status', '--porcelain', '--untracked-files=no'):
        raise ValueError('PQSB reference has modified tracked files')
    app = path / 'pqai-btc-everything/implementation-app'
    # Refuse untracked Python modules that could shadow the pinned implementation.
    untracked = git('ls-files', '--others', '--', str(app / 'qsb2'))
    if any(Path(name).suffix in ('.py', '.so', '.pyd') for name in untracked.splitlines()):
        raise ValueError('PQSB reference has untracked importable code in qsb2')
    sys.path.insert(0, str(app))
    for name in ('p2wsh_pins', 'legacy_four', 'tx', 'script', 'model', 'check'):
        module = importlib.import_module('qsb2.' + name)
        if Path(module.__file__).resolve().parent != app / 'qsb2':
            raise ValueError('a different qsb2 implementation was already imported')
    return app


def fixture_lock(kind, level):
    """Predictable PUBLIC TEST randomness. Never import this into firmware/tooling."""
    from qsb2 import p2wsh_pins, legacy_four
    rng = random.Random(f'COLDCARD PQSB NONPRODUCTION FIXTURE v1/{kind}/{level}')
    with patch('secrets.SystemRandom', return_value=rng), \
         patch('secrets.randbelow', side_effect=rng.randrange), \
         patch('os.urandom', side_effect=lambda n: bytes(rng.randrange(256) for _ in range(n))):
        return (p2wsh_pins.PinLock if kind == 'segwit-pins' else legacy_four.Lock).level(level)


def fixture_tx():
    from qsb2.tx import Tx, Input
    tx = Tx(2, 500_000_000)
    tx.inputs = [Input('11' * 32, 3, 0x80000001)]
    tx.outputs = [(99_000, bytes.fromhex('0014' + '22' * 20))]
    return tx


def snapshot():
    from qsb2 import p2wsh_pins, legacy_four, script, tx as transactions
    tx = fixture_tx()
    records = {}
    for kind, levels in [('segwit-pins', p2wsh_pins.LEVELS), ('legacy', legacy_four.LEVELS)]:
        for level in levels:
            lock = fixture_lock(kind, level)
            item = dict(script_sha256=hashlib.sha256(lock.script).hexdigest(),
                        script_bytes=len(lock.script), operations=lock.ops(), lengths=list(lock.D),
                        commitments_sha256=hashlib.sha256(b''.join(lock.coms)).hexdigest())
            if kind == 'segwit-pins':
                item.update(pins=lock.k, separators=lock.codes,
                            digests=[f'{d:064x}' for d in lock.digests(tx, 100_000)],
                            mainnet_address=transactions.p2wsh_address('main', lock.script),
                            regtest_address=transactions.p2wsh_address('regtest', lock.script))
            else:
                item.update(separators=lock.seps,
                            scalar_commitments_sha256=hashlib.sha256(b''.join(c for v in lock.scoms for c in v)).hexdigest(),
                            # Legacy nonce component: separators must be removed from scriptCode.
                            nonce_digests=[f'{tx.legacy_digest(0, script.strip_separators(lock.script[at:])):064x}'
                                           for at in lock.seps[0]])
            records[f'{kind}/{level}'] = item
    return dict(schema=1, warning='PUBLIC DETERMINISTIC NONPRODUCTION FIXTURES; NEVER FUND',
                reference_commit=REFERENCE_COMMIT, transaction_hex=tx.serialize().hex(),
                transaction_id=tx.txid(), locks=records)


def public_case(app, prefix):
    from qsb2.tx import parse_tx
    funding_hex = (app / 'mainnet' / (prefix + '-funding.hex')).read_text().strip()
    spend_hex = (app / 'mainnet' / (prefix + '-spend.hex')).read_text().strip()
    return parse_tx(bytes.fromhex(funding_hex)), parse_tx(bytes.fromhex(spend_hex))


def verify_consensus(app, funding, spend, expected):
    """Explicit verifier requirement; an unavailable library is never a passing check."""
    binary = app / 'verifier/target/release/qsb_verify'
    if not binary.is_file():
        raise RuntimeError('consensus verifier missing; build verifier with cargo build --release --locked')
    amount, spk = funding.outputs[spend.inputs[0].vout]
    result = subprocess.run([str(binary)], input=f'{spk.hex()} {amount} {spend.serialize().hex()} 0\n',
                            capture_output=True, text=True, check=True, timeout=30)
    if result.stdout.strip() != str(int(expected)):
        raise AssertionError(f'consensus verdict: expected {expected}, got {result.stdout!r}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, type=Path)
    parser.add_argument('--consensus', action='store_true', help='require built libbitcoinconsensus verifier')
    parser.add_argument('--emit-fixtures', type=Path, help='write candidate golden vectors for review; does not test')
    args = parser.parse_args()
    app = load_reference(args.reference)
    if args.emit_fixtures:
        # Exclusive creation prevents an accidental replacement of reviewed vectors.
        with args.emit_fixtures.open('x') as out:
            json.dump(snapshot(), out, indent=2)
            out.write('\n')
        return
    os.environ['PQSB_REFERENCE'] = str(args.reference.resolve())
    os.environ['PQSB_CONSENSUS'] = '1' if args.consensus else '0'
    import unittest
    # This runner binds the pristine upstream reference, not the companion fork.
    # Device/companion suites have separate explicit fixture and runtime setup.
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'testing/pqsb'), pattern='test_reference.py')
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print('Consensus: required (see test results)' if args.consensus else 'Consensus: NOT requested; model checks only')
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
