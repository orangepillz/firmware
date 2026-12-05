#!/usr/bin/env python3
"""Native feasibility tests using PUBLIC deterministic fixtures only, never real keys."""
import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import platform
import random
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[2] / 'tools/pqsb'))
import reference
import generate_fixture


class HashState(c.Structure):
    _fields_ = [('H', c.c_uint32 * 8), ('partial', c.c_uint8 * 64),
                ('blocks', c.c_uint32), ('npartial', c.c_size_t)]


class State(c.Structure):
    _fields_ = [('prefix', HashState * 2), ('pool', (c.c_uint32 * 8) * 88),
                ('cursor', c.c_uint32), ('pool_len', c.c_uint32), ('D', c.c_uint32),
                ('hits', c.c_uint64)]


def scalar_bytes(value):
    return value.to_bytes(32, 'big')


class NativeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from qsb2 import predicate
        cls.oracle = predicate
        extension = 'dylib' if sys.platform == 'darwin' else 'so'
        cls.lib = lib = c.CDLL(str(ROOT / 'build' / ('libprototype.' + extension)))
        lib.pqsb_predicate.argtypes = [c.c_char_p, c.c_char_p, c.c_char_p, c.c_uint]
        lib.prototype_bytes.restype = c.c_size_t
        lib.prototype_init.argtypes = [c.POINTER(State), c.c_char_p, c.c_size_t, c.c_char_p,
                                      c.c_size_t, c.c_char_p, c.c_uint, c.c_uint]
        lib.prototype_step.argtypes = [c.POINTER(State), c.c_uint]
        lib.prototype_clear.argtypes = [c.POINTER(State)]
        if c.sizeof(State) != lib.prototype_bytes():
            raise RuntimeError('ctypes test structure does not match native ABI')
        cls.lock = reference.fixture_lock('segwit-pins', 80)
        tx = reference.fixture_tx()
        cls.prefixes = [tx.bip143_preimage(0, cls.lock.script[cls.lock.codes[i]:], 100_000)[:-8]
                        for i in (1, 0)]
        cls.pool = b''.join(map(scalar_bytes, cls.lock.s))

    def init(self, state, n=79, D=56, len0=None):
        p0, p1 = self.prefixes
        return self.lib.prototype_init(c.byref(state), p0, len(p0) if len0 is None else len0,
                                       p1, len(p1), self.pool, n, D)

    def state(self, D=56):
        state = State()
        self.assertEqual(self.init(state, D=D), 0)
        return state

    def compare(self, z0, z1, s, D):
        got = self.lib.pqsb_predicate(scalar_bytes(z0), scalar_bytes(z1), scalar_bytes(s), D)
        self.assertEqual(got, self.oracle.sign_of(z0, z1, s, D), (z0, z1, s, D))

    def test_exact_length_boundaries(self):
        rng = random.Random(9815)
        for D in range(30, 60):
            low, high = self.oracle.bounds(D)
            for s in [1, self.oracle.N - 1, *[rng.randrange(1, self.oracle.N) for _ in range(10)]]:
                for folded in [0, low - 1, low, low + 1, high - 1, high, high + 1,
                               self.oracle.N - low, self.oracle.N - high, self.oracle.N - 1]:
                    for sign in (1, -1):
                        z0 = ((folded - sign * s) * self.oracle.K) % self.oracle.N
                        self.compare(z0, 0, s, D)

    def test_random_and_modular_boundaries(self):
        rng = random.Random(9816)
        for _ in range(10_000):
            self.compare(rng.getrandbits(256), rng.getrandbits(256),
                         rng.randrange(1, self.oracle.N), rng.randrange(30, 60))
        for z0 in (0, self.oracle.N - 1, self.oracle.N, 2**256 - 1):
            for z1 in (0, self.oracle.N - 1, self.oracle.N, 2**256 - 1):
                for s in (1, self.oracle.N - 1):
                    self.compare(z0, z1, s, 59)

    def test_invalid_predicate_inputs(self):
        for D in (0, 29, 60, 2**32 - 1):
            self.assertEqual(self.lib.pqsb_predicate(scalar_bytes(0), scalar_bytes(0), scalar_bytes(1), D), -2)
        for s in (0, self.oracle.N, 2**256 - 1):
            self.assertEqual(self.lib.pqsb_predicate(scalar_bytes(0), scalar_bytes(0), scalar_bytes(s), 59), -2)

    def test_compiled_public_fixture(self):
        self.assertEqual((ROOT / 'public_fixture.h').read_text(), generate_fixture.fixture_header())

    def test_split_cancel_resume_and_clear(self):
        whole, split = self.state(59), self.state(59)
        self.assertEqual(self.lib.prototype_step(c.byref(whole), 64), 64)
        self.assertEqual(self.lib.prototype_step(c.byref(split), 17), 17)
        saved = bytes(split)
        self.assertEqual(self.lib.prototype_step(c.byref(split), 0), 0)
        self.assertEqual(bytes(split), saved)
        # Stopping between batches is cancellation; resume the unchanged state.
        for invalid in (65, 2**32 - 1):
            self.assertEqual(self.lib.prototype_step(c.byref(split), invalid), -1)
            self.assertEqual(bytes(split), saved)
        self.assertEqual(self.lib.prototype_step(c.byref(split), 47), 47)
        self.assertEqual(bytes(split), bytes(whole))
        self.lib.prototype_clear(c.byref(split))
        self.assertEqual(bytes(split), bytes(c.sizeof(State)))
        self.assertEqual(self.lib.prototype_step(c.byref(split), 1), -1)

    def test_cursor_exhaustion(self):
        state = self.state()
        state.cursor = (1 << 29) - 1
        self.assertEqual(self.lib.prototype_step(c.byref(state), 64), 1)
        self.assertEqual(state.cursor, 1 << 29)
        final = bytes(state)
        self.assertEqual(self.lib.prototype_step(c.byref(state), 1), 0)
        self.assertEqual(bytes(state), final)
        state.cursor += 1
        final = bytes(state)
        self.assertEqual(self.lib.prototype_step(c.byref(state), 1), -1)
        self.assertEqual(bytes(state), final)

    def test_invalid_state_and_initialization(self):
        for field, values in [('pool_len', (0, 89, 2**32 - 1)), ('D', (0, 29, 60))]:
            for value in values:
                state = self.state()
                setattr(state, field, value)
                saved = bytes(state)
                self.assertEqual(self.lib.prototype_step(c.byref(state), 1), -1)
                self.assertEqual(bytes(state), saved)
        for kwargs in ({'n': 0}, {'n': 89}, {'D': 29}, {'D': 60}, {'len0': 10001}):
            state = self.state()
            self.assertEqual(self.init(state, **kwargs), -1)
            self.assertEqual(bytes(state), bytes(c.sizeof(State)))
        state = State()
        self.assertEqual(self.init(state, n=1), 0)
        self.assertEqual(self.lib.prototype_step(c.byref(state), 1), 1)
        # Test the maximum count using a separate 88-entry public fixture.
        lock = reference.fixture_lock('segwit-pins', 95)
        p0, p1 = self.prefixes
        pool = b''.join(map(scalar_bytes, lock.s))
        self.assertEqual(self.lib.prototype_init(c.byref(state), p0, len(p0), p1, len(p1), pool, 88, 55), 0)
        self.assertEqual(self.lib.prototype_step(c.byref(state), 1), 1)
        for bad_scalar in (0, self.oracle.N, 2**256 - 1):
            self.assertEqual(self.lib.prototype_init(c.byref(state), p0, len(p0), p1, len(p1),
                                                     scalar_bytes(bad_scalar), 1, 55), -1)
            self.assertEqual(bytes(state), bytes(c.sizeof(State)))

    def test_bip143_first_gate_against_reference(self):
        state = self.state(59)
        self.assertEqual(self.lib.prototype_step(c.byref(state), 64), 64)
        hits = 0
        for cursor in range(64):
            tail = (500_000_000 + cursor).to_bytes(4, 'little') + b'\x01\0\0\0'
            digests = [int.from_bytes(hashlib.sha256(hashlib.sha256(p + tail).digest()).digest(), 'big')
                       for p in self.prefixes]
            hits += sum(self.oracle.sign_of(*digests, s, 59) != 0 for s in self.lock.s)
        self.assertEqual(state.hits, hits)
        self.assertEqual(state.cursor, 64)


def benchmark():
    test = NativeTest()
    state = test.state()
    start = time.perf_counter()
    maximum = 0.0
    for _ in range(10_000):
        before = time.perf_counter()
        test.assertEqual(test.lib.prototype_step(c.byref(state), 64), 64)
        maximum = max(maximum, time.perf_counter() - before)
    elapsed = time.perf_counter() - start
    result = dict(scope='HOST ONLY; first gate, not complete search or signing',
                  platform=platform.platform(), python=platform.python_version(),
                  reference_commit=reference.REFERENCE_COMMIT, state_bytes_host=c.sizeof(State),
                  nonces=state.cursor, seconds=elapsed, nonces_per_second=state.cursor / elapsed,
                  maximum_batch_seconds=maximum, batch_limit=64, pool_size=79, D=56)
    (ROOT / 'build/host-measurement.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, type=Path)
    parser.add_argument('--benchmark', action='store_true', help='record host-only first-gate throughput')
    args = parser.parse_args()
    reference.load_reference(args.reference)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(NativeTest))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.benchmark:
        benchmark()


if __name__ == '__main__':
    main()
