#!/usr/bin/env python3
"""Generate PUBLIC test inputs for the opt-in probe. Never fund these keys."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[2] / 'tools/pqsb'))
import reference


def fixture_header():
    lock = reference.fixture_lock('segwit-pins', 80)
    tx = reference.fixture_tx()
    values = {'fixture_prefix0': tx.bip143_preimage(0, lock.script[lock.codes[1]:], 100_000)[:-8],
              'fixture_prefix1': tx.bip143_preimage(0, lock.script, 100_000)[:-8],
              'fixture_public_scalars': b''.join(s.to_bytes(32, 'big') for s in lock.s)}
    result = ['/* GENERATED PUBLIC NONPRODUCTION FIXTURE. NEVER FUND. */',
              '/* PQSB reference: ' + reference.REFERENCE_COMMIT + ' */',
              '#ifndef PQSB_PUBLIC_FIXTURE_H', '#define PQSB_PUBLIC_FIXTURE_H', '#include <stdint.h>']
    for name, value in values.items():
        result.append('static const uint8_t ' + name + '[] = {')
        for offset in range(0, len(value), 16):
            result.append('    ' + ','.join('0x%02x' % x for x in value[offset:offset + 16]) + ',')
        result.append('};')
    result += ['#define FIXTURE_POOL_SIZE 79', '#define FIXTURE_D 56', '#endif', '']
    return '\n'.join(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check', action='store_true')
    group.add_argument('--write', action='store_true')
    args = parser.parse_args()
    reference.load_reference(args.reference)
    path = ROOT / 'public_fixture.h'
    expected = fixture_header()
    if args.write:
        path.write_text(expected)
    elif path.read_text() != expected:
        raise SystemExit('public_fixture.h differs from pinned deterministic fixture')


if __name__ == '__main__':
    main()
