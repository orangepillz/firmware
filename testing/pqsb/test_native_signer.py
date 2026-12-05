#!/usr/bin/env python3
"""Opt-in real MicroPython search and independent consensus verification.

PUBLIC fixture seed only; SE/flash are explicit models, not physical hardware.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--simulator', required=True)
    parser.add_argument('--consensus-verifier', required=True)
    parser.add_argument('--heap', default='512K')
    parser.add_argument('--construction', choices=('segwit-pins', 'legacy', 'both'), default='both')
    args = parser.parse_args()
    firmware = Path(__file__).resolve().parents[2]
    simulator = str(Path(args.simulator).resolve())
    verifier = str(Path(args.consensus_verifier).resolve())
    constructions = ('segwit-pins', 'legacy') if args.construction == 'both' else (args.construction,)
    with tempfile.TemporaryDirectory(prefix='pqsb-native-signer-') as directory:
        for construction in constructions:
            prefix = Path(directory) / construction
            subprocess.run([simulator, '-X', 'heapsize='+args.heap,
                            str(Path(__file__).with_name('signer_sim.py')),
                            str(firmware/'shared'), str(prefix), construction], check=True)
            funding = prefix.with_suffix('.funding').read_bytes()
            # Independently parse the fixture's single empty-script input/output.
            assert funding[:5] == b'\x02\x00\x00\x00\x01'
            assert funding[41:42] == b'\x00' and funding[46:47] == b'\x01'
            amount = int.from_bytes(funding[47:55], 'little')
            first, offset = funding[55], 56
            if first < 253:
                length = first
            else:
                width = {253: 2, 254: 4, 255: 8}[first]
                length = int.from_bytes(funding[offset:offset+width], 'little')
                offset += width
            assert offset+length+4 == len(funding)
            script = funding[offset:offset+length]
            raw = prefix.with_suffix('.tx').read_bytes()
            response = subprocess.run([verifier], input=f'{script.hex()} {amount} {raw.hex()} 0\n',
                                      text=True, capture_output=True, check=True)
            assert response.stdout.strip() == '1', response.stdout + response.stderr
            assert b'\x22'*20 in raw
            altered = raw.replace(b'\x22'*20, b'\x23'*20, 1)
            response = subprocess.run([verifier], input=f'{script.hex()} {amount} {altered.hex()} 0\n',
                                      text=True, capture_output=True, check=True)
            assert response.stdout.strip() == '0', response.stdout + response.stderr
            print('PASS consensus and altered-recipient rejection:', construction)


if __name__ == '__main__':
    main()
