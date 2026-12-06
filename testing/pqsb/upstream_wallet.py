#!/usr/bin/env python3
"""Run unchanged upstream BIP39 tests with one owned disposable Q simulator."""
import argparse
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from recovery_support import git_metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--simulator-binary', type=Path)
    parser.add_argument('--sim-python', default=sys.executable)
    parser.add_argument('--pytest-python', default=sys.executable)
    parser.add_argument('--secp-library', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pytest-child', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--socket', help=argparse.SUPPRESS)
    args = parser.parse_args()
    firmware, output = args.firmware.resolve(), args.output.resolve()
    if args.pytest_child:
        # The pinned SDK is named ckcc, while the upstream test suite also uses
        # ckcc_protocol. Preserve identical module/exception identities.
        if importlib.util.find_spec('ckcc_protocol') is None:
            for name in ('', '.protocol', '.constants', '.client'):
                sys.modules['ckcc_protocol' + name] = importlib.import_module('ckcc' + name)
        os.environ['PYSECP_SO'] = str(args.secp_library.resolve())
        # Cache the correct pinned library before upstream conftest installs its
        # Intel-macOS fallback path. No test assertions or firmware are changed.
        import pysecp256k1
        import pytest
        os.chdir(firmware / 'testing')
        sys.path.insert(0, str(firmware / 'testing'))
        raise SystemExit(pytest.main([
            '-q', '--headless', '--Q', '--sim-socket', args.socket,
            'test_bip39pw.py', '-k', 'b9p_vectors or b9p_basic',
            '--junitxml=' + str(output / 'junit.xml'),
        ]))
    if args.simulator_binary is None:
        parser.error('--simulator-binary is required')
    binary = args.simulator_binary.resolve()
    output.mkdir(parents=True, exist_ok=False)
    os.environ['COLDCARD_SIM_BINARY'] = str(binary)
    os.environ['COLDCARD_SIM_HEAP'] = '512k'
    sys.path.insert(0, str(firmware / 'testing/pqsb'))
    from q_simulator import QSimulator
    started = time.monotonic()
    with QSimulator(args.sim_python, output / 'simulator.log', ['--set', 'chain=XTN']) as q:
        # Transfer sole client ownership to pytest, never connect a second client.
        q.device.close()
        q.device = None
        command = [args.pytest_python, str(Path(__file__).resolve()), '--pytest-child',
                   '--firmware', str(firmware), '--secp-library', str(args.secp_library.resolve()),
                   '--output', str(output), '--socket', str(q.socket)]
        with (output / 'pytest.log').open('w') as log:
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                env=dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'), timeout=600)
    evidence = dict(returncode=result.returncode, elapsed_seconds=time.monotonic() - started,
        heap='512k',
        binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        scope='Unchanged upstream BIP39 tests; package/library environment adapters; modeled Q only')
    evidence.update(git_metadata(firmware, 'firmware'))
    (output / 'evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps(evidence))
    raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
