"""Bounded harness cleanup, using owned dummy processes and no Bitcoin node."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest

from recovery_support import IsolatedCore


class HarnessTests(unittest.TestCase):
    def test_unsupported_version_rejected_before_starting_a_wallet(self):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name('test_regtest_flow.py')),
            '--companion', 'unused', '--consensus-verifier', 'unused', '--derivation-version', '9'],
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn('--derivation-version', result.stderr)
        self.assertIn('invalid choice', result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'POSIX process termination semantics')
    def test_hung_rpc_and_ignored_terminate_reach_bounded_kill(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            cli = folder/'bitcoin-cli'
            cli.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(60)\n')
            cli.chmod(0o700)
            core = IsolatedCore(folder, folder/'unused')
            core.port = 1
            core.RPC_TIMEOUT = core.STOP_TIMEOUT = core.SHUTDOWN_TIMEOUT = .1
            core.KILL_TIMEOUT = 2
            core.log = tempfile.TemporaryFile(mode='w+')
            closed = []
            core.rpc = types.SimpleNamespace(close=lambda: closed.append(True))
            core.process = subprocess.Popen([sys.executable, '-c',
                "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                "print('ready',flush=True);time.sleep(60)"], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(core.process.stdout.readline().strip(), 'ready')
                with self.assertRaises(subprocess.TimeoutExpired): core.call('getblockchaininfo')
                start = time.monotonic()
                core.__exit__(None, None, None)
                self.assertLess(time.monotonic()-start, 3)
                self.assertEqual(core.process.returncode, -signal.SIGKILL)
                self.assertEqual(closed, [True])
                self.assertTrue(core.log.closed)
            finally:
                if core.process.poll() is None:
                    core.process.kill(); core.process.wait(timeout=2)
                core.process.stdout.close()
                core.log.close()

    def test_missing_node_executable_closes_opened_log(self):
        with tempfile.TemporaryDirectory() as directory:
            core = IsolatedCore(Path(directory), Path(directory)/'node')
            with self.assertRaises(FileNotFoundError): core.__enter__()
            self.assertTrue(core.log.closed)


if __name__ == '__main__':
    unittest.main(verbosity=2)
