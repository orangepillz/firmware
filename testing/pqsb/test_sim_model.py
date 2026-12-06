"""Explicit simulator model tests; no secure-element or physical flash claim."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

MODEL = Path(__file__).resolve().parents[2] / 'unix/variant/sim_pqsb.py'


class SimulatorModelTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.previous = os.getcwd()
        os.chdir(self.directory.name)
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(os.chdir, self.previous)
        self.modules = patch.dict(sys.modules)
        self.modules.start()
        self.addCleanup(self.modules.stop)

    def load(self):
        state = types.SimpleNamespace(num_fails=0, attempts_left=13)
        def gate(method, buf, arg):
            if method == 18 and arg == 2:
                state.num_fails = state.num_fails+1 if buf == b'wrong' else 0
                return -112 if buf == b'wrong' else 0
            return 99
        sys.modules['ckcc'] = types.SimpleNamespace(SE_STATE=state, gate=gate)
        spec = importlib.util.spec_from_file_location('test_pqsb_model', MODEL)
        model = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(model)
        return model, state

    def test_counter_success_failure_restart_and_passthrough(self):
        model, state = self.load()
        self.assertEqual(model.gate(18, b'good', 2), 0)
        self.assertEqual(model.gate(18, b'wrong', 2), -112)
        self.assertEqual((model.counter, state.num_fails), (2, 1))
        model, state = self.load()
        self.assertEqual((model.counter, state.num_fails), (2, 1))
        buf = bytearray(4)
        self.assertEqual(model.gate(21, buf, 3), 0)
        self.assertEqual(buf, b'\x02\x00\x00\x00')
        self.assertEqual(model.gate(18, b'good', 0), 99)
        self.assertEqual(model.counter, 2)
        self.assertEqual(model.gate(18, b'good', 2), 0)
        self.assertEqual((model.counter, state.num_fails), (3, 0))

    def test_flash_streaming_bounds_and_persistence(self):
        model, _ = self.load()
        flash = sys.modules['_pqsb_journal']
        self.assertEqual(flash.read(0, 0, 16), b'\xff'*16)
        chunks = [(0, b'h'*32), (32, b'p'*(65536-40)), (65528, b'm'*8)]
        sys.modules['pqsb_journal'] = types.SimpleNamespace(_physical_chunks=lambda _: iter(chunks))
        flash.commit_compact(1, b'public model intent')
        self.assertEqual(flash.read(1, 65528, 8), b'm'*8)
        self.load()
        self.assertEqual(sys.modules['_pqsb_journal'].read(1, 0, 32), b'h'*32)
        for slot, offset, length in ((2, 0, 1), (0, -1, 1), (1, 65530, 8)):
            with self.assertRaises(ValueError):
                flash.read(slot, offset, length)
        with self.assertRaises(ValueError):
            flash.commit(0, b'too short')

    def test_malformed_existing_state_fails_closed(self):
        Path('pqsb-model-counter.txt').write_text('1 2')
        with self.assertRaises(ValueError):
            self.load()
        Path('pqsb-model-counter.txt').write_text('1 0')
        Path('pqsb-model-slot0.bin').write_bytes(b'torn')
        with self.assertRaises(ValueError):
            self.load()


class SimulatorStartupTests(unittest.TestCase):
    def test_initial_socket_refusal_retries_but_other_errors_do_not(self):
        spec=importlib.util.spec_from_file_location('q_helper',Path(__file__).with_name('q_simulator.py'))
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        for message,expected in (('Cannot connect to simulator. Is it running?',2),('USB session failure',1)):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                device=Mock();client=Mock(side_effect=[RuntimeError(message),device])
                process=Mock(pid=424242);process.poll.return_value=None
                q=helper.QSimulator('python',Path(directory)/'sim.log');q.wait=Mock()
                with patch.dict(sys.modules,{'ckcc.client':types.SimpleNamespace(ColdcardDevice=client)}), \
                        patch.object(helper.subprocess,'Popen',return_value=process), \
                        patch.object(Path,'exists',return_value=True), \
                        patch.object(Path,'unlink'), patch.object(helper.time,'sleep'), \
                        patch.object(helper.os,'killpg'):
                    if expected==2:
                        with q: self.assertIs(q.device,device)
                        device.close.assert_called_once()
                    else:
                        with self.assertRaisesRegex(RuntimeError,'USB session failure'):q.__enter__()
                    self.assertEqual(client.call_count,expected)


if __name__ == '__main__':
    unittest.main()
