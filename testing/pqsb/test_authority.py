"""Actual coordinator and central PIN wrappers against explicit SE/flash models.

This is fault/model evidence, not physical SE or flash qualification.
"""
import ast
import hashlib
import hmac
import importlib
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'shared'))

def blank(value):
    if isinstance(value, bytearray): value[:] = bytes(len(value))

ngu = types.SimpleNamespace(hash=types.SimpleNamespace(sha256s=lambda v: hashlib.sha256(v).digest()),
    hmac=types.SimpleNamespace(hmac_sha256=lambda k,v: hmac.digest(k,v,'sha256'),
                              hmac_sha512=lambda k,v: hmac.digest(k,v,'sha512')))
sys.modules.update(ngu=ngu, stash=types.SimpleNamespace(blank_object=blank), ubinascii=__import__('binascii'))
import pqsb_derive as D
import pqsb_journal as J
import pqsb_authority as A

UID = bytes(range(12))
KEY = b'k' * 32
ACTIVE = b'a' * 64

class Flash:
    def __init__(self): self.slots = [b'\xff' * J.SIZE] * 2; self.commits = 0
    def read(self, slot, offset=0, length=J.SIZE): return self.slots[slot][offset:offset+length]
    def commit(self, slot, image): self.slots[slot] = image; self.commits += 1

class Session:
    is_secondary = False
    delta = False
    flags = (0, 0)
    success = True
    tmp_value = None
    hobbled_mode = False
    def fetch(self,bypass_tmp=False):return bytearray(b'\x80'+bytes(71))
    def is_successful(self): return self.success
    def is_deltamode(self): return self.delta
    def get_tc_values(self): return self.flags

class AuthorityTests(unittest.TestCase):
    def setUp(self):
        J._last_attempt = None
        self.flash = Flash()
        self.counter = self.epoch = 7
        self.is_blank = False
        self.keys = []
        self.session = Session()
        self.c = A.Coordinator(self.flash, UID, self.probe, self.key)
        self.context = patch.dict(sys.modules, pincodes=types.SimpleNamespace(pa=self.session),pqsb_context=types.SimpleNamespace(root_for_active=lambda version=1: bytearray(ACTIVE),source_matches_primary=lambda:True,primary_source_binding=lambda:bytearray(b's'*32),_source_binding=lambda encoded:bytearray(b's'*32)))
        self.context.start(); self.addCleanup(self.context.stop)
    def probe(self): return self.counter, self.epoch, self.is_blank
    def key(self, uid):
        self.assertEqual(uid, UID)
        value = bytearray(KEY); self.keys.append(value); return value
    def login(self):
        token = self.c.before()
        self.counter += 32; self.epoch = self.counter
        self.c.after(token, self.session, True)
        return token
    def enroll(self):
        self.login()
        self.assertTrue(self.c.normal)
        self.assertEqual(self.flash.commits, 0)
        self.c._prepare_generated_seed(self.session.fetch());self.login()
        self.c.prepare_enrollment('regtest', 'segwit-pins', 80)
        self.login()
        current = self.c.current()
        return current, J.wallet_id(current.state['accounts'][0])
    def test_enroll_allocate_authorize_and_reboot_exact_result(self):
        prior, wid = self.enroll()
        state, indices = J.allocate(prior.state, wid, 0, 2)
        self.c.prepare_state(state); self.login()
        self.assertEqual(indices, [0, 1])
        prior = self.c.current()
        result = b'psbt\xffPUBLIC-TEST-AUTHORIZED-RESULT'
        state = J.authorize(prior.state, wid, 0, 0, b'r'*32, result)
        self.c.prepare_state(state); self.login()
        self.assertEqual(J.result(self.c.current(), wid, 0, 0), result)
        commits = self.flash.commits
        self.assertEqual(J.result(self.c.current(), wid, 0, 0), result)
        self.assertEqual(commits, self.flash.commits)
        # Fresh process/session carries exact history, not a new spend.
        J._last_attempt = None
        self.c = A.Coordinator(self.flash, UID, self.probe, self.key)
        self.login()
        self.assertEqual(J.result(self.c.current(), wid, 0, 0), result)
        with self.assertRaises(J.Locked):
            J.authorize(self.c.current().state, wid, 0, 0, b's'*32, b'another')
        self.assertTrue(all(not any(k) for k in self.keys))
    def test_wrong_pin_advances_raw_counter_only(self):
        _, wid = self.enroll()
        commits = self.flash.commits
        token = self.c.before(); self.counter += 1
        self.c.after(token, self.session, False)
        self.assertEqual(self.flash.commits, commits)
        self.assertFalse(self.c.normal)
        self.login()
        self.assertEqual(J.wallet_id(self.c.current().state['accounts'][0]), wid)
    def test_stale_raw_backup_and_missing_commit_lock(self):
        self.enroll()
        saved = list(self.flash.slots)
        self.login()
        self.flash.slots = saved
        self.login()
        self.assertFalse(self.c.normal)
        with self.assertRaises(ValueError): self.c.current()
        with self.assertRaises(ValueError): self.c.prepare_enrollment('regtest','segwit-pins',80)
    def test_snapshot_is_frozen_before_authentication(self):
        prior, wid = self.enroll()
        token = self.c.before()
        self.flash.slots[prior.slot] = b'\xff' * J.SIZE
        self.counter += 32; self.epoch = self.counter
        self.c.after(token, self.session, True)
        self.assertTrue(self.c.normal)
        self.assertEqual(J.wallet_id(self.c.current().state['accounts'][0]), wid)
    def test_no_same_epoch_or_trick_delta_blank_authority(self):
        for mode in ('unchanged', 'delta', 'flags', 'blank', 'secondary', 'failed'):
            with self.subTest(mode=mode):
                self.setUp()
                token = self.c.before()
                if mode != 'unchanged': self.counter += 32; self.epoch = self.counter
                if mode == 'delta': self.session.delta = True
                if mode == 'flags': self.session.flags = (1,0)
                if mode == 'blank': self.is_blank = True
                if mode == 'secondary': self.session.is_secondary = True
                self.c.after(token, self.session, mode != 'failed')
                self.assertFalse(self.c.normal)
                self.assertEqual(self.flash.commits, 0)
    def test_primary_replacement_and_active_switch_cancel_authority(self):
        prior, wid = self.enroll()
        state, _ = J.allocate(prior.state, wid, 0)
        self.c.prepare_state(state)
        token = self.c.before()
        self.counter += 32; self.epoch = self.counter
        with patch.dict(sys.modules, pqsb_context=types.SimpleNamespace(root_for_active=lambda version=1: bytearray(b'b'*64),source_matches_primary=lambda:True,primary_source_binding=lambda:bytearray(b's'*32))):
            self.c.after(token, self.session, True)
        self.assertFalse(self.c.normal)
        self.assertEqual(self.flash.commits, 2)
        # Separate run: persistent seed replacement never carries prior authority.
        self.setUp(); self.enroll()
        token = self.c.before(replacing_seed=True)
        self.counter += 32; self.epoch = self.counter
        self.c.after(token, self.session, True)
        self.assertFalse(self.c.normal)
        self.assertEqual(self.flash.commits, 2)
    def test_cancel_and_failed_pin_do_not_commit_pending_disclosure(self):
        prior, wid = self.enroll()
        state, _ = J.allocate(prior.state, wid, 0)
        self.c.prepare_state(state); self.c.cancel(); self.login()
        self.assertEqual(self.c.current().state['vaults'], [])
        self.c.prepare_state(state)
        token = self.c.before(); self.counter += 1
        self.c.after(token, self.session, False)
        self.login()
        self.assertEqual(self.c.current().state['vaults'], [])

class EpochProbeTests(unittest.TestCase):
    def test_fresh_authenticated_empty_probe_and_wrong_pin_gap(self):
        calls = []
        class Probe:
            num_fails = 3
            def setup(self, pin, secondary=False): calls.append((pin,secondary))
            def is_blank(self): return False
        def gate(op, data, arg):
            self.assertEqual((op,arg),(21,3))
            data[:] = (103).to_bytes(4,'little')
            return 0
        with patch.dict(sys.modules, ckcc=types.SimpleNamespace(gate=gate),
                        pincodes=types.SimpleNamespace(PinAttempt=Probe)):
            self.assertEqual(A.epoch_probe(),(103,100,False))
            self.assertEqual(calls,[(b'',False)])
            Probe.num_fails=99
            with self.assertRaises(ValueError): A.epoch_probe()
            Probe.num_fails=104
            with self.assertRaises(ValueError): A.epoch_probe()
        # Never invent an epoch when either authenticated gate read fails.
        with patch.dict(sys.modules, ckcc=types.SimpleNamespace(gate=lambda *args: -1),
                        pincodes=types.SimpleNamespace(PinAttempt=Probe)):
            with self.assertRaises(ValueError): A.epoch_probe()

class PinWrapperTests(unittest.TestCase):
    def test_actual_central_methods_preserve_results_and_errors(self):
        source = ast.parse((ROOT/'shared/pincodes.py').read_text())
        cls = next(n for n in source.body if isinstance(n,ast.ClassDef) and n.name=='PinAttempt')
        methods = [n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name in ('login','change','firmware_upgrade')]
        small = ast.Module(body=[ast.ClassDef(name='PinAttempt', bases=[], keywords=[], body=methods, decorator_list=[])],type_ignores=[])
        env = {'version': types.SimpleNamespace(has_qwerty=True)}
        exec(compile(ast.fix_missing_locations(small),'actual-pin-wrappers','exec'),env)
        pa = env['pa'] = env['PinAttempt'](); pa.tmp_value = False
        events=[]
        hooks=types.SimpleNamespace(before=lambda **kw: events.append(('before',kw)) or 'frozen',
                                    after=lambda *args: events.append(('after',args)))
        pa._login=lambda: True
        pa.roundtrip=lambda *a,**kw: events.append(('gate',a,kw))
        with patch.dict(sys.modules,pqsb_authority=hooks):
            self.assertIs(pa.login(),True)
            self.assertEqual(events[0],('before',{}))
            self.assertEqual(events[-1][1],('frozen',pa,True))
            events.clear(); pa.change(new_secret=b'new')
            self.assertEqual(events[0],('before',{'replacing_seed':True}))
            events.clear(); pa.tmp_value=True; pa.change(new_pin=b'123')
            self.assertEqual(events,[])
            pa.tmp_value=False
            def fail(): raise RuntimeError('original auth failure')
            pa._login=fail
            with self.assertRaisesRegex(RuntimeError,'original auth failure'): pa.login()
            self.assertEqual(events[-1][1],('frozen',pa,False))
            events.clear()
            with self.assertRaises(ValueError): pa.firmware_upgrade(0,0x140001)
            self.assertEqual(events,[])
            pa.firmware_upgrade(0,0x140000)
            self.assertEqual(events[-1],('gate',(7,),{'fw_upgrade':(0,0x140000)}))
            events.clear(); env['version'].has_qwerty=False
            pa.roundtrip=lambda *a,**kw: events.append(('gate',a,kw))
            pa.change(new_pin=b'123')
            self.assertEqual(len(events),1)

if __name__ == '__main__': unittest.main()
