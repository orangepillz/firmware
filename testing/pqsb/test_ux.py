#!/usr/bin/env python3
"""Host UI lifecycle checks with explicit PIN/engine/flash doubles.

These tests exercise the actual UX module, not cryptography or physical Q I/O.
Full native signing and consensus are covered separately by test_native_signer.
"""
import asyncio
import binascii
import hashlib
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

SHARED = Path(__file__).resolve().parents[2] / 'shared'


class UXTests(unittest.TestCase):
    def test_recovery_label_explains_discovery_and_authority(self):
        account=dict(network='regtest',construction='segwit-pins',profile=64,wallet_id='public-id',derivation_version=1)
        text=self.ui._identity(account)
        self.assertIn('seed/passphrase-only discovery',text)
        self.assertIn('trusted signing history',text)

    def test_discovery_reachable_without_signing_authority(self):
        self.manager.normal=False
        self.manager.reason='missing trusted history'
        calls=[]
        async def choose(*args): return 3 if not calls else None
        async def discover(callback): calls.append(callback)
        callback=object()
        self.ui._choose=choose
        self.ui._guard=lambda:'regtest'
        with patch.dict(sys.modules, pqsb_journal=types.SimpleNamespace(),pqsb_wallet=types.SimpleNamespace(),
                pqsb_discovery_ux=types.SimpleNamespace(run=discover),
                pqsb_provenance_ux=types.SimpleNamespace(before_discovery=callback)):
            self.run_async(self.ui.main())
        self.assertEqual(calls,[callback])
        self.assertNotIn('current',self.events)


    def test_new_enrollment_selects_protocol(self):
        choices=iter([0,0])
        async def choose(*args):return next(choices)
        async def yes(*args):return True
        prompts=[]
        async def confirm(message):
            prompts.append(message)
            return True
        self.ui._choose=choose;self.ui._confirm=confirm;self.ui._guard=lambda:'regtest'
        self.ui.fresh_pin=yes
        calls=[]
        self.manager.prepare_enrollment=lambda *a,**kw:calls.append((a,kw))
        with patch.dict(sys.modules,pqsb_derive=types.SimpleNamespace(CONSTRUCTIONS=('segwit-pins','legacy'),SEGWIT={64:None}),
                pqsb_journal=types.SimpleNamespace(is_erased=lambda b:True)):
            self.run_async(self.ui._enroll())
        self.assertEqual(calls,[(('regtest','segwit-pins',64),{'version':1})])
        self.assertIn('PQSB v1: seed/passphrase-only discovery',prompts[0])
        self.assertNotIn('Version 2',prompts[0])


    def test_large_bare_script_fingerprint_avoids_address_renderer(self):
        def renderer(_):
            raise AssertionError('bare script reached ordinary address renderer')
        with patch.dict(sys.modules, {
                'chains': types.SimpleNamespace(current_chain=lambda: types.SimpleNamespace(render_address=renderer)),
                'ngu': types.SimpleNamespace(hash=types.SimpleNamespace(sha256s=lambda b: hashlib.sha256(b).digest()))}):
            script = b'\x42' * 9988
            shown = self.ui._script_label(script)
        self.assertIn('no address', shown)
        self.assertIn(hashlib.sha256(script).hexdigest(), shown)

    def setUp(self):
        self.events = []
        self.answers = []
        self.stories = []
        self.pin = b'12-12'
        self.login_error = None
        self.commit_error = None
        self.pending = object()
        self.keys = []
        self.pa = types.SimpleNamespace(num_fails=0, attempts_left=13, hobbled_mode=False)
        self.pa.setup = lambda pin: self.events.append(('setup', pin))
        def login():
            self.events.append('login')
            if self.login_error: raise self.login_error
            return True
        self.pa.login = login
        def current():
            self.events.append('current')
            if self.commit_error: raise self.commit_error
            return types.SimpleNamespace(state={'vaults': []})
        def cancel():
            self.events.append('cancel-intent'); self.pending = None
        self.manager = types.SimpleNamespace(current=current, cancel=cancel, normal=True,
                                             reason=None, backend=object(), pending=self.pending)
        async def story(text, **kwargs):
            self.stories.append((text, kwargs))
            return self.answers.pop(0) if self.answers else 'x'
        outer = self
        class Login:
            def __init__(self, **kw): outer.events.append(('login-options', kw))
            async def interact(self): return outer.pin
            async def confirm_attempt(self, attempts, pin): outer.events.append('brick-warning')
            async def we_are_ewaste(self, failures): outer.events.append('brick')
        self.modules = dict(
            ubinascii=binascii,
            ux=types.SimpleNamespace(ux_show_story=story, ux_poll_key=lambda: self.keys.pop(0) if self.keys else None),
            charcodes=types.SimpleNamespace(KEY_ENTER='\r', KEY_CANCEL='\x1b'),
            pincodes=types.SimpleNamespace(pa=self.pa, EPIN_AUTH_FAIL=-112, EPIN_I_AM_BRICK=-105),
            login=types.SimpleNamespace(LoginUX=Login),
            glob=types.SimpleNamespace(dis=types.SimpleNamespace(fullscreen=lambda *a, **k: None,
                busy_bar=lambda value: None), settings={'rngk': 1, 'kbtn': 'z'}),
            callgate=types.SimpleNamespace(show_logout=lambda: self.events.append('logout')),
            pqsb_authority=types.SimpleNamespace(coordinator=lambda: self.manager),
            version=types.SimpleNamespace(has_qwerty=True),
            uasyncio=types.SimpleNamespace(sleep_ms=lambda ms: asyncio.sleep(0)),
            utime=types.SimpleNamespace(ticks_ms=lambda: 1, ticks_diff=lambda a,b: a-b),
        )
        self.module_patch = patch.dict(sys.modules, self.modules)
        self.module_patch.start(); self.addCleanup(self.module_patch.stop)
        spec = importlib.util.spec_from_file_location('pqsb_ux_test', SHARED / 'pqsb_ux.py')
        self.ui = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.ui)

    def run_async(self, coro): return asyncio.run(coro)

    def test_story_translated_keys_and_paging(self):
        self.answers = ['y', 'x', '9', '2']
        self.assertTrue(self.run_async(self.ui._confirm('yes')))
        self.assertFalse(self.run_async(self.ui._confirm('no')))
        self.assertEqual(self.run_async(self.ui._choose('items', [str(i) for i in range(10)])), 9)
        self.assertIsNone(self.run_async(self.ui._choose('items', ['a'])))

    def test_pin_cancel_preserves_authenticated_session(self):
        self.pin = None
        self.assertFalse(self.run_async(self.ui.fresh_pin()))
        self.assertEqual(self.events[-1], 'cancel-intent')
        self.assertNotIn('login', self.events); self.assertNotIn('logout', self.events)

    def test_context_cancel_during_pin_entry_never_attempts_login(self):
        outer = self
        class SwitchingLogin:
            def __init__(self, **kw): pass
            async def interact(self):
                outer.manager.pending = None
                return b'12-12'
        sys.modules['login'] = types.SimpleNamespace(LoginUX=SwitchingLogin)
        with self.assertRaisesRegex(ValueError, 'changed during PIN'):
            self.run_async(self.ui.fresh_pin())
        self.assertNotIn('login',self.events)
        self.assertNotIn('logout',self.events)
        self.assertEqual(self.events[-1], 'cancel-intent')

    def test_pin_success_uses_normal_hook_and_checks_commit(self):
        self.assertTrue(self.run_async(self.ui.fresh_pin()))
        self.assertEqual(self.events[-3:], [('setup', b'12-12'), 'login', 'current'])
        self.assertNotIn('cancel-intent', self.events)
        self.assertEqual(self.events[0][1], {'randomize': 1, 'kill_btn': 'z'})

    def test_wrong_pin_single_attempt_cancels_then_logs_out(self):
        self.pa.num_fails = 4
        self.login_error = RuntimeError('AUTH_FAIL', -112)
        self.assertFalse(self.run_async(self.ui.fresh_pin()))
        self.assertEqual(self.events.count('login'), 1)
        self.assertIn('brick-warning', self.events)
        self.assertEqual(self.pa.num_fails, 5); self.assertEqual(self.pa.attempts_left, 12)
        self.assertEqual(self.events[-2:], ['cancel-intent', 'logout'])

    def test_commit_readback_failure_cannot_succeed(self):
        self.commit_error = ValueError('flash readback failed')
        with self.assertRaisesRegex(ValueError, 'readback'):
            self.run_async(self.ui.fresh_pin())
        self.assertEqual(self.events[-2:], ['cancel-intent', 'logout'])

    def test_non_auth_error_does_not_invent_wrong_pin_count(self):
        self.login_error = RuntimeError(-999)
        with self.assertRaises(RuntimeError): self.run_async(self.ui.fresh_pin())
        self.assertEqual(self.pa.num_fails, 0)
        self.assertEqual(self.events[-2:], ['cancel-intent', 'logout'])

    def test_search_pause_resume_cancel_and_bounded_slices(self):
        self.keys = ['p', None, 'p', '\x1b']
        steps = []
        op = types.SimpleNamespace(phase='search', step=lambda n: steps.append(n) or {'status':'search', 'nonce':42})
        self.assertFalse(self.run_async(self.ui._search(op)))
        self.assertEqual(steps, [64])
        self.keys = []
        op.step = lambda n: steps.append(n) or {'status':'done'}
        self.assertTrue(self.run_async(self.ui._search(op)))
        self.assertEqual(steps, [64,64])

    def test_review_requires_all_outputs_fee_identity_and_final_approval(self):
        review = dict(network='regtest', construction='segwit-pins', profile=64,
            wallet_id=bytes(32), binding=bytes([1])*32,
            prevout=bytes(range(32)) + bytes((3, 0, 0, 0)), amount=10000, fee=123,
            outputs=[dict(index=0, amount=5000, kind='p2wpkh', script=b'a'),
                     dict(index=1, amount=4877, kind='pqsb-change', script=b'b')])
        op = types.SimpleNamespace(review=lambda: review)
        self.ui._script_label = lambda s: 'address-' + s.decode()
        self.answers = ['y']*5
        self.assertTrue(self.run_async(self.ui._review(op)))
        combined = '\n'.join(s[0] for s in self.stories)
        self.assertIn(bytes(reversed(range(32))).hex() + ':3', combined)
        for value in ('Fee: 123 sats', 'address-a', 'address-b', 'Verified PQSB change',
                      '0'*64, 'One-time vault', 'quantum security'):
            self.assertIn(value, combined)
        self.stories.clear(); self.answers = ['y', 'y', 'x']
        self.assertFalse(self.run_async(self.ui._review(op)))
        self.assertEqual(len(self.stories), 3)

    def _signing_model(self, fail=None):
        outer = self
        class Op:
            wallet_id = bytes(32)
            coordinates = bytes(47)
            binding = b'binding'
            phase = 'review'
            def __init__(self, raw): outer.events.append('construct')
            def approve(self, binding):
                outer.assertEqual(binding, self.binding); outer.events.append('approve')
            def prepare_commit(self): outer.events.append('prepare')
            def committed(self):
                outer.events.append('committed')
                if fail: raise ValueError(fail)
            def close(self): outer.events.append('close')
        self.modules['pqsb_signer'] = types.SimpleNamespace(Signing=Op, _network=lambda:'regtest')
        sys.modules['pqsb_signer'] = self.modules['pqsb_signer']
        async def read(): return b'public-test-request'
        async def review(op): outer.events.append('review'); return True
        async def search(op): outer.events.append('search'); return True
        async def pin(): outer.events.append('pin'); return True
        async def result(*args): outer.events.append('export')
        self.ui._read_request=read; self.ui._review=review; self.ui._search=search
        self.ui.fresh_pin=pin; self.ui._result=result

    def test_commit_before_export_and_close_before_transport(self):
        self._signing_model()
        self.run_async(self.ui.sign_request())
        self.assertEqual(self.events, ['construct','review','approve','search','prepare','pin','committed','close','export'])

    def test_failed_commit_and_canceled_pin_never_export(self):
        self._signing_model('write failure')
        with self.assertRaises(ValueError): self.run_async(self.ui.sign_request())
        self.assertNotIn('export', self.events); self.assertEqual(self.events[-1], 'close')
        self.events.clear(); self._signing_model()
        async def cancel(): return False
        self.ui.fresh_pin = cancel
        self.run_async(self.ui.sign_request())
        self.assertNotIn('committed', self.events); self.assertNotIn('export', self.events)
        self.assertEqual(self.events[-1], 'close')

    def test_erased_journal_allows_enrollment_without_current(self):
        sys.modules['pqsb_signer'] = types.SimpleNamespace(_network=lambda:'regtest')
        sys.modules['pqsb_journal'] = types.SimpleNamespace(is_erased=lambda backend: True)
        sys.modules['pqsb_wallet'] = types.SimpleNamespace()
        async def enroll(): self.events.append('enroll')
        self.ui._enroll = enroll
        self.answers = ['2', 'x']
        self.run_async(self.ui.main())
        self.assertEqual(self.events, ['enroll'])

    def test_stale_journal_blocks_actions_and_returns(self):
        sys.modules['pqsb_signer'] = types.SimpleNamespace(_network=lambda:'regtest')
        sys.modules['pqsb_journal'] = types.SimpleNamespace(is_erased=lambda backend: False)
        sys.modules['pqsb_wallet'] = types.SimpleNamespace()
        sys.modules['exceptions'] = types.SimpleNamespace(AbortInteraction=type('Abort', (Exception,), {}))
        self.commit_error = ValueError('stale authority')
        self.answers = ['2']
        self.run_async(self.ui.main())
        self.assertEqual(self.events, ['current', 'cancel-intent'])
        self.assertIn('stale authority', self.stories[-1][0])

    def test_committed_result_uses_exact_export_for_each_selected_type(self):
        raw_p, raw_t = b'public-signed-psbt', b'public-final-transaction'
        def export(wid, role, index, kind):
            self.assertEqual((wid, role, index), ('id',1,7))
            self.events.append(('export',kind))
            return raw_p if kind == 'P' else raw_t
        sys.modules['pqsb_signer'] = types.SimpleNamespace(export=export)
        async def output(raw, kind, label): self.events.append(('output',raw,kind))
        self.ui._output = output
        self.answers = ['1','2','x']
        self.run_async(self.ui._result('id',1,7))
        self.assertEqual(self.events, [('export','P'),('output',raw_p,'P'),
                                      ('export','T'),('output',raw_t,'T')])

    def test_micro_sd_binary_size_limit_and_cancel(self):
        import io
        payload = [b'psbt\xffpublic']
        reads = []
        class FD(io.BytesIO):
            def read(inner, n=-1): reads.append(n); return super().read(n)
        class Card:
            def __init__(self, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def open(self, *a): return FD(payload[0])
        async def picker(**kw):
            self.assertEqual(kw['max_size'],32)
            return '/sd/request.psbt'
        sys.modules['files'] = types.SimpleNamespace(CardSlot=Card)
        sys.modules['actions'] = types.SimpleNamespace(file_picker=picker)
        sys.modules['pqsb_psbt'] = types.SimpleNamespace(MAX_REQUEST_BYTES=32)
        self.answers = ['2']
        self.assertEqual(self.run_async(self.ui._read_request()),payload[0])
        self.assertEqual(reads,[33])
        for raw in (b'psbt\xff'+bytes(28), b'70736274ff'):
            self.answers = ['2']; payload[0] = raw
            with self.assertRaises(ValueError): self.run_async(self.ui._read_request())
        self.answers = ['x']
        self.assertIsNone(self.run_async(self.ui._read_request()))

    def test_micro_sd_write_and_readback(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'pqsb.psbt')
            class Card:
                def __enter__(self): return self
                def __exit__(self,*a): pass
                def pick_filename(self, pattern): return path, pattern
                def open(self, path, mode): return open(path, mode)
            sys.modules['files'] = types.SimpleNamespace(CardSlot=Card)
            raw = b'PUBLIC TEST ONLY'+bytes(range(256))*5
            self.run_async(self.ui._save(raw,'P'))
            self.assertEqual(Path(path).read_bytes(),raw)
            class CorruptCard(Card):
                def open(self,path,mode):
                    if mode == 'rb':
                        import io
                        return io.BytesIO(b'bad')
                    return super().open(path,mode)
            sys.modules['files'].CardSlot = CorruptCard
            with self.assertRaisesRegex(OSError,'readback'):
                self.run_async(self.ui._save(raw,'P'))


if __name__ == '__main__': unittest.main()
