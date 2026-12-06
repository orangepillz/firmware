#!/usr/bin/env python3
"""Active-context lifecycle with public BIP39 fixtures and isolated UI/SE doubles.

Executes the actual context module, stash decoder and passphrase application
functions. No production secrets, device, RPC, or external companion are required.
"""
import argparse
import ast
import asyncio
import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

SHARED = Path(__file__).resolve().parents[2] / 'shared'


def load(name):
    spec = importlib.util.spec_from_file_location(name, SHARED / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(filename, names, namespace):
    tree = ast.parse((SHARED / filename).read_text())
    selected = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in names]
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(SHARED / filename), 'exec'), namespace)


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.buffers = []
        def blank(value):
            if isinstance(value, bytearray):
                value[:] = bytes(len(value))
            elif value is not None and not isinstance(value, (str, bytes)):
                value.blank()
        def words(entropy):
            # Exact public all-zero 12/24-word BIP39 fixtures.
            assert not any(entropy) and len(entropy) in (16, 32)
            return ' '.join(['abandon'] * (11 if len(entropy) == 16 else 23) + ['about' if len(entropy) == 16 else 'art'])
        def master(mnemonic, pw):
            seed = bytearray(hashlib.pbkdf2_hmac('sha512', mnemonic.encode(), ('mnemonic' + pw).encode(), 2048))
            self.buffers.append(seed)
            return seed
        class Node:
            def from_master(self, ms):
                self.key = bytearray(hashlib.sha256(ms).digest())
                return self
            def blank(self):
                if hasattr(self, 'key'):
                    blank(self.key)
            def my_fp(self):
                return 123
        self.ngu = types.SimpleNamespace(
            hmac=types.SimpleNamespace(hmac_sha512=lambda k, m: hmac.digest(k, m, 'sha512')),
            hash=types.SimpleNamespace(sha256s=lambda v: hashlib.sha256(v).digest()),
            hdnode=types.SimpleNamespace(HDNode=Node))
        self.bip39 = types.SimpleNamespace(b2a_words=words, master_secret=master)
        self.primary = bytearray(72); self.primary[0] = 0x80
        class PA:
            tmp_value = None
            def fetch(inner, bypass_tmp=False):
                return bytearray(self.primary if bypass_tmp or inner.tmp_value is None else inner.tmp_value)
        self.pa = PA()
        self.patches = patch.dict(sys.modules, ngu=self.ngu, bip39=self.bip39,
            stash=types.SimpleNamespace(blank_object=blank), ubinascii=__import__('binascii'),
            pincodes=types.SimpleNamespace(pa=self.pa))
        self.patches.start()
        self.addCleanup(self.patches.stop)
        self.derive = load('pqsb_derive')
        self.derived_patch = patch.dict(sys.modules, pqsb_derive=self.derive)
        self.derived_patch.start(); self.addCleanup(self.derived_patch.stop)
        self.context = load('pqsb_context')
        self.context_patch = patch.dict(sys.modules, pqsb_context=self.context)
        self.context_patch.start(); self.addCleanup(self.context_patch.stop)
        self.addCleanup(self.context.clear)
        # Run the actual decoder class with only its hardware/import dependencies replaced.
        self.stash_ns = dict(ngu=self.ngu, bip39=self.bip39, blank_object=blank,
                             _len_from_marker=lambda marker: 16 + 8 * (marker & 3),
                             ZeroSecretException=ValueError)
        extract('stash.py', {'SecretStash'}, self.stash_ns)
        self.secret_stash = self.stash_ns['SecretStash']
        self.blank = blank

    def test_active_source_binding_is_owned_and_tracks_original_source(self):
        expected=self.context.primary_source_binding()
        active=self.context.active_source_binding()
        self.assertEqual(active,expected);self.assertIsInstance(active,bytearray)
        self.blank(active)
        pending,target=self.capture('TREZOR')
        self.pa.tmp_value=target;pending.activate()
        active=self.context.active_source_binding()
        self.assertEqual(active,expected)
        self.blank(active)
        self.assertEqual(self.context.active_source_binding(),expected)
        self.pa.tmp_value=bytearray(target);self.pa.tmp_value[10]^=1
        with self.assertRaises(ValueError):self.context.active_source_binding()

    def capture(self, pw, encoded=None):
        candidate = self.context.PassphraseCapture()
        binary = self.bip39.master_secret(self.bip39.b2a_words(bytes(16)), pw)
        try:
            candidate.capture(binary)
            candidate.bind_source(self.primary)
            target = bytearray(72)
            target[0] = 1
            target[1:65] = hashlib.sha512(binary).digest()  # test stand-in for encoded HD root
            candidate.bind(target if encoded is None else encoded)
            return candidate, target
        finally:
            self.blank(binary)

    def test_plain_words_passphrase_switch_and_unrelated_xprv(self):
        plain = self.context.root_for_active()
        self.assertIsNone(self.context._active_root)
        pending, target = self.capture('TREZOR')
        saved = pending.root
        self.pa.tmp_value = bytes(target)
        self.context.clear()  # production new_main_secret hook, before activation
        pending.activate()
        pending.close()
        active = self.context.root_for_active()
        self.assertNotEqual(active, plain)
        self.assertEqual(active, saved)
        self.assertIsNot(active, saved)
        self.blank(active)
        self.assertTrue(any(saved))
        self.pa.tmp_value = bytes([1]) + bytes(71)  # unrelated imported xprv; missed hook still fails closed
        with self.assertRaises(ValueError):
            self.context.root_for_active()
        self.assertFalse(any(saved))
        temporary_words = bytearray(72); temporary_words[0] = 0x82
        self.pa.tmp_value = temporary_words
        temporary = self.context.root_for_active()
        self.assertNotEqual(temporary, plain)
        self.pa.tmp_value = None
        self.assertEqual(self.context.root_for_active(), plain)
        self.blank(plain); self.blank(temporary)
        self.assertTrue(all(not any(seed) for seed in self.buffers))

    def test_pending_cancel_failed_activation_duplicate_preserves_active(self):
        original, target = self.capture('one')
        self.pa.tmp_value = bytes(target); original.activate()
        active_ref = self.context._active_root
        candidate, _ = self.capture('two')
        pending_ref = candidate.root
        with self.assertRaises(ValueError):
            candidate.activate()  # wrong active encoded secret
        candidate.close()
        self.assertFalse(any(pending_ref))
        self.assertIs(self.context._active_root, active_ref)
        duplicate, _ = self.capture('one')
        duplicate_ref = duplicate.root
        duplicate.close()  # existing set_ephemeral_seed returns false: no activate
        self.assertFalse(any(duplicate_ref))
        self.assertTrue(any(active_ref))
        self.context.clear()
        self.assertFalse(any(active_ref))
        with self.assertRaises(ValueError):
            self.context.root_for_active()

    def test_journal_key_separate_primary_identity_and_unsupported_seed(self):
        uid = bytes(range(12))
        first = self.context.journal_key(uid)
        candidate, target = self.capture('TREZOR')
        self.pa.tmp_value = bytes(target); candidate.activate()
        ref = self.context._active_root
        self.assertEqual(self.context.journal_key(uid), first)
        self.assertIs(self.context._active_root, ref)
        self.assertNotEqual(self.context.journal_key(bytes(12)), first)
        expected_seed = self.bip39.master_secret(self.bip39.b2a_words(bytes(16)), '')
        expected = hmac.digest(expected_seed, b'COLDCARD-PQSB/JOURNAL-AUTH\x00\x00\x01' + uid, 'sha512')[:32]
        self.assertEqual(first, expected)
        self.blank(expected_seed); self.blank(first)
        self.primary[0] = 1
        with self.assertRaises(ValueError):
            self.context.journal_key(uid)
        self.assertIs(self.context._active_root, ref)
        self.assertTrue(all(not any(seed) for seed in self.buffers))

    def test_actual_stash_callback_is_explicit_and_binary_wiped_on_failure(self):
        pending, target = self.capture('one')
        self.pa.tmp_value = bytes(target); pending.activate()
        existing = bytes(self.context._active_root)
        mode, raw, node = self.secret_stash.decode(self.primary, 'unrelated')
        self.assertEqual(bytes(self.context._active_root), existing)
        self.blank(raw); self.blank(node)
        captured = []
        def fail(binary):
            captured.append(binary)
            raise RuntimeError('capture failure')
        with self.assertRaisesRegex(RuntimeError, 'capture failure'):
            self.secret_stash.decode(self.primary, 'two', _pqsb_capture=fail)
        self.assertEqual(len(captured), 1)
        self.assertFalse(any(captured[0]))
        self.assertTrue(all(not any(seed) for seed in self.buffers))

    def seed_namespace(self, choice='x', apply=False, fail=False):
        context, owner = self.context, self
        candidates = []
        original_capture = context.PassphraseCapture
        def make_capture():
            obj = original_capture(); candidates.append(obj)
            return obj
        class SV:
            def __init__(inner, bip39pw='', bypass_tmp=False, _pqsb_capture=None):
                inner.secret = bytearray(owner.primary)
                inner.mode, inner.raw, inner.node = owner.secret_stash.decode(inner.secret, bip39pw, _pqsb_capture)
            def __enter__(inner): return inner
            def __exit__(inner, *args):
                owner.blank(inner.raw); owner.blank(inner.node); owner.blank(inner.secret)
        async def validate(pw): return True
        async def story(*args, **kwargs): return choice
        async def ephemeral(encoded, **kwargs):
            if fail:
                raise RuntimeError('apply failed')
            if apply:
                context.clear()
                owner.pa.tmp_value = bytes(encoded)
            return apply
        def encode(xprv):
            result = bytearray(72); result[0] = 1
            result[1:33] = xprv.key
            return result
        dis = types.SimpleNamespace(fullscreen=lambda *a: None, draw_status=lambda **k: None)
        settings = types.SimpleNamespace(get=lambda *a: 0)
        ns = dict(blank_object=self.blank, version=types.SimpleNamespace(hw_label='q1'), SensitiveValues=SV,
                  SecretStash=types.SimpleNamespace(encode=encode), swab32=lambda v: v,
                  xfp2str=lambda v: str(v), validate_bip39_passphrase=validate,
                  set_ephemeral_seed=ephemeral, dis=dis, settings=settings, pa=self.pa,
                  ux_show_story=story, X='X', OK='OK', goto_top_menu=lambda: None)
        extract('seed.py', {'calc_bip39_passphrase', 'set_bip39_passphrase', 'apply_pass_value'}, ns)
        return ns, candidates, make_capture, types.SimpleNamespace(dis=dis, settings=settings)

    def test_both_roots_and_exact_passphrase_source_binding(self):
        pending,target=self.capture('TREZOR')
        v1,v2,source=pending.root,pending.root_v2,pending.source
        self.assertNotEqual(v1,v2)
        self.pa.tmp_value=target;pending.activate()
        self.assertTrue(self.context.source_matches_primary())
        primary_binding=self.context.primary_source_binding()
        self.assertIsInstance(primary_binding,bytearray);self.assertEqual(primary_binding,source)
        self.blank(primary_binding);self.assertTrue(any(source))
        self.assertEqual(self.context.root_for_active(2),v2)
        other,_=self.capture('wrong passphrase')
        self.assertNotEqual(other.root_v2,v2);other.close()
        self.context.clear()
        self.assertFalse(any(v1));self.assertFalse(any(v2));self.assertFalse(any(source))
        temporary=bytearray(72);temporary[0]=0x82
        binary=self.bip39.master_secret(self.bip39.b2a_words(bytes(32)),'TREZOR')
        imported=self.context.PassphraseCapture()
        imported.capture(binary);imported.bind_source(temporary);imported.bind(target)
        self.blank(binary);self.pa.tmp_value=target;imported.activate()
        self.assertFalse(self.context.source_matches_primary())
        self.assertTrue(any(self.context.root_for_active(2)))
        self.context.clear();self.pa.tmp_value=temporary
        self.assertFalse(self.context.source_matches_primary())
        self.pa.tmp_value=None
        self.assertTrue(self.context.source_matches_primary())

    def test_unknown_source_and_partial_dual_capture_fail_closed(self):
        candidate=self.context.PassphraseCapture()
        first_root=bytearray(b'R'*64)
        with patch.object(self.context,'root_from_binary_seed',side_effect=[first_root,RuntimeError('v2 capture failed')]):
            with self.assertRaises(RuntimeError):candidate.capture(bytes(64))
        self.assertFalse(any(first_root));self.assertIsNone(candidate.root);self.assertIsNone(candidate.root_v2)
        seed=self.bip39.master_secret(self.bip39.b2a_words(bytes(16)),'')
        candidate.capture(seed);self.blank(seed)
        with self.assertRaises(ValueError):candidate.bind(bytes([1])+bytes(71))
        candidate.close()
        pending,target=self.capture('one');self.pa.tmp_value=target;pending.activate()
        saved=self.context._active_source;self.context._active_source=None
        self.assertFalse(self.context.source_matches_primary())
        self.context._active_source=saved
        self.pa.tmp_value=bytes([1])+bytes(71)
        self.assertFalse(self.context.source_matches_primary())
        self.assertFalse(any(saved))
        with self.assertRaises(ValueError):self.context.root_for_active(3)

    def test_actual_seed_apply_cancel_failure_and_success(self):
        for choice, apply, fail in (('x', False, False), ('y', False, False), ('y', False, True), ('y', True, False)):
            with self.subTest(choice=choice, apply=apply, fail=fail):
                self.context.clear(); self.pa.tmp_value = None
                ns, candidates, factory, glob = self.seed_namespace(choice, apply, fail)
                with patch.object(self.context, 'PassphraseCapture', side_effect=factory), patch.dict(sys.modules, glob=glob):
                    if fail:
                        with self.assertRaises(RuntimeError):
                            asyncio.run(ns['apply_pass_value']('TREZOR'))
                    else:
                        asyncio.run(ns['apply_pass_value']('TREZOR'))
                self.assertEqual(len(candidates), 1)
                self.assertIsNone(candidates[0].root)
                self.assertEqual(self.context._active_root is not None, apply)
        ns, candidates, factory, glob = self.seed_namespace('y', True, False)
        with patch.object(self.context, 'PassphraseCapture', side_effect=factory), patch.dict(sys.modules, glob=glob):
            self.assertTrue(asyncio.run(ns['set_bip39_passphrase']('another')))
        self.assertEqual(len(candidates), 1)
        self.assertIsNone(candidates[0].root)
        self.assertTrue(all(not any(seed) for seed in self.buffers))


NATIVE_TEST = r"""
import sys, ngu, bip39, uctypes
from ubinascii import unhexlify
shared = sys.argv[1]
sys.path.insert(0, shared)
source = open(shared + '/stash.py').read()
namespace = {'ngu': ngu, 'uctypes': uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')], namespace)
blank = namespace['blank_object']
sys.modules['stash'] = type('StashBlank', (), {'blank_object': staticmethod(blank)})
primary = bytearray(72); primary[0] = 0x80
class PA:
    tmp_value = None
    @staticmethod
    def fetch(bypass_tmp=False):
        return bytearray(primary if bypass_tmp or PA.tmp_value is None else PA.tmp_value)
sys.modules['pincodes'] = type('Pins', (), {'pa': PA})
import pqsb_context as context
uid = bytes(range(12))
key = context.journal_key(uid)
plain = context.root_for_active()
words = bip39.b2a_words(bytes(16))
binary = bip39.master_secret(words, 'TREZOR')
candidate = context.PassphraseCapture()
node = ngu.hdnode.HDNode()
encoded = bytearray(72); encoded[0] = 1
try:
    candidate.capture(binary)
    node.from_master(binary)
    cc, sk = node.chain_code(), node.privkey()
    encoded[1:33], encoded[33:65] = cc, sk
    blank(cc); blank(sk)
finally:
    node.blank(); blank(binary); blank(words)
candidate.bind_source(primary)
candidate.bind(encoded)
PA.tmp_value = bytes(encoded)
context.clear()
candidate.activate()
retained = context._active_root
active = context.root_for_active()
expected = unhexlify('edd07e7930593fb38b266482450808266fbea666eea99b7860c65375430dd79923adb7a58488a013b9206de87b8c3dd7d85407d428fe3f29a9eb182660714685')
assert active == expected and active != plain
journal = context.journal_key(uid)
assert journal == key and context._active_root is retained
candidate.close()
PA.tmp_value = bytes([1]) + bytes(71)
try:
    context.root_for_active()
    raise AssertionError('unrelated xprv accepted')
except ValueError:
    pass
assert not any(retained)
for value in (key, journal, plain, active, encoded):
    blank(value)
print('PASS: native BIP39/ngu active root, actual xprv binding, separate journal key and cleanup')
"""

if __name__ == '__main__':
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--simulator')
    args, remaining = parser.parse_known_args()
    result = unittest.main(argv=[sys.argv[0]] + remaining, exit=False).result
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.simulator:
        with tempfile.TemporaryDirectory(prefix='pqsb-public-context-') as folder:
            script = Path(folder) / 'native_context.py'
            script.write_text(NATIVE_TEST)
            subprocess.run([str(Path(args.simulator).resolve()), str(script), str(SHARED)], check=True)
