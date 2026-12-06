"""Host faults against actual firmware codec; no hardware durability claim."""
import copy
import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SHIM = types.SimpleNamespace(hash=types.SimpleNamespace(sha256s=lambda x: hashlib.sha256(x).digest()),
    hmac=types.SimpleNamespace(hmac_sha256=lambda k,m: hmac.digest(k,m,'sha256')))

def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'shared'/f'{name}.py')
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

with patch.dict(sys.modules, ngu=SHIM, stash=types.SimpleNamespace(blank_object=lambda x: None), ubinascii=__import__('binascii')):
    D = module('pqsb_derive')
    with patch.dict(sys.modules, pqsb_derive=D):
        J = module('pqsb_journal')

KEY, UID = b'k'*32, b'u'*12


class FaultFlash:
    def __init__(self):
        self.slots = [b'\xff'*J.SIZE, b'\xff'*J.SIZE]
        self.fault = None
        self.reads = []
    def read(self, slot, offset=0, length=J.SIZE):
        assert slot in (0,1) and 0 <= offset < J.SIZE and 1 <= length <= J.SIZE-offset
        self.reads.append((slot,offset,length))
        return self.slots[slot][offset:offset+length]
    def cut(self, where):
        if self.fault == where: raise OSError('injected '+where)
    def commit(self, slot, image):
        assert type(image) is bytes and len(image)==J.SIZE and image[-8:]==J.MARKER
        self.cut('before-erase')
        self.slots[slot] = b'\xff'*J.SIZE
        self.cut('after-erase')
        self.slots[slot] = image[:J.SIZE//2] + self.slots[slot][J.SIZE//2:]
        self.cut('torn-body')
        self.slots[slot] = image[:-8] + b'\xff'*8
        self.cut('body')
        self.slots[slot] = image[:-4] + b'\xff'*4
        self.cut('torn-marker')
        self.slots[slot] = image
        self.cut('marker')
        self.cut('readback')


class JournalTests(unittest.TestCase):
    def setUp(self):
        J._last_attempt = None
        self.flash = FaultFlash()
        base=J.provision(b's'*32,9)
        initial=J.transition(self.flash,KEY,UID,8,9,base)
        self.state,self.wid = J.enroll(base,UID,10,'regtest','segwit-pins',80,0,b't'*32,b't'*32)
        self.state,_ = J.allocate(self.state,self.wid,0,2)
        self.prior = J.transition(self.flash,KEY,UID,9,10,self.state,prior=initial)

    def test_compact_intent_is_not_an_alternate_journal(self):
        state=J.authorize(self.state,self.wid,0,0,b'r'*32,b'candidate')
        sealed=J.seal_intent(state,KEY,UID,10)
        self.assertLess(len(sealed),1024)
        self.assertEqual(J.open_intent(sealed,KEY,UID,10),state)
        with self.assertRaises(J.Locked):J.open_intent(sealed,KEY,UID,11)
        with self.assertRaises(J.Locked):J.decode(sealed,KEY,UID,10)
        padded=sealed+b'\xff'*(J.SIZE-len(sealed)-8)+J.MARKER
        with self.assertRaises(J.Locked):J.decode(padded,KEY,UID,10)
        swapped=J.MAGIC+padded[8:]
        with self.assertRaises(J.Locked):J.decode(swapped,KEY,UID,10)
        with self.assertRaises(J.Locked):J.open_intent(self.prior.image,KEY,UID,10)
        with self.assertRaises(J.Locked):J.open_intent(sealed+b'x',KEY,UID,10)

    def test_codec_roundtrip_and_wallet_identity(self):
        self.assertEqual(J.decode(self.prior.image,KEY,UID,10), self.prior.state)
        account = self.state['accounts'][0]
        expected = hashlib.sha256(b'PQSB/WALLET\0'+account['context']+account['tag']).digest()
        self.assertEqual(self.wid,expected)
        altered = self.prior.state; altered['vaults'][0]['result']=b'fake'
        self.assertEqual(self.prior.state['vaults'][0]['result'],b'')
        with self.assertRaises(J.Locked): J.decode(self.prior.image,KEY,b'v'*12,10)
        with self.assertRaises(J.Locked): J.decode(self.prior.image,b'x'*32,UID,10)
        with self.assertRaises(J.Locked): J.decode(self.prior.image,KEY,UID,11)

    def test_mutable_mac_key_is_supported_without_mutation(self):
        key=bytearray(KEY)
        image=J.encode(self.state,key,UID,10)
        self.assertEqual(image,self.prior.image)
        self.assertEqual(J.decode(image,key,UID,10),self.prior.state)
        self.assertEqual(key,bytearray(KEY))
        key[:]=bytes(32)
        with self.assertRaises(J.Locked): J.decode(image,key,UID,10)

    def test_prelogin_freeze_used_after_underlying_storage_changes(self):
        frozen = J.freeze(self.flash,UID,10)
        self.flash.slots = [b'\xff'*J.SIZE]*2
        snap = J.authenticate(frozen,KEY,UID,10)
        self.assertEqual(snap.image,self.prior.image)
        with self.assertRaises(J.Locked): J.load(self.flash,KEY,UID,10)
        self.assertTrue(J.is_erased(self.flash))
        self.flash.slots[1] = b'\xff'*400 + b'x' + b'\xff'*(J.SIZE-401)
        self.assertFalse(J.is_erased(self.flash))

    def test_fresh_epoch_carry_and_authorization_reexport(self):
        state = J.authorize(self.state,self.wid,0,0,b'r'*32,b'exact-final-transaction')
        snap = J.transition(self.flash,KEY,UID,10,14,state,self.prior)
        self.assertEqual(J.result(snap,self.wid,0,0),b'exact-final-transaction')
        self.assertEqual(J.transition(self.flash,KEY,UID,10,14,state,self.prior).image,snap.image)
        carried = J.transition(self.flash,KEY,UID,14,19,snap.state,snap)
        self.assertEqual(J.result(carried,self.wid,0,0),b'exact-final-transaction')
        with self.assertRaises(J.Locked): J.authorize(state,self.wid,0,0,b'r'*32,b'different')
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,19,19,state,carried)
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,20,21,state,carried)

    def test_no_history_deletion_floor_rewind_or_old_namespace_import(self):
        for mutation in ('vault','account','floor','hole'):
            state = copy.deepcopy(self.state)
            if mutation=='vault': state['vaults'].pop()
            if mutation=='account': state['accounts'].clear()
            if mutation=='floor': state['accounts'][0]['next_receive']=0
            if mutation=='hole': state['vaults'][0]['index']=9
            with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,10,11,self.state,None)
        state = J.authorize(self.state,self.wid,0,0,b'r'*32,b'result')
        snap = J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,11,12,self.state,snap)

    def test_new_enrollment_only_at_fresh_epoch(self):
        state,wid = J.enroll(J.provision(b's'*32,11),UID,11,'main','legacy',92,0,b'n'*32,b'n'*32)
        with self.assertRaises(J.Locked):J.transition(self.flash,KEY,UID,10,11,state,None)
        empty=FaultFlash()
        with self.assertRaises(J.Locked):J.transition(empty,KEY,UID,10,11,state,None)
        self.assertTrue(J.is_erased(empty))

    def test_current_epoch_divergence_and_stale_rollback(self):
        state = J.authorize(self.state,self.wid,0,0,b'r'*32,b'result')
        snap = J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        other = J.authorize(self.state,self.wid,0,1,b'q'*32,b'alternate')
        self.flash.slots[1-snap.slot] = J.encode(other,KEY,UID,11)
        with self.assertRaises(J.Locked): J.load(self.flash,KEY,UID,11)
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        self.flash.slots = [self.prior.image,b'\xff'*J.SIZE]
        with self.assertRaises(J.Locked): J.load(self.flash,KEY,UID,11)
        # Even raw flash rollback during a live retry cannot change its intent.
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,10,11,other,self.prior)
        self.assertEqual(snap.state['vaults'][0]['state'],1)

    def test_each_flash_fault_never_releases_alternate_result(self):
        for stage in ('before-erase','after-erase','torn-body','body','torn-marker','marker','readback'):
            with self.subTest(stage=stage):
                J._last_attempt=None
                flash=FaultFlash(); flash.slots[self.prior.slot]=self.prior.image; flash.fault=stage
                state=J.authorize(self.state,self.wid,0,0,b'r'*32,b'result')
                with self.assertRaises(OSError): J.transition(flash,KEY,UID,10,11,state,self.prior)
                if stage in ('marker','readback'):
                    self.assertEqual(J.result(J.load(flash,KEY,UID,11),self.wid,0,0),b'result')
                else:
                    with self.assertRaises(J.Locked): J.load(flash,KEY,UID,11)
                alternate=J.authorize(self.state,self.wid,0,0,b'r'*32,b'alternate')
                with self.assertRaises(J.Locked): J.transition(flash,KEY,UID,10,11,alternate,self.prior)
                flash.fault=None
                self.assertEqual(J.result(J.transition(flash,KEY,UID,10,11,state,self.prior),self.wid,0,0),b'result')

    def test_bounds_padding_and_enrollment_validation(self):
        for offset in (0,8,20,28,32,128,J.SIZE-9,J.SIZE-1):
            image=bytearray(self.prior.image); image[offset]^=1
            with self.assertRaises(J.Locked): J.decode(bytes(image),KEY,UID,10)
        bad=copy.deepcopy(self.state); bad['accounts'][0]['context']=bad['accounts'][0]['context'][:6]+b'z'*32
        with self.assertRaises(J.Locked): J.encode(bad,KEY,UID,10)
        bad=copy.deepcopy(self.state); bad['accounts'][0]['context']=b'\x00\x02'+bad['accounts'][0]['context'][2:]
        with self.assertRaises(J.Locked): J.encode(bad,KEY,UID,10)
        full,_=J.allocate(self.state,self.wid,1,14)
        with self.assertRaises(J.Locked): J.allocate(full,self.wid,1)
        huge=J.authorize(self.state,self.wid,0,0,b'r'*32,b'x'*J.SIZE)
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,10,11,huge,self.prior)
        self.assertEqual(self.flash.slots[self.prior.slot],self.prior.image)
        accounts=J.provision(b's'*32,10)
        for profile in (64,72,80,87,88,95): accounts,_=J.enroll(accounts,UID,10,'main','segwit-pins',profile,0,b't'*32,b't'*32)
        for profile in (92,100): accounts,_=J.enroll(accounts,UID,10,'main','legacy',profile,0,b't'*32,b't'*32)
        with self.assertRaises(J.Locked): J.enroll(accounts,UID,10,'main','legacy',108,0,b't'*32,b't'*32)

    def test_mac_valid_noncanonical_order_is_rejected(self):
        image=bytearray(self.prior.image)
        start=32+2+92
        first=bytes(image[start:start+78])
        image[start:start+78]=image[start+78:start+156]
        image[start+78:start+156]=first
        end=32+int.from_bytes(image[24:28],'big')
        image[end:end+32]=hmac.digest(KEY,bytes(image[:end]),'sha256')
        with self.assertRaises(J.Locked): J.decode(bytes(image),KEY,UID,10)

    def test_returned_snapshot_uses_frozen_state_before_backend_callback(self):
        state=J.authorize(self.state,self.wid,0,0,b'r'*32,b'committed')
        original=self.flash.commit
        def mutate_after_commit(slot,image):
            original(slot,image)
            state['vaults'][0]['result']=b'not-committed'
        self.flash.commit=mutate_after_commit
        snapshot=J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        self.assertEqual(J.result(snapshot,self.wid,0,0),b'committed')
        self.assertEqual(snapshot.state,J.decode(snapshot.image,KEY,UID,11))

    def test_change_reservation_is_atomic_irreversible_and_later_spendable(self):
        state, indices = J.allocate(self.state,self.wid,1)
        allocated = J.transition(self.flash,KEY,UID,10,11,state,self.prior)
        state = J.authorize(allocated.state,self.wid,0,0,b'r'*32,b'first-payment')
        state = J.reserve_change(state,self.wid,1,indices[0],b'r'*32)
        paid = J.transition(self.flash,KEY,UID,11,12,state,allocated)
        self.assertEqual(J.decode(paid.image,KEY,UID,12),paid.state)
        self.assertEqual(J.reserve_change(paid.state,self.wid,1,0,b'r'*32),paid.state)
        with self.assertRaises(J.Locked): J.reserve_change(paid.state,self.wid,1,0,b's'*32)
        reverted=paid.state
        reverted['vaults'][-1].update(state=0,request_hash=bytes(32))
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,12,13,reverted,paid)
        changed=paid.state
        changed['vaults'][-1]['request_hash']=b'z'*32
        with self.assertRaises(J.Locked): J.transition(self.flash,KEY,UID,12,13,changed,paid)
        spent=J.authorize(paid.state,self.wid,1,0,b's'*32,b'spend-the-change')
        final=J.transition(self.flash,KEY,UID,12,13,spent,paid)
        self.assertEqual(J.result(final,self.wid,1,0),b'spend-the-change')
        with self.assertRaises(J.Locked): J.reserve_change(final.state,self.wid,1,0,b'r'*32)

    def test_compact_commit_canonical_bytes_digest_and_no_expansion(self):
        for size in (1, 191, 192, 193, 10000, 65000):
            state = J.authorize(self.state, self.wid, 0, 0, b'r'*32, b'x'*size)
            full = J.encode(state, KEY, UID, 11)
            sealed = J._encode(state, KEY, UID, 11, False, compact=True)
            self.assertEqual(sealed[-32:], hmac.digest(KEY, sealed[:-32], 'sha256'))
            self.assertEqual(J._decode_compact(sealed, KEY, UID, 11), state)
            chunks = list(J._physical_chunks(sealed))
            self.assertTrue(all(len(chunk) == 256 for _, chunk in chunks))
            self.assertEqual(b''.join(chunk for _, chunk in chunks), full)
            self.assertEqual(J._physical_digest(sealed), hashlib.sha256(full).digest())
        state = J.authorize(self.state, self.wid, 0, 0, b'r'*32, b'public-test')
        expected = J.encode(state, KEY, UID, 11)
        calls = []
        def compact(slot, sealed):
            calls.append((slot, sealed))
            # Host model only: production and signer_sim write each chunk.
            self.flash.slots[slot] = b''.join(chunk for _, chunk in J._physical_chunks(sealed))
        self.flash.commit_compact = compact
        with patch.object(J, '_expand', side_effect=AssertionError('whole slot allocation')):
            paid = J.transition(self.flash, KEY, UID, 10, 11, state, self.prior)
            self.assertEqual(J.result(paid, self.wid, 0, 0), b'public-test')
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.flash.slots[paid.slot], expected)
        self.assertEqual(J._last_attempt[-1], hashlib.sha256(expected).digest())
        # Even an unwritten padding byte must fail the independent readback.
        J._last_attempt = None
        self.flash.slots[paid.slot] = b'\xff'*J.SIZE
        def corrupt(slot, sealed):
            compact(slot, sealed)
            raw = self.flash.slots[slot]
            self.flash.slots[slot] = raw[:-9] + b'\x00' + raw[-8:]
        self.flash.commit_compact = corrupt
        with self.assertRaisesRegex(J.Locked, 'physical readback'):
            J.transition(self.flash, KEY, UID, 10, 11, state, self.prior)

    def test_compact_freeze_checks_whole_tail_without_full_read(self):
        sealed = self.prior.sealed
        self.assertEqual(sealed, self.prior.image[:len(sealed)])
        self.assertLess(len(sealed), 1024)
        original = self.flash.read
        def bounded(slot, offset=0, length=J.SIZE):
            self.assertLessEqual(length, max(256, len(sealed)))
            return original(slot, offset, length)
        self.flash.read = bounded
        self.flash.reads = []
        frozen = J.freeze(self.flash, UID, 10)
        self.assertEqual(frozen, ((self.prior.slot, sealed),))
        tail_reads = [(offset, length) for slot, offset, length in self.flash.reads
                      if slot == self.prior.slot and len(sealed) <= offset < J.SIZE-8]
        self.assertEqual(sum(length for _, length in tail_reads), J.SIZE-8-len(sealed))
        self.assertEqual(tail_reads[0][0], len(sealed))
        self.assertEqual(tail_reads[-1][0]+tail_reads[-1][1], J.SIZE-8)
        # Full public decoding remains strict, and intents keep their own MAC domain.
        with self.assertRaises(J.Locked): J.decode(sealed, KEY, UID, 10)
        with self.assertRaises(J.Locked): J.open_intent(sealed, KEY, UID, 10)
        self.flash.slots = [b'\xff'*J.SIZE]*2
        with patch.object(J.Snapshot, 'image', property(lambda self: (_ for _ in ()).throw(AssertionError('expanded predecessor')))):
            snap = J.authenticate(frozen, KEY, UID, 10)
            self.assertEqual(snap.state, self.state)
            changed = J.authorize(snap.state, self.wid, 0, 0, b'r'*32, b'public-test-result')
            paid = J.transition(self.flash, KEY, UID, 10, 11, changed, snap)
            self.assertEqual(J.result(paid, self.wid, 0, 0), b'public-test-result')

    def test_compact_freeze_rejects_corruption_and_short_reads(self):
        full = self.prior.image
        end = len(self.prior.sealed)
        for offset in (0, 8, 20, 24, 28, 32, end-1, end, end+256, J.SIZE-9, J.SIZE-8, J.SIZE-1):
            with self.subTest(offset=offset):
                bad = bytearray(full); bad[offset] ^= 1
                self.flash.slots[self.prior.slot] = bytes(bad)
                with self.assertRaises(J.Locked): J.load(self.flash, KEY, UID, 10)
        self.flash.slots[self.prior.slot] = full
        original = self.flash.read
        for stage in ('header', 'prefix', 'padding', 'marker'):
            def short(slot, offset=0, length=J.SIZE):
                raw = original(slot, offset, length)
                target = ((stage == 'header' and offset == 0 and length == 32)
                          or (stage == 'prefix' and offset == 0 and length > 32)
                          or (stage == 'padding' and offset == end)
                          or (stage == 'marker' and offset == J.SIZE-8))
                return raw[:-1] if target else raw
            self.flash.read = short
            with self.subTest(stage=stage), self.assertRaises(J.Locked):
                J.freeze(self.flash, UID, 10)
        self.flash.read = original

    def test_compact_freeze_header_race_and_predecessor_authentication(self):
        original = self.flash.read
        def racing(slot, offset=0, length=J.SIZE):
            raw = original(slot, offset, length)
            if offset == 0 and length > 32:
                raw = raw[:28] + b'\x01' + raw[29:]
            return raw
        self.flash.read = racing
        with self.assertRaisesRegex(J.Locked, 'header changed'):
            J.freeze(self.flash, UID, 10)
        self.flash.read = original
        self.prior.sealed = self.prior.sealed[:-1] + bytes((self.prior.sealed[-1] ^ 1,))
        with self.assertRaises(J.Locked):
            J.transition(self.flash, KEY, UID, 10, 11, self.state, self.prior)

    def test_no_full_reads_for_unrelated_epoch_or_blank(self):
        self.flash.reads=[]
        with self.assertRaises(J.Locked): J.freeze(self.flash,UID,12)
        self.assertTrue(all(length<=32 for _,_,length in self.flash.reads))
        self.flash.slots[1]=self.prior.image
        self.assertEqual(J.load(self.flash,KEY,UID,10).image,self.prior.image)


if __name__=='__main__': unittest.main()
