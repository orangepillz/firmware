"""Actual codec/coordinator against explicit SE/flash/source models.

No physical durability claim. The BIP39 adapter is an authority test double;
derivation and actual context vectors are tested separately by test_discovery.
"""
import ast, asyncio, copy, hashlib, hmac, importlib.util
from pathlib import Path
import sys, types, unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
PROJECT=ROOT.parent
SHARED=ROOT/'shared'
DEPENDENCY=SHARED
KEY=b'public-model-key-only-32-bytes!!!!'[:32]
UID=bytes(range(12))

def blank(value):
    if isinstance(value,bytearray): value[:]=bytes(len(value))

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod

def encoded(entropy):
    out=bytearray(72);out[0]=0x80|((len(entropy)//8)-2);out[1:1+len(entropy)]=entropy;return out

class Flash:
    def __init__(self):self.slots=[b'\xff'*65536]*2;self.commits=0;self.fault=None
    def read(self,slot,offset=0,length=65536):
        result=self.slots[slot][offset:offset+length]
        return result[:-1] if self.fault=='short-read' else result
    def commit(self,slot,image):
        self.commits+=1
        if self.fault=='before-erase':raise OSError('model fault')
        self.slots[slot]=b'\xff'*65536
        if self.fault=='after-erase':raise OSError('model fault')
        if self.fault=='body':self.slots[slot]=image[:-8]+b'\xff'*8;raise OSError('model fault')
        if self.fault=='torn-marker':self.slots[slot]=image[:-4]+b'\xff'*4;raise OSError('model fault')
        self.slots[slot]=image
        if self.fault=='after-marker':raise OSError('model fault')

class PA:
    is_secondary=False;hobbled_mode=False;tmp_value=None;delta=False;flags=(0,0);success=True
    def __init__(self):self.primary=encoded(bytes(16));self.fetched=[]
    def fetch(self,bypass_tmp=False):
        value=bytearray(self.primary if bypass_tmp or self.tmp_value is None else self.tmp_value)
        self.fetched.append(value);return value
    def is_successful(self):return self.success
    def is_deltamode(self):return self.delta
    def get_tc_values(self):return self.flags

class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.pa=PA();self.flash=Flash();self.counter=self.epoch=7;self.blank=False
        ngu=types.SimpleNamespace(hash=types.SimpleNamespace(sha256s=lambda v:hashlib.sha256(v).digest()),
            hmac=types.SimpleNamespace(hmac_sha256=lambda k,v:hmac.digest(k,v,'sha256'),
                                      hmac_sha512=lambda k,v:hmac.digest(k,v,'sha512')))
        bip39=types.SimpleNamespace(b2a_words=lambda value:'PUBLIC AUTHORITY TEST '+bytes(value).hex(),
            master_secret=lambda words,pw:bytearray(hashlib.pbkdf2_hmac('sha512',words.encode(),('mnemonic'+pw).encode(),2048)))
        self.patch=patch.dict(sys.modules,ngu=ngu,bip39=bip39,ubinascii=__import__('binascii'),
            stash=types.SimpleNamespace(blank_object=blank),pincodes=types.SimpleNamespace(pa=self.pa),
            pqsb_signer=types.SimpleNamespace(cancel_active=lambda:None),
            exceptions=types.SimpleNamespace(AbortInteraction=type('AbortInteraction',(Exception,),{})))
        self.patch.start();self.addCleanup(self.patch.stop)
        self.D=load('pqsb_derive',DEPENDENCY/'pqsb_derive.py')
        self.C=load('pqsb_context',DEPENDENCY/'pqsb_context.py')
        self.J=load('pqsb_journal',SHARED/'pqsb_journal.py');self.J._last_attempt=None
        self.A=load('pqsb_authority',SHARED/'pqsb_authority.py')
        self.discovery=load('pqsb_discovery',DEPENDENCY/'pqsb_discovery.py')
        self.P=load('pqsb_v2_policy',SHARED/'pqsb_v2_policy.py')
        self.c=self.A.Coordinator(self.flash,UID,self.probe,lambda uid:bytearray(KEY))
        self.A._instance=self.c
        self.request=dict(format='coldcard-pqsb-discovery-request',version=2,network='regtest',
            construction='segwit-pins',profile=64,account_index='0',role='receive',start='0',count=2)
        self.addCleanup(self.C.clear)
    def probe(self):return self.counter,self.epoch,self.blank
    def login(self,success=True,before=None):
        token=self.c.before() if before is None else before
        self.counter+=32 if success else 1
        if success:self.epoch=self.counter
        self.c.after(token,self.pa,success)
        return token
    def provision(self):
        self.login();self.c._prepare_generated_seed(self.pa.primary);self.login()
        self.assertTrue(self.c.normal);return self.c.current().state
    def enroll(self,profile=64):
        index=self.c.prepare_enrollment('regtest','segwit-pins',profile,version=2)
        self.login();state=self.c.current().state
        root=self.C.root_for_active(version=2)
        try:
            matches=[a for a in state['accounts'] if a['context'][4:6]==profile.to_bytes(2,'big')
                and int.from_bytes(a['context'][6:],'big')==index
                and self.D.wallet_tag(root,a['context']+bytes(9))==a['tag']]
        finally:blank(root)
        self.assertEqual(len(matches),1);return self.J.wallet_id(matches[0])
    def allocate(self,wid,count=1,role=0):
        candidate,indices=self.J.allocate(self.c.current().state,wid,role,count)
        self.c.prepare_state(candidate);self.login();return indices
    def capture(self,source=None,seed=b'p'*64):
        cap=self.C.PassphraseCapture();cap.capture(seed);cap.bind_source(source or self.pa.primary)
        self.pa.tmp_value=b'\x01'+hashlib.sha256(seed).digest()+bytes(39)
        cap.bind(self.pa.tmp_value);cap.activate()
    def discovery_grant(self):
        self.c.prepare_discovery(self.request);self.login()
        grant=self.c.discovery_grant;self.assertIsNotNone(grant);return grant

    def test_fresh_provenance_only_is_authenticated_and_carries(self):
        state=self.provision();self.assertEqual(state['accounts'],[]);self.assertEqual(state['vaults'],[])
        self.assertEqual(state['provenance']['source'],bytes(self.C.primary_source_binding()))
        original=copy.deepcopy(state);self.login();self.assertEqual(self.c.current().state,original)
        self.assertEqual(self.J.decode(self.c.current().image,KEY,UID,self.epoch),original)
        self.assertTrue(all(not any(v) for v in self.pa.fetched))

    def test_real_pin_attempt_false_temporary_secret_sentinel(self):
        # PinAttempt uses False before any temporary wallet, not just None.
        self.pa.tmp_value=False
        self.pa.fetch=lambda bypass_tmp=False:bytearray(self.pa.primary)
        state=self.provision()
        self.assertIn('provenance',state)

    def test_v1_codec_unchanged_and_v1_carry_unchanged(self):
        state,wid=self.J.enroll(self.J.empty(),UID,10,'regtest','segwit-pins',64,b't'*32)
        state,_=self.J.allocate(state,wid,0,2)
        # Recorded from the unchanged F5 v1 codec at b91f5005 for this exact
        # public fixture, including the complete 65536-byte padded image.
        self.assertEqual(hashlib.sha256(self.J.encode(state,KEY,UID,10)).hexdigest(),
                         'a4bb14165c722f72726e27282227a3fc8e0be2f69a3e47370d9b52aaaef1bb8b')
        self.login();self.c.prepare_enrollment('regtest','segwit-pins',64);self.login()
        before=self.c.current().state;grant=self.discovery_grant();grant.start(self.request);grant.close()
        self.assertEqual(self.c.current().state,before);self.assertNotIn('provenance',before)

    def test_imported_or_replacement_seed_has_no_v2_authority(self):
        self.login()
        with self.assertRaises(ValueError):self.c.prepare_enrollment('regtest','segwit-pins',64,version=2)
        self.assertEqual(self.flash.commits,0)
        grant=self.discovery_grant();grant.start(self.request);grant.check(self.request);grant.close()
        self.assertEqual(self.flash.commits,0);self.assertFalse(self.c.normal)
        with self.assertRaises(ValueError):self.P.signing_root(self.J.empty(),bytes.fromhex('0002')+bytes(45))

    def test_provision_cancel_wrong_pin_reboot_and_restricted_sessions(self):
        for mode in ('cancel','wrong','reboot','delta','secondary','trick','policy','temporary'):
            with self.subTest(mode=mode):
                self.setUp();self.login()
                if mode=='temporary':self.pa.tmp_value=bytes(self.pa.primary)
                if mode=='temporary':
                    with self.assertRaises(ValueError):self.c._prepare_generated_seed(self.pa.primary)
                    continue
                self.c._prepare_generated_seed(self.pa.primary)
                if mode=='cancel':self.c.cancel();self.login()
                elif mode=='wrong':self.login(False)
                elif mode=='reboot':
                    self.c=self.A.Coordinator(self.flash,UID,self.probe,lambda uid:bytearray(KEY));self.login()
                else:
                    if mode=='delta':self.pa.delta=True
                    if mode=='secondary':self.pa.is_secondary=True
                    if mode=='trick':self.pa.flags=(1,0)
                    if mode=='policy':self.pa.hobbled_mode=True
                    self.login()
                self.assertEqual(self.flash.commits,0)
                self.assertTrue(self.J.is_erased(self.flash))

    def test_erased_before_prepare_and_before_after_auth(self):
        self.login();self.flash.slots[1]=self.flash.slots[1][:-1]+b'X'
        with self.assertRaises(ValueError):self.c._prepare_generated_seed(self.pa.primary)
        self.flash=Flash();self.c.backend=self.flash
        self.c._prepare_generated_seed(self.pa.primary)
        token=self.c.before();self.flash.slots[1]=b'X'+self.flash.slots[1][1:]
        self.login(before=token);self.assertFalse(self.c.normal);self.assertEqual(self.flash.commits,0)

    def test_source_mismatch_during_provision_and_reinstall(self):
        self.login();self.c._prepare_generated_seed(self.pa.primary)
        self.pa.primary=encoded(b'\x01'*16);self.login()
        self.assertEqual(self.flash.commits,0)
        self.setUp();self.provision();saved=list(self.flash.slots)
        token=self.c.before(replacing_seed=True);self.login(before=token)
        self.assertFalse(self.c.normal);self.login();self.assertFalse(self.c.normal)
        with self.assertRaises(ValueError):self.c._prepare_generated_seed(self.pa.primary)
        self.assertEqual(self.flash.slots,saved)

    def test_namespace_sequential_passphrase_group_and_cap(self):
        self.provision();self.enroll();self.enroll()
        self.capture();self.enroll()
        self.assertEqual(sorted(int.from_bytes(a['context'][6:],'big') for a in self.c.current().state['accounts']),[0,0,1])
        self.C.clear();self.pa.tmp_value=None
        for _ in range(5):self.enroll()
        with self.assertRaises(ValueError):self.enroll()
        self.assertEqual(len(self.c.current().state['accounts']),8)

    def test_namespace_gaps_tag_mutation_and_provenance_strip_rejected(self):
        self.provision();wid=self.enroll();old=self.c.current();state=old.state
        state['accounts'][0]['namespace_tag']=b'X'*32
        with self.assertRaises(ValueError):self.J.encode(state,KEY,UID,self.epoch)
        state=old.state;state['accounts'][0]['context']=state['accounts'][0]['context'][:6]+self.D.enumerable_account(2)
        with self.assertRaises(ValueError):self.J.encode(state,KEY,UID,self.epoch)
        for mutation in ('strip','source','epoch'):
            state=old.state
            if mutation=='strip':state.pop('provenance')
            else:state['provenance'][mutation]=b'X'*32 if mutation=='source' else state['provenance']['epoch']-1
            with self.assertRaises(ValueError):self.J.transition(self.flash,KEY,UID,self.epoch,self.epoch+1,state,prior=old)

    def test_allocation_bounds_freeze_and_exact_spend_survive(self):
        self.provision();wid=self.enroll();self.assertEqual(self.allocate(wid,2),[0,1])
        state=self.c.current().state
        self.assertEqual(self.P.allocated_public_purpose(state,wid,0,0),'allocated')
        state=self.J.authorize(state,wid,0,0,b'r'*32,b'PUBLIC MODEL FINAL PSBT')
        self.c.prepare_state(state);self.login()
        with self.assertRaises(ValueError):self.P.allocated_public_purpose(self.c.current().state,wid,0,0)
        grant=self.discovery_grant();grant.start(self.request);grant.close()
        state=self.c.current().state;self.assertTrue(state['provenance']['allocation_frozen'])
        with self.assertRaises(ValueError):self.J.allocate(state,wid,0)
        with self.assertRaises(ValueError):self.c.prepare_enrollment('regtest','segwit-pins',64,version=2)
        self.assertEqual(self.J.result(self.c.current(),wid,0,0),b'PUBLIC MODEL FINAL PSBT')
        prior=self.c.current();candidate=prior.state;candidate['provenance']['allocation_frozen']=False
        with self.assertRaises(ValueError):self.J.transition(self.flash,KEY,UID,self.epoch,self.epoch+1,candidate,prior=prior)
        self.setUp();self.provision();wid=self.enroll();self.allocate(wid,16)
        with self.assertRaises(ValueError):self.J.allocate(self.c.current().state,wid,0)

    def test_v1_namespace_still_allocates_after_v2_discovery_freeze(self):
        self.provision();self.enroll();grant=self.discovery_grant();grant.start(self.request);grant.close()
        self.c.prepare_enrollment('regtest','segwit-pins',64,version=1);self.login()
        a=next(a for a in self.c.current().state['accounts'] if a['context'][:2]==b'\x00\x01')
        wid=self.J.wallet_id(a);self.allocate(wid)
        self.assertTrue(self.c.current().state['provenance']['allocation_frozen'])
        self.assertEqual(next(a for a in self.c.current().state['accounts'] if self.J.wallet_id(a)==wid)['next_receive'],1)

    def test_temporary_import_and_captured_passphrase_cannot_borrow_primary_provenance(self):
        self.provision();wid=self.enroll();self.allocate(wid)
        other=encoded(b'\x01'*16)
        self.capture(other)
        self.assertFalse(self.C.source_matches_primary())
        with self.assertRaises(ValueError):self.c.prepare_enrollment('regtest','segwit-pins',64,version=2)
        with self.assertRaises(ValueError):self.P.signing_root(self.c.current().state,self.c.current().state['accounts'][0]['context']+bytes(9))
        # Public discovery of this other source is safe only after globally freezing A.
        grant=self.discovery_grant();grant.start(self.request);grant.close()
        self.assertTrue(self.c.current().state['provenance']['allocation_frozen'])

    def test_hidden_current_journal_restore_after_discovery_is_stale(self):
        self.provision();wid=self.enroll();self.allocate(wid);hidden=list(self.flash.slots)
        self.flash.slots=[b'\xff'*self.J.SIZE]*2
        grant=self.discovery_grant();grant.start(self.request);self.assertFalse(self.c.normal)
        self.flash.slots=hidden
        grant.check(self.request);grant.close()
        self.login();self.assertFalse(self.c.normal)
        with self.assertRaises(ValueError):self.c.current()

    def test_stale_journal_discovery_consumes_epoch_without_authority(self):
        self.provision();old=list(self.flash.slots);self.login();self.flash.slots=old
        before=self.epoch;commits=self.flash.commits
        grant=self.discovery_grant();grant.start(self.request);grant.close()
        self.assertGreater(self.epoch,before);self.assertEqual(self.flash.commits,commits)
        self.assertFalse(self.c.normal)

    def test_grant_single_batch_range_context_epoch_cancel_checks(self):
        self.login();grant=self.discovery_grant()
        with self.assertRaises(ValueError):grant.check(self.request)
        grant=self.discovery_grant();grant.start(self.request)
        with self.assertRaises(ValueError):grant.start(self.request)
        bad=dict(self.request,count=3)
        with self.assertRaises(ValueError):grant.check(bad)
        grant=self.discovery_grant();grant.start(self.request);self.C.clear()
        with self.assertRaises(ValueError):grant.check(self.request)
        grant=self.discovery_grant();grant.start(self.request);self.counter+=1
        with self.assertRaises(ValueError):grant.check(self.request)
        self.epoch=self.counter
        grant=self.discovery_grant();grant.start(self.request);self.c.cancel()
        with self.assertRaises(ValueError):grant.check(self.request)

    def test_bulk_session_multiple_intervals_one_epoch_barrier(self):
        self.provision();grant=self.discovery_grant();epoch=self.epoch;commits=self.flash.commits
        grant.start(self.request);grant.check(self.request);grant.finish(self.request)
        second=dict(self.request,profile=72,role='change',account_index='7',start='12',count=4)
        grant.start(second);grant.check(second);grant.finish(second)
        self.assertEqual((self.epoch,self.flash.commits),(epoch,commits))
        grant.close()
        with self.assertRaises(ValueError):grant.start(self.request)

    def test_discovery_wrong_pin_cancel_trick_and_bad_freeze_never_grant(self):
        for mode in ('wrong','cancel','trick','secondary','policy','delta','body'):
            with self.subTest(mode=mode):
                self.setUp();self.provision();self.c.prepare_discovery(self.request)
                if mode=='wrong':self.login(False)
                elif mode=='cancel':self.c.cancel();self.login()
                else:
                    if mode=='trick':self.pa.flags=(1,0)
                    if mode=='secondary':self.pa.is_secondary=True
                    if mode=='policy':self.pa.hobbled_mode=True
                    if mode=='delta':self.pa.delta=True
                    if mode=='body':self.flash.fault='body'
                    self.login()
                self.assertIsNone(self.c.discovery_grant)

    def test_provision_write_faults_never_reopen_a_grant(self):
        for fault in ('before-erase','after-erase','body','torn-marker','after-marker'):
            with self.subTest(fault=fault):
                self.setUp();self.login();self.c._prepare_generated_seed(self.pa.primary)
                self.flash.fault=fault;self.login();self.assertFalse(self.c.normal)
                self.assertIsNone(self.c.pending)
                self.flash.fault=None;self.J._last_attempt=None
                self.c=self.A.Coordinator(self.flash,UID,self.probe,lambda uid:bytearray(KEY))
                self.login()
                # After-marker bytes can be authenticated on a later login;
                # they represent the one completed provenance, never re-provision.
                if fault=='after-marker':
                    self.assertTrue(self.c.normal)
                    with self.assertRaises(ValueError):self.c._prepare_generated_seed(self.pa.primary)
                elif self.J.is_erased(self.flash):
                    with self.assertRaises(ValueError):self.c.prepare_enrollment('regtest','segwit-pins',64,version=2)
                else:self.assertFalse(self.c.normal)

    def test_readonly_pin_ui_allows_grant_without_current_spending_authority(self):
        ui=load('pqsb_provenance_ux',SHARED/'pqsb_provenance_ux.py')
        events=[];outer=self
        class Login:
            def __init__(self,**kw):pass
            async def interact(self):return b'12-12'
            async def confirm_attempt(self,*args):pass
            async def we_are_ewaste(self,*args):raise AssertionError('unexpected brick')
        async def story(*args,**kw):return 'y'
        self.pa.num_fails=0;self.pa.attempts_left=13
        self.pa.setup=lambda pin:events.append('setup')
        def login():outer.login();return True
        self.pa.login=login
        self.login()
        mods=dict(login=types.SimpleNamespace(LoginUX=Login),
            glob=types.SimpleNamespace(settings={},dis=types.SimpleNamespace(busy_bar=lambda b:None)),
            callgate=types.SimpleNamespace(show_logout=lambda:events.append('logout')),
            ux=types.SimpleNamespace(ux_show_story=story),
            pincodes=types.SimpleNamespace(pa=self.pa,EPIN_I_AM_BRICK=-105,EPIN_AUTH_FAIL=-112))
        with patch.dict(sys.modules,mods):grant=asyncio.run(ui.before_discovery(self.request))
        self.assertIsNotNone(grant);self.assertFalse(self.c.normal);self.assertEqual(self.flash.commits,0)
        grant.start(self.request);grant.check(self.request);grant.close()
        self.assertEqual(events,['setup'])

    def test_seed_hook_only_fresh_generation_and_commit_has_no_suspension(self):
        tree=ast.parse((SHARED/'seed.py').read_text())
        users=[]
        for path in SHARED.glob('*.py'):
            # Audit repository-owned source, not aliases into optional pinned
            # dependencies (which need not be initialized for this host suite).
            if path.is_symlink():
                continue
            for fn in ast.parse(path.read_text()).body:
                if isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    if any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='_prepare_generated_seed' for n in ast.walk(fn)):
                        users.append((path.name,fn.name))
        self.assertEqual(users,[('seed.py','make_new_wallet')])
        commit=next(n for n in tree.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='commit_new_words')
        self.assertFalse(any(isinstance(n,ast.Await) for n in ast.walk(commit)))

    def test_generated_seed_flow_expected_before_approval_12_24_and_cancel(self):
        for words_count in (12,24):
            for mode in ('success','cancel-words','wrong-words','cancel-optional','source-during-story','words-during-story','temporary-during-story','context-during-story','login-during-story','cancel-pin'):
                with self.subTest(words=words_count,mode=mode):
                    self.setUp();self.pa.primary=bytearray(72);events=[];secret=bytearray(range(32));messages=[];approved_words=[]
                    entropy=bytes(secret[:16 if words_count==12 else 32])
                    def encode_secret(seed_phrase):events.append('expected');return encoded(bytes(seed_phrase))
                    async def generate(purpose):events.append('generate-hw');return secret
                    async def approve(seed,nwords):
                        self.assertIn('expected',events);events.append('approve')
                        if mode=='cancel-words':return None
                        approved_words[:] = list((b'X'*len(entropy)) if mode=='wrong-words' else entropy)
                        return approved_words
                    async def commit(words):
                        events.append('commit');self.pa.primary=encoded(bytes(words));self.counter+=32;self.epoch=self.counter;self.c.normal=True
                    async def pin():
                        events.append('fresh-pin')
                        if mode=='cancel-pin':self.c.cancel();return False
                        self.login();self.c.current();return True
                    async def story(message,**kw):
                        messages.append(message)
                        if kw.get('title')=='Optional PQSB v2':
                            self.assertIn('commit',events)
                            self.assertIsNone(self.c.pending)
                            self.assertIn('does not sign a payment',message)
                            events.append('explain-optional')
                            if mode=='cancel-optional':return 'x'
                            if mode=='source-during-story':self.pa.primary=encoded(b'Z'*len(entropy))
                            if mode=='words-during-story':approved_words[0]^=1
                            if mode=='temporary-during-story':self.pa.tmp_value=bytes(self.pa.primary)
                            if mode=='context-during-story':self.C.clear()
                            if mode=='login-during-story':self.login()
                        return 'y'
                    sys.modules['pqsb_ux']=types.SimpleNamespace(fresh_pin=pin)
                    namespace=dict(generate_seed_with_user_entropy=generate,PURPOSE_MASTER=b'public',
                        approve_word_list=approve,commit_new_words=commit,pa=self.pa,
                        version=types.SimpleNamespace(has_qwerty=True),SecretStash=types.SimpleNamespace(encode=encode_secret),
                        seed_words_to_encoded_secret=lambda words:encoded(bytes(words)),blank_object=blank,ux_show_story=story)
                    tree=ast.parse((SHARED/'seed.py').read_text())
                    fn=next(n for n in tree.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='make_new_wallet')
                    exec(compile(ast.Module(body=[fn],type_ignores=[]),'seed-hook','exec'),namespace)
                    asyncio.run(namespace['make_new_wallet'](words_count))
                    self.assertFalse(any(secret));self.assertIsNone(self.c.pending)
                    if mode=='success':
                        self.assertEqual(self.c.current().state['accounts'],[])
                        self.assertEqual(self.pa.primary,encoded(entropy))
                    else:self.assertEqual(self.flash.commits,0)
                    if mode in ('cancel-optional','source-during-story','words-during-story','temporary-during-story','context-during-story','login-during-story'):
                        self.assertNotIn('fresh-pin',events)

if __name__=='__main__':unittest.main()
