#!/usr/bin/env python3
"""Real native Q replacement-device recovery acceptance.

Uses deliberately public BIP39 fixtures, isolated regtest coins and simulator
hardware models. Runs provisioning, mnemonic restoration, public discovery,
companion bulk scanning and missing-authority signing rejection at 512 KiB.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import textwrap
import time

ROOT=Path(__file__).resolve().parents[2].parent
MNEMONIC=' '.join(['abandon']*11+['about'])
PASSPHRASE='TREZOR'
UID_A=b'recovery-A00'
UID_B=b'recovery-B00'
# Fixed published discovery plan; NEVER derive it from A's exports/funding IDs.
EARLY=dict(format='coldcard-pqsb-discovery-request',version=2,network='regtest',
           construction='segwit-pins',profile=64,account_index='0',role='receive',start='0',count=4)
LATER=dict(EARLY,start='4',count=4)
# Sequential totals: 8 + 4 + 3 + 1 = 16 permanent vault records.
ALLOCATIONS=(('segwit-pins',64,0,'receive',8),('segwit-pins',64,0,'change',4),
             ('segwit-pins',64,1,'receive',3),('legacy',92,0,'receive',1))


def import_file(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


def driver_type(firmware):
    helper=import_file('recovery_q_simulator',firmware/'testing/pqsb/q_simulator.py')
    class EmptyQ(helper.QSimulator):
        def __init__(self,python,log):
            super().__init__(python,log,flags=['-l','--set','chain=XRT'])
            self.firmware=firmware
        def wait(self,predicate,label,timeout=20):
            if label=='normal Q menu':
                predicate=lambda:self.value("__import__('pincodes').pa.is_successful()")
            return super().wait(predicate,label,timeout)
    return EmptyQ


class Device:
    """Controller invokes reviewed device functions; all authorization uses PIN UX."""
    def __init__(self,q,uid):
        self.q=q
        self.q.execute("""
import pqsb_authority, pqsb_journal, machine
from pincodes import pa
assert pa.is_secret_blank() and not pa.tmp_value
assert pqsb_journal.is_erased(pqsb_authority.coordinator().backend)
# Simulated hardware identity injection before any seed/provenance/authority.
# The pre-seed empty coordinator is discarded, then normal login reauthenticates.
pqsb_authority._instance = None
machine.unique_id = lambda: %r
pa.reset(); assert pa.login()
assert pqsb_authority.coordinator().uid == machine.unique_id()
assert pqsb_journal.is_erased(pqsb_authority.coordinator().backend)
""" % uid)
        assert self.q.value("__import__('pqsb_authority').coordinator().uid")==uid
        self.heap=self.q.value("(__import__('gc').mem_alloc(),__import__('gc').mem_free())")
        assert 500_000<=sum(self.heap)<=524_288,self.heap
    def launch(self,body):
        # A UX-stack task avoids competing key consumers. No direct state mutation.
        self.q.execute('''
from ux import abort_and_goto
_rq_done=False
_rq_error=None
class RecoveryTask:
    async def interact(self):
        global _rq_done, _rq_error
        try:
%s
        except BaseException as exc:
            _rq_error=type(exc).__name__+': '+str(exc)
        finally:
            _rq_done=True
            from actions import goto_top_menu
            goto_top_menu()
abort_and_goto(RecoveryTask())
''' % textwrap.indent(textwrap.dedent(body).strip(),'            '))
    def done(self,timeout=60,allow_error=False):
        self.q.wait(lambda:self.q.value('_rq_done'),'device operation completion',timeout)
        error=self.q.value('_rq_error')
        if error and not allow_error:raise AssertionError(error)
        return error
    def story(self,needle,timeout=60,poll_seconds=0):
        last_poll=[0]
        def ready():
            now=time.monotonic()
            if now-last_poll[0]<poll_seconds:return False
            last_poll[0]=now
            if self.q.value('_rq_done'):
                raise AssertionError('operation finished early: '+str(self.q.value('_rq_error')))
            return needle in '\n'.join(self.q.story())
        self.q.wait(ready,needle,timeout)
        return self.q.story()
    def generate(self):
        # Replace only entropy source, never approval/provisioning checks. Known
        # 12-word fixture entropy is zero; the production hook checks installed words.
        self.launch('''
import seed
original=seed.generate_seed_with_user_entropy
from pqsb_authority import coordinator
_manager=coordinator()
_prepare=_manager._prepare_generated_seed
def capture_prepare(expected):
    global _provision_error
    try: return _prepare(expected)
    except BaseException as exc:
        _provision_error=type(exc).__name__+': '+str(exc)
        raise
_manager._prepare_generated_seed=capture_prepare
_provision_error=None
async def public_entropy(purpose): return bytes(32)
seed.generate_seed_with_user_entropy=public_entropy
try: await seed.make_new_wallet(12)
finally:
    seed.generate_seed_with_user_entropy=original
    _manager._prepare_generated_seed=_prepare
''')
        self.story('Record these 12 secret words');self.q.key('6')
        self.story('Skipping the quiz');self.q.key('\r')
        self.story('Optional PQSB v2');self.q.key('\r')
        try: self.q.pin()
        except BaseException:
            print('Provision diagnostic:',self.q.value('_provision_error'),flush=True)
            raise
        self.done()
        assert self.q.value("'provenance' in __import__('pqsb_authority').coordinator().current().state")
    def restore(self):
        # Invoke the actual ordinary import action and type the public fixture
        # through Q's word-completion UI; callback is ordinary commit_new_words.
        self.launch("from actions import start_seed_import\nawait start_seed_import(None,None,type('Item',(),{'arg':12})())")
        self.q.wait(lambda:'Enter Seed Words' in self.q.screen(),'mnemonic entry')
        for index,word in enumerate(MNEMONIC.split()):
            expected_count=index+1 if word=='abandon' else 1
            for letter in word:
                self.q.key(letter)
                if self.q.screen().count(word)>=expected_count:break
            else: raise AssertionError('public fixture word was not accepted by native entry UI')
        self.q.wait(lambda:'Valid words!' in self.q.screen(),'valid mnemonic checksum')
        self.q.key('\r');self.done()
        assert self.q.value("__import__('pqsb_journal').is_erased(__import__('pqsb_authority').coordinator().backend)")
    def passphrase(self,value):
        self.launch('''
import seed
assert await seed.set_bip39_passphrase(%r,bypass_tmp=True,summarize_ux=False)
''' % value)
        self.done()
    def allocate_fixture(self):
        exports=[]
        for construction,profile,account,role,count in ALLOCATIONS:
            # Enroll only on the first role for each account. Actual coordinator
            # derives tags/indexes and actual fresh_pin commits every transition.
            if role=='receive':
                self.launch('''
from pqsb_authority import coordinator
from pqsb_ux import fresh_pin
coordinator().prepare_enrollment('regtest',%r,%d,version=2)
assert await fresh_pin()
''' % (construction,profile))
                self.q.pin();self.done()
            expr="next(a for a in __import__('pqsb_wallet').accounts() if a['construction']==%r and a['profile']==%d and int(a['account'],16)==%d)" % (construction,profile,account)
            selected=self.q.value(expr)
            for index in range(count):
                self.launch('''
from pqsb_wallet import prepare_allocate
from pqsb_ux import fresh_pin
assert prepare_allocate(%r,%r,1)==[%d]
assert await fresh_pin()
''' % (selected['wallet_id'],role,index))
                self.q.pin();self.done()
            # Use actual public verification/output/file UX for the funded index.
            before=set((self.q.work/'MicroSD').glob('pqsb*.json'))
            self.launch('from pqsb_ux import _public\nawait _public(%r,%r,%d)' % (selected,role,count-1))
            self.story('Compare this identity and destination');self.q.key('\r')
            self.story('Save to microSD');self.q.key('2');self.story('Saved and read back:')
            paths=set((self.q.work/'MicroSD').glob('pqsb*.json'))-before
            assert len(paths)==1
            exports.append(next(iter(paths)).read_bytes())
            self.q.key('\r');self.story('Save to microSD');self.q.key('\x1b');self.done()
        assert self.q.value("len(__import__('pqsb_authority').coordinator().current().state['vaults'])")==16
        return exports
    def discover_interval(self,request):
        from qsb2.coldcard.bbqr import encode
        before=set((self.q.work/'MicroSD').glob('pqsb-discovery*.ndjson'))
        self.launch('from pqsb_discovery_ux import run\nfrom pqsb_provenance_ux import before_discovery\nawait run(before_discovery)')
        self.story('Discovery request');self.q.key('1')
        self.q.wait(lambda:'Scan' in self.q.screen(),'discovery scanner')
        for frame in encode(json.dumps(request).encode(),'J',encoding='2',version=15):self.q.scan(frame)
        self.story('DISCOVERY ONLY');self.q.key('\r')
        self.story('PQSB discovery barrier');self.q.key('\r');self.q.pin()
        self.story('Public discovery output');self.q.key('1')
        self.story('public vaults',timeout=180)
        paths=set((self.q.work/'MicroSD').glob('pqsb-discovery*.ndjson'))-before
        assert len(paths)==1
        raw=next(iter(paths)).read_bytes()
        self.q.key('\r');self.done();return raw
    def sweep(self,cancel=False):
        before=set((self.q.work/'MicroSD').glob('pqsb-sweep*.ndjson'))
        self.launch('from pqsb_discovery_ux import run\nfrom pqsb_provenance_ux import before_discovery\nawait run(before_discovery)')
        self.story('Discovery request');self.q.key('3')
        self.story('accounts 0..7');self.q.key('\r')
        self.story('PQSB discovery barrier');self.q.key('\r');self.q.pin()
        if cancel:
            self.q.wait(lambda:'Public sweep' in self.q.screen(),'active public sweep',120)
            self.q.key('\x1b');self.story('Canceled after',timeout=180)
        else:self.story('Exported 3328 public vaults',timeout=7200,poll_seconds=5)
        paths=set((self.q.work/'MicroSD').glob('pqsb-sweep*.ndjson'))-before
        assert len(paths)==1
        path=next(iter(paths))
        self.q.key('\r');self.done();return path
    def reject_request(self,raw):
        from qsb2.coldcard.bbqr import encode
        self.launch('from pqsb_ux import sign_request\nawait sign_request()')
        self.story('Scan BBQr PSBT');self.q.key('1')
        self.q.wait(lambda:'Scan PQSB PSBT' in self.q.screen(),'PSBT scan')
        for frame in encode(raw,'P',encoding='Z',version=15):self.q.scan(frame)
        error=self.done(180,allow_error=True)
        assert error and any(word in error.lower() for word in ('authority','journal','authentication','provenance')),error
        assert self.q.value("__import__('pqsb_journal').is_erased(__import__('pqsb_authority').coordinator().backend)")
        return error


def import_and_scan(raw,store,core):
    import io
    from qsb2.coldcard.discovery import import_stream
    from qsb2.coldcard.chain import scan
    result=import_stream(store,io.BytesIO(raw))
    coins=[]
    for wid in result['wallet_ids']:
        snapshot=store.snapshot(wid)
        observed=scan(snapshot,core.rpc,max_blocks=2000)
        if observed['status']!='current':
            print('Core scan diagnostic:',core.process.poll(),core.rpc.cookie.exists(),core.call('getblockcount'),flush=True)
            print('Core RPC retry:',core.rpc.call('getblockchaininfo')['blocks'],flush=True)
        assert observed['status']=='current',observed
        assert store.save_observation(wid,snapshot['generation'],observed)
        coins.extend(dict(coin,wallet_id=wid) for coin in observed['view']['utxos'])
    return coins


def run(args):
    if not args.legacy_nonstandard:raise ValueError('mixed-construction fixture needs explicit isolated nonstandard regtest node')
    if os.environ.get('COLDCARD_SIM_HEAP','').lower() != '512k':
        raise ValueError('acceptance requires explicit COLDCARD_SIM_HEAP=512k')
    binary=Path(os.environ['COLDCARD_SIM_BINARY']).resolve()
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'harness-source.txt').write_bytes(Path(__file__).read_bytes())
    (args.output/'core-helper-source.txt').write_bytes(Path(__file__).with_name('recovery_support.py').read_bytes())
    app=args.companion.resolve()/'pqai-btc-everything/implementation-app'
    sys.path.insert(0,str(app))
    from qsb2.coldcard import public,payment
    from qsb2.coldcard.store import Store
    from qsb2.coldcard.web import WatchApp
    from recovery_support import IsolatedCore, scan_recovery_wallets, git_metadata
    Q=driver_type(args.firmware.resolve())
    evidence=dict(heap='512k',
        status='running',scope='native Q models; isolated nonstandard regtest; no physical recovery claim',
        binary=str(binary),binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        core_helper_sha256=hashlib.sha256(Path(__file__).with_name('recovery_support.py').read_bytes()).hexdigest(),
        firmware_source_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((args.firmware/'shared').glob('pqsb*.py'))},
        uid_a=UID_A.hex(),uid_b=UID_B.hex(),seed_fixture_public=True,mnemonic_entry_ui=True,
        gates={'v1_compatibility':'not-run-here','offline_mainnet_vectors':'not-run-here'})
    evidence.update(git_metadata(args.firmware, 'firmware'))
    evidence.update(git_metadata(args.companion, 'companion'))
    assert UID_A!=UID_B and len(UID_A)==len(UID_B)==12
    started=time.monotonic()
    def record(): (args.output/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    record()
    try:
        with IsolatedCore(args.core_bin,args.output/'core',legacy=True) as core:
            expected=[]
            with Q(args.python,args.output/'A.log') as qa:
                a=Device(qa,UID_A);a.generate();a.passphrase(PASSPHRASE)
                print('PASS A fresh seed provenance and actual passphrase',flush=True)
                evidence.update(stage='A-provisioned',a_initial_heap=a.heap);record()
                for raw in a.allocate_fixture():
                    batch=public.parse_public(raw);vault=public.reconstruct_public(batch)[0]
                    tx,index,block=core.fund(bytes.fromhex(vault['script_pubkey']))
                    expected.append(dict(wallet_id=batch['wallet_id'],role=vault['role'],index=vault['index'],
                        script=vault['script_pubkey'],outpoint=payment.txid(tx)+':'+str(index),funding=tx.hex()))
            print('PASS A 16 sequential allocations and four Core-funded targets',flush=True)
            evidence.update(stage='A-funded',funded_fixture_count=len(expected));record()
            # Expected A metadata is HOST-ONLY assertion data, never passed to B.
            (args.output/'A-expected-public.json').write_text(json.dumps(expected,indent=2)+'\n')
            with Q(args.python,args.output/'B-first.log') as qb:
                b=Device(qb,UID_B);b.restore();b.passphrase('wrong public fixture passphrase')
                wrong=Store(args.output/'wrong.sqlite')
                assert not import_and_scan(b.discover_interval(LATER),wrong,core)
                b.passphrase(PASSPHRASE)
                prefix=b.sweep(cancel=True)
                count=sum(1 for _ in prefix.open('rb'));assert 0<count<3328
                evidence['cancelled_prefix_lines']=count
                print('PASS wrong-passphrase scan and canceled discovery:',count,flush=True)
                evidence.update(stage='B-canceled',b_initial_heap=b.heap);record()
            # Reboot as a replacement again: fresh journal, only mnemonic/passphrase.
            # No checkpoint or A metadata is needed; restart enumeration at zero.
            store=Store(args.output/'fresh-watch.sqlite')
            with Q(args.python,args.output/'B-restarted.log') as qb:
                b=Device(qb,UID_B);b.restore();b.passphrase(PASSPHRASE)
                assert not import_and_scan(b.discover_interval(EARLY),store,core)
                later=import_and_scan(b.discover_interval(LATER),store,core)
                assert len(later)==1 and later[0]['index']=='7'
                print('PASS restored B empty gap then expansion to index7',flush=True)
                evidence.update(stage='B-range-expansion');record()
                sweep=b.sweep()
                print('PASS full native discovery sweep export',flush=True)
                evidence.update(stage='B-full-sweep-exported',sweep_bytes=sweep.stat().st_size);record()
                # Stream import; never copy the full ~35 MB into an HTTP body or RAM.
                from qsb2.coldcard.discovery import import_stream
                with sweep.open('rb') as stream:summary=import_stream(store,stream)
                assert summary['batches']==3328
                coins,scan_report=scan_recovery_wallets(store,core,per_wallet=args.per_wallet_scan)
                evidence.update(stage='B-chain-scan-complete',chain_scan=scan_report);record()
                from qsb2.coldcard.chain import scan
                assert {(c['wallet_id'],c['role'],c['index'],c['outpoint']) for c in coins}=={(c['wallet_id'],c['role'],c['index'],c['outpoint']) for c in expected}
                watch=WatchApp(store,{'regtest':core.rpc})
                rejections=[]
                for n,coin in enumerate(coins):
                    expected_coin=next(c for c in expected if c['outpoint']==coin['outpoint'])
                    wallet=store.wallet(coin['wallet_id'])
                    observed_vault=next(v for v in wallet['vaults'] if (v['role'],v['index'])==(coin['role'],coin['index']))
                    assert observed_vault['script_pubkey']==expected_coin['script']
                    # Full enumeration/scanning can exceed the observation TTL.
                    snapshot=store.snapshot(coin['wallet_id'])
                    observation=scan(snapshot,core.rpc,max_blocks=2000)
                    assert observation['status']=='current'
                    assert store.save_observation(coin['wallet_id'],snapshot['generation'],observation)
                    request=watch.route('/api/watch/payment/prepare',dict(wallet_id=coin['wallet_id'],outpoint=coin['outpoint'],
                        recipient=core.recipient,amount=99000,fee=1000,change=False,request_id='recovery-sweep-'+str(n)))
                    raw=store.payment_request(request['request_id'])
                    rejections.append(b.reject_request(raw))
                evidence.update(coverage_vaults=3328,coverage_wallets=104,funded_matches=len(coins),
                    replacement_signing_rejections=rejections,wrong_passphrase_empty=True,empty_gap_then_expansion=True,
                    cancelled_and_restarted_from_seed_only=True)
            evidence.update(status='passed-core-recovery-flow',stage='complete',elapsed_seconds=time.monotonic()-started)
            record()
    except BaseException as exc:
        evidence.update(status='failed',error=type(exc).__name__+': '+str(exc));record();raise
    return evidence

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--firmware',type=Path,required=True);p.add_argument('--companion',type=Path,default=ROOT/'pqsb')
    p.add_argument('--core-bin',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--per-wallet-scan',action='store_true',help='diagnostic individual scan path; default uses production bulk API')
    p.add_argument('--python',default=sys.executable);p.add_argument('--legacy-nonstandard',action='store_true')
    print(json.dumps(run(p.parse_args()),indent=2))


if __name__=='__main__': main()
