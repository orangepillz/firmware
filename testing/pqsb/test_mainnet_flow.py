#!/usr/bin/env python3
"""Offline MAINNET-format v1 actual Q GUI/LCD/QR round trip with PUBLIC synthetic funding.

Opt-in simulator SE and file-backed flash are models, not physical Q evidence.
No network node, host signing key, transaction broadcast or live-chain funding.
Requires ckcc.client, Pillow, Node/Playwright+Chrome, and an explicit verifier.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time



def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def run(args):
    heap=os.environ.setdefault('COLDCARD_SIM_HEAP','512k')
    if heap.lower() != '512k':
        raise ValueError('F7 acceptance requires COLDCARD_SIM_HEAP=512k; larger or alternate heaps are not accepted')
    firmware=args.firmware.resolve()
    recovery_path=args.recovery_helper or Path(__file__).with_name('recovery.py')
    recovery=load_module('mainnet_setup',recovery_path)
    metadata=load_module('mainnet_evidence_support',recovery_path.with_name('recovery_support.py'))
    QSimulator=recovery.driver_type(firmware)
    app = args.companion.resolve()/'pqai-btc-everything/implementation-app'
    if not app.is_dir(): raise ValueError('expected companion repository root')
    sys.path.insert(0,str(app))
    from qsb2.coldcard import bbqr, payment, public
    from qsb2.coldcard.store import Store
    from qsb2.tx import segwit_address
    verifier = payment.ConsensusVerifier(args.consensus_verifier)
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='pqsb-q-flow-'))
    output.mkdir(parents=True,exist_ok=True)
    if (output/'watch.sqlite').exists():
        raise ValueError('use a fresh evidence directory; existing watch database retained')
    evidence = dict(scope='Actual Q GUI + native engine; PUBLIC synthetic funding; modeled SE/file flash; no broadcast or physical Q claim',
        construction=args.construction, network=args.network, derivation_version=1, profile=64 if args.construction=='segwit-pins' else 92, output=str(output), qr={}, stages={},
        heap_requested=heap, acceptance_heap_bytes=512*1024,
        simulator_binary=os.environ.get('COLDCARD_SIM_BINARY','simulator default'))
    for prefix,repository in (('firmware',firmware),('companion',args.companion.resolve())):
        evidence.update(metadata.git_metadata(repository,prefix))
        evidence[prefix+'_full_status']=subprocess.check_output(
            ['git','status','--porcelain','--untracked-files=normal','--ignore-submodules=none'],
            cwd=repository,text=True).splitlines()
    binary=Path(os.environ.get('COLDCARD_SIM_BINARY',str(firmware/'unix/coldcard-mpy')))
    if binary.is_file(): evidence['simulator_binary_sha256']=hashlib.sha256(binary.read_bytes()).hexdigest()
    started=time.monotonic()
    assets=app/'qsb2/coldcard/assets'
    env=dict(os.environ)
    env.setdefault('NODE_PATH',str(firmware.parent/'toolchains/browser-test/node_modules'))
    store=Store(output/'watch.sqlite')
    with QSimulator(args.python,output/'simulator.log') as q:
        if args.trace_errors:
            # Diagnostic-only constructor wrapper: traceback locations, never
            # request bytes, roots, scalars, locals or exception frame contents.
            q.execute('''
import pqsb_signer
def trace_method(method):
    def checked(self, *args):
        try:
            return method(self, *args)
        except BaseException as exc:
            import sys
            sys.print_exception(exc)
            raise
    return checked
pqsb_signer.Signing.approve = trace_method(pqsb_signer.Signing.approve)
pqsb_signer.Signing.prepare_commit = trace_method(pqsb_signer.Signing.prepare_commit)
def trace_signing(raw, factory=pqsb_signer.Signing):
    try:
        return factory(raw)
    except BaseException as exc:
        import sys
        sys.print_exception(exc)
        raise
pqsb_signer.Signing = trace_signing
''')
            evidence['diagnostic_signing_wrappers']=True
        def story(text):
            def ready():
                current='\n'.join(q.story())
                if text in current: return True
                if 'PQSB unavailable' in current:
                    raise AssertionError(current)
                return False
            q.wait(ready, text, timeout=90)
            return q.story()
        def wait_screen(predicate,label,timeout=20):
            def ready():
                current=q.screen()
                if 'PQSB unavailable' in current: raise AssertionError(current)
                return predicate(current)
            q.wait(ready,label,timeout)
        def choose(key, expected):
            q.key(key); return story(expected)
        def memory(label):
            q.execute('global gc; import gc; gc.collect()')
            evidence['stages'][label]=dict(elapsed_seconds=round(time.monotonic()-started,3),
                heap_allocated=q.value('gc.mem_alloc()'),heap_free=q.value('gc.mem_free()'))
            (output/'progress.json').write_text(json.dumps(dict(status='running', evidence=evidence),indent=2)+'\n')
        def save_then_capture(kind,label):
            # Enter with the actual output chooser visible. SD establishes length,
            # then independent native LCD pixels must decode to exactly these bytes.
            story('Save to microSD')
            before=set((q.work/'MicroSD').glob('pqsb*'))
            q.key('2'); story('Saved and read back:')
            after=set((q.work/'MicroSD').glob('pqsb*'))
            new=[p for p in after-before if p.is_file() and p.suffix=={'J':'.json','P':'.psbt','T':'.txn'}[kind]]
            # Numbered names from CardSlot also count; never read simulator globals.
            if len(new)!=1: raise AssertionError('expected one new SD export: '+repr(new))
            raw=new[0].read_bytes(); (output/(label+'.'+kind)).write_bytes(raw)
            q.key('\r'); story('Save to microSD')
            folder=q.capture_qr()
            for old in folder.glob('*.png'): old.unlink()
            try:
                q.key('1')
                count=math.ceil(len(raw)/465)
                q.wait(lambda:len(list(folder.glob('*.bin')))>=count,'all '+label+' LCD frames',timeout=max(30,count*.6))
                q.key('\x1b'); story('Save to microSD')
            finally: q.stop_capture()
            QSimulator.render_captured(folder)
            frames=json.loads(subprocess.check_output(['node',str(firmware/'testing/pqsb/decode_rendered.cjs'),str(assets),str(folder)],env=env,text=True))
            collector=bbqr.Collector((kind,))
            result=None
            for frame in frames: result=collector.add(frame)
            if not result or not result['complete'] or result['bytes']!=raw:
                raise AssertionError('LCD QR and SD export differ for '+label)
            target=output/(label+'-lcd'); shutil.copytree(folder,target)
            evidence['qr'][label]=dict(frames=len(frames),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            q.key('\x1b')
            return raw

        # Explicit public fixture entropy, actual fresh-seed approval and PIN
        # provenance flow. No journal/provenance record is fabricated.
        device=recovery.Device(q,b'main-v1-A000')
        device.generate();device.passphrase('TREZOR')
        if q.value("__import__('chains').current_chain().ctype")!='BTC':
            q.choose_menu('Advanced/Tools');q.choose_menu('Danger Zone');q.choose_menu('Testnet Mode')
            q.wait(lambda:'Bitcoin' in q.menu(),'ordinary network selection')
            q.choose_menu('Bitcoin')
            q.wait(lambda:'Testnet Mode' in q.menu(),'network setting applied')
            q.key('\x1b');q.key('\x1b')
            q.wait(lambda:'Ready To Sign' in q.menu(),'normal Bitcoin menu')
        assert q.value("__import__('chains').current_chain().ctype")=='BTC'
        evidence['device_chain_after_seed_and_passphrase']='BTC'
        evidence['fresh_provenance_provenance']=True
        memory('fresh_provenance_mainnet_setup')
        q.choose_menu('PQSB'); story('Enroll account')
        choose('2','PQSB construction')
        choose('1' if args.construction=='segwit-pins' else '2','Classical profile')
        choose('1','next sequential account')
        q.key('\r'); q.pin(); story('Account committed')
        q.key('\r'); story('Enroll account')
        choose('1','PQSB accounts'); choose('1','Allocate receive')
        batches=[]
        for role,key in [('receive','2'),('change','3')]:
            choose(key,'Allocation is permanent')
            q.key('\r'); q.pin(); vault_review='\n'.join(story('Compare this identity and destination'))
            q.key('\r'); story('Save to microSD')
            raw=save_then_capture('J',role)
            batch=public.parse_public(raw)
            assert batch['network']=='main' and batch['construction']==args.construction
            assert batch['derivation_version']==1 and batch['purpose']=='allocated'
            assert batch['profile']==(64 if args.construction=='segwit-pins' else 92)
            assert batch['account']=='00'*32
            assert batch['vaults'][0]['role']==role and batch['vaults'][0]['index']=='0'
            reconstructed=public.reconstruct_public(batch)[0]
            assert batch['wallet_id'] in vault_review
            if args.construction=='segwit-pins':
                assert reconstructed['address'] in vault_review
            else:
                assert hashlib.sha256(bytes.fromhex(reconstructed['script_pubkey'])).hexdigest() in vault_review
            store.import_batch(raw,'Actual Q public test')
            batches.append(batch)
            story('Allocate receive')
        assert batches[0]['wallet_id']==batches[1]['wallet_id']
        wid=batches[0]['wallet_id']
        evidence['wallet_id']=wid
        memory('allocated_and_exported')
        funding_script=bytes.fromhex(public.reconstruct_public(batches[0])[0]['script_pubkey'])
        funding=payment.serialize_tx(dict(version=2,locktime=0,inputs=[dict(prevout=b'\x11'*32+bytes(4),
            script_sig=b'',witness=[],sequence=0xffffffff)],outputs=[(100000,funding_script)]))
        recipient=segwit_address(args.network,0,b'\x22'*20)
        request_id='actual-q-ui-public-test'
        store.prepare_payment(wid,'receive','0',funding_tx=funding,vout=0,recipient=recipient,
            amount=89000,fee=1000,request_id=request_id,expected_outpoint=payment.txid(funding)+':0')
        request=store.payment_request(request_id)
        (output/'request.psbt').write_bytes(request)
        (output/'synthetic-funding.txn').write_bytes(funding)
        q.key('\x1b'); story('Enroll account')
        choose('3','Scan BBQr PSBT'); q.key('1')
        wait_screen(lambda s:'Scan PQSB PSBT' in s,'scanner request prompt')
        frames=bbqr.encode(request,'P',encoding='Z',version=15)
        for frame in frames: q.scan(frame)
        story('PQSB review')
        # Assert the actual review stories expose identity, one-time warning and
        # every output before sending the user's explicit Enter approvals.
        head='\n'.join(q.story())
        assert wid in head and 'main' in head and 'One-time vault' in head
        assert 'classical' in head.lower()
        q.key('\r'); inp='\n'.join(story('PQSB input'))
        assert '100000 sats' in inp and 'Fee: 1000 sats' in inp
        q.key('\r'); recipient_story='\n'.join(story('Output 1'))
        assert recipient in recipient_story and '89000 sats' in recipient_story
        q.key('\r'); change_story='\n'.join(story('Output 2'))
        assert 'Verified PQSB change' in change_story and '10000 sats' in change_story
        q.key('\r'); story('Approve PQSB'); search_start=time.monotonic(); q.key('\r')
        q.key('p'); wait_screen(lambda s:'PQSB paused' in s,'RAM search pause')
        q.key('p'); wait_screen(lambda s:'PQSB searching' in s or 'PIN' in s,'RAM search resume')
        evidence['ram_pause_resume']=True
        wait_screen(lambda s:'PIN' in s,'native search completion and fresh PIN',timeout=args.search_timeout)
        evidence['search_seconds']=round(time.monotonic()-search_start,3)
        q.pin(); story('Signed PSBT (P)')
        memory('committed')
        choose('1','Save to microSD'); signed=save_then_capture('P','signed')
        story('Final transaction (T)'); choose('2','Save to microSD'); raw_tx=save_then_capture('T','transaction')
        result=store.accept_result(request_id,signed,'P',verifier)
        assert result['verified'] and result['state']=='authorized'
        assert store.payment_result(request_id,'T')==raw_tx
        assert store.accept_result(request_id,raw_tx,'T',verifier)==result
        # Modified output and a replay as a new intent must be rejected.
        bad=payment.parse_tx(raw_tx)
        bad['outputs'][0]=(bad['outputs'][0][0]-1,bad['outputs'][0][1])
        try: payment.reconcile(request,payment.serialize_tx(bad),'T',verifier=verifier)
        except ValueError: pass
        else: raise AssertionError('changed payment accepted')
        try:
            store.prepare_payment(wid,'receive','0',funding_tx=funding,vout=0,recipient=recipient,
                amount=89000,fee=1000,request_id='replay-new-intent')
        except ValueError: pass
        else: raise AssertionError('one-time vault replay accepted')
        # Leave completed operation; use the actual account's readonly re-export.
        q.key('\x1b'); story('Enroll account'); choose('1','PQSB accounts'); choose('1','Re-export signed result')
        choose('5','Select vault'); choose('1','Signed PSBT (P)'); choose('1','Save to microSD')
        reexport=save_then_capture('P','reexport')
        assert reexport==signed
        memory('reexported')
        q.key('\x1b'); story('Allocate receive'); q.key('\x1b'); story('Enroll account')
        choose('3','Scan BBQr PSBT'); q.key('1')
        wait_screen(lambda s:'Scan PQSB PSBT' in s,'replay scan prompt')
        for frame in frames: q.scan(frame)
        replay_story='\n'.join(story('PQSB unavailable'))
        assert 'vault missing or already authorized' in replay_story
        evidence['device_replay_rejected']=True
        evidence.update(txid=result['txid'],consensus_verified=True,changed_output_rejected=True,
            new_intent_replay_rejected=True,exact_reexport=True,request_bytes=len(request),
            request_frames=len(frames),signed_psbt_bytes=len(signed),transaction_bytes=len(raw_tx))
    evidence['elapsed_seconds']=round(time.monotonic()-started,3)
    (output/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    return evidence


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--python',default=sys.executable)
    p.add_argument('--companion',type=Path,required=True)
    p.add_argument('--consensus-verifier',type=Path,required=True)
    p.add_argument('--construction',choices=('segwit-pins','legacy'),default='segwit-pins')
    p.add_argument('--network',choices=('main',),default='main')
    p.add_argument('--firmware',type=Path,default=Path(__file__).resolve().parents[2])
    p.add_argument('--recovery-helper',type=Path,help='Defaults to F6 recovery.py beside this harness')
    p.add_argument('--search-timeout',type=int,default=1800)
    p.add_argument('--output',type=Path)
    p.add_argument('--trace-errors',action='store_true',help='test-only signing-stage tracebacks; adds small diagnostic heap overhead')
    args=p.parse_args()
    print(json.dumps(run(args),indent=2))


if __name__=='__main__': main()
