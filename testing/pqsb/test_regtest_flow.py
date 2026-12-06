#!/usr/bin/env python3
"""Isolated live regtest -> actual Q GUI/native signer -> watch app.

Uses only Q-exported PUBLIC commitments and public PSBT/transaction bytes.
An isolated Core wallet supplies ordinary funding coins; no host PQSB secrets.
Q secure element and journal flash are simulator models, not physical evidence.
Legacy requires --legacy-nonstandard and a separate fresh nonstandard datadir.
Uses actual companion canvas pixels decoded by its pinned QR worker and native
LCD PNGs supplied as camera video through Chrome getUserMedia. These paths do
not imply physical camera/optics validation.
"""
import argparse
from contextlib import ExitStack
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
import threading

FIRMWARE = Path(os.environ.get('PQSB_FIRMWARE', str(Path(__file__).resolve().parents[2]))).resolve()
ROOT = FIRMWARE.parent
sys.path.insert(0, str(FIRMWARE/'testing/pqsb'))
from q_simulator import QSimulator


class LocalWatchServer:
    def __init__(self, app):
        from http.server import ThreadingHTTPServer
        from qsb2.coldcard.web import handler_for
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), handler_for(app))
        self.url = 'http://127.0.0.1:%d/?t=%s' % (self.server.server_port, app.token)
    def __enter__(self):
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self
    def __exit__(self, *_):
        self.server.shutdown(); self.server.server_close(); self.thread.join()


def native_pixels_video(folder, target):
    """Convert captured native LCD pixels to a fake-camera stream, no re-encoding."""
    from PIL import Image
    names = sorted(folder.glob('*.png'))
    if not names: raise ValueError('native LCD pixels required')
    with target.open('wb') as video:
        video.write(b'YUV4MPEG2 W640 H480 F10:1 Ip A1:1 C420jpeg\n')
        for name in names:
            image = Image.open(name).convert('L')
            if image.width > 640 or image.height > 480:
                raise ValueError('native QR frame does not fit fake camera')
            canvas = Image.new('L', (640, 480), 255)
            canvas.paste(image, ((640-image.width)//2, (480-image.height)//2))
            luminance = bytes(16 if value < 128 else 235 for value in canvas.tobytes())
            for _ in range(5):
                video.write(b'FRAME\n'); video.write(luminance); video.write(bytes([128])*(640*480//2))
    return target


from recovery_support import IsolatedCore, git_metadata


def refresh(store, app, wid):
    from qsb2.coldcard.chain import scan
    # Current harness chains have ~103 blocks; bounded whole-block scanning is
    # the production scanner, without txindex or a wallet backend.
    snapshot=store.snapshot(wid)
    observed=scan(snapshot,app.clients['regtest'],max_blocks=2000)
    assert observed['status']=='current', observed.get('error')
    assert store.save_observation(wid,snapshot['generation'],observed)
    app.sync_requests(wid,observed)
    return observed['view']



def run(args):
    heap = os.environ.setdefault('COLDCARD_SIM_HEAP', '512k').lower()
    if heap != '512k':
        raise ValueError('acceptance requires COLDCARD_SIM_HEAP=512k')
    app = args.companion.resolve()/'pqai-btc-everything/implementation-app'
    if not app.is_dir(): raise ValueError('expected companion repository root')
    sys.path.insert(0,str(app))
    from qsb2.coldcard import bbqr, payment, public
    from qsb2.coldcard.store import Store
    from qsb2.coldcard.web import WatchApp
    verifier = payment.ConsensusVerifier(args.consensus_verifier)
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='pqsb-q-flow-'))
    output.mkdir(parents=True,exist_ok=True)
    if args.network!='regtest': raise ValueError('this test requires isolated regtest')
    if (args.construction=='legacy') != args.legacy_nonstandard:
        raise ValueError('Legacy requires explicit --legacy-nonstandard; never apply it to SegWit')
    if (output/'watch.sqlite').exists():
        raise ValueError('use a fresh evidence directory; existing watch database retained')
    evidence = dict(scope='Actual Q GUI/native engine + isolated live regtest; modeled SE/file flash; no physical Q claim',
        construction=args.construction, network=args.network, derivation_version=args.derivation_version,
        output=str(output), heap=heap, qr={}, stages={})
    evidence.update(git_metadata(FIRMWARE, 'firmware'))
    evidence.update(git_metadata(args.companion, 'companion'))
    binary=Path(os.environ.get('COLDCARD_SIM_BINARY',str(FIRMWARE/'unix/coldcard-mpy')))
    evidence['simulator_binary_sha256']=hashlib.sha256(binary.read_bytes()).hexdigest()
    started=time.monotonic()
    assets=app/'qsb2/coldcard/assets'
    env=dict(os.environ)
    env.setdefault('NODE_PATH',str(ROOT/'toolchains/browser-test/node_modules'))
    store=Store(output/'watch.sqlite')
    flags=['--set','chain='+('BTC' if args.network=='main' else 'XRT')]
    recovery=None
    if args.derivation_version==2:
        spec=importlib.util.spec_from_file_location('v2_device_setup',Path(__file__).with_name('recovery.py'))
        recovery=importlib.util.module_from_spec(spec);spec.loader.exec_module(recovery)
        simulator=recovery.driver_type(FIRMWARE)(args.python,output/'simulator.log')
    else:simulator=QSimulator(args.python,output/'simulator.log',flags)
    with IsolatedCore(args.core_bin,output/'core',args.legacy_nonstandard) as core, simulator as q, ExitStack() as resources:
        watch=WatchApp(store,{'regtest':core.rpc},verifier=verifier)
        site=resources.enter_context(LocalWatchServer(watch))
        def browser(mode, **fields):
            return json.loads(subprocess.check_output(['node', str(Path(__file__).with_name('regtest_browser.cjs'))],
                input=json.dumps(dict(mode=mode, url=site.url, **fields)), text=True, env=env))
        def camera(mode, artifact, **fields):
            video=native_pixels_video(output/(artifact+'-lcd'), output/(artifact+'.y4m'))
            return browser(mode, video=str(video), **fields)
        evidence['core']=dict(version=core.call('getnetworkinfo')['version'],txindex=False,nonstandard=args.legacy_nonstandard)
        def story(text):
            def ready():
                current='\n'.join(q.story())
                if text in current: return True
                if 'PQSB unavailable' in current:
                    raise AssertionError(current)
                return False
            q.wait(ready, text, timeout=90)
            return q.story()
        def choose(key, expected):
            q.key(key); return story(expected)
        def checkpoint(label):
            evidence['stage']=label
            (output/'progress.json').write_text(json.dumps(dict(status='running',evidence=evidence),indent=2)+'\n')
        def memory(label):
            q.execute('global gc; import gc; gc.collect()')
            evidence['stages'][label]=dict(elapsed_seconds=round(time.monotonic()-started,3),
                heap_allocated=q.value('gc.mem_alloc()'),heap_free=q.value('gc.mem_free()'))
            checkpoint(label)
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
            frames=json.loads(subprocess.check_output(['node',str(FIRMWARE/'testing/pqsb/decode_rendered.cjs'),str(assets),str(folder)],env=env,text=True))
            collector=bbqr.Collector((kind,))
            result=None
            for frame in frames: result=collector.add(frame)
            if not result or not result['complete'] or result['bytes']!=raw:
                raise AssertionError('LCD QR and SD export differ for '+label)
            target=output/(label+'-lcd'); shutil.copytree(folder,target)
            evidence['qr'][label]=dict(frames=len(frames),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            q.key('\x1b')
            return raw

        if recovery:
            device=recovery.Device(q,b'live-v2-A000')
            device.generate();device.passphrase('TREZOR')
        q.choose_menu('PQSB'); story('Enroll account')
        choose('2','PQSB construction')
        choose('1' if args.construction=='segwit-pins' else '2','Classical profile')
        choose('1','next sequential account' if recovery else 'Fresh PIN creates this account')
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
            assert batch['network']==args.network and batch['construction']==args.construction
            assert batch['vaults'][0]['role']==role and batch['vaults'][0]['index']=='0'
            reconstructed=public.reconstruct_public(batch)[0]
            assert batch['wallet_id'] in vault_review
            if args.construction=='segwit-pins':
                assert reconstructed['address'] in vault_review
            else:
                assert hashlib.sha256(bytes.fromhex(reconstructed['script_pubkey'])).hexdigest() in vault_review
            imported=camera('import', role, label='Actual Q public test')
            assert imported['wallet_id']==batch['wallet_id']
            batches.append(batch)
            story('Allocate receive')
        assert batches[0]['wallet_id']==batches[1]['wallet_id']
        wid=batches[0]['wallet_id']
        evidence['wallet_id']=wid
        memory('allocated_and_exported')
        funding_script=bytes.fromhex(public.reconstruct_public(batches[0])[0]['script_pubkey'])
        funding,vout,funding_block=core.fund(funding_script)
        outpoint=payment.txid(funding)+':'+str(vout)
        view=refresh(store,watch,wid)
        assert view['available']==100000 and view['confirmed']==100000
        assert any(u['outpoint']==outpoint for u in view['utxos'])
        recipient=core.recipient
        fee=2000 if args.legacy_nonstandard else 1000
        amount=90000-fee
        prepared=browser('prepare', wallet_id=wid, outpoint=outpoint,
                         recipient=recipient, amount=amount, fee=fee)
        request_id=prepared['record']['request_id']
        selection=dict(wallet_id=wid,request_id=request_id,flow='payment')
        request=store.payment_request(request_id)
        assert prepared['transfer']['hex']==request.hex()
        (output/'request.psbt').write_bytes(request)
        (output/'confirmed-funding.txn').write_bytes(funding)
        q.key('\x1b'); story('Enroll account')
        choose('3','Scan BBQr PSBT'); q.key('1')
        q.wait(lambda:'Scan PQSB PSBT' in q.screen(),'scanner request prompt')
        frames=prepared['transfer']['frames']
        for frame in frames: q.scan(frame)
        story('PQSB review')
        checkpoint('request-reviewed')
        # Assert the actual review stories expose identity, one-time warning and
        # every output before sending the user's explicit Enter approvals.
        head='\n'.join(q.story())
        assert wid in head and args.network in head and 'One-time vault' in head
        q.key('\r'); inp='\n'.join(story('PQSB input'))
        assert '100000 sats' in inp and ('Fee: %d sats' % fee) in inp
        q.key('\r'); recipient_story='\n'.join(story('Output 1'))
        assert recipient in recipient_story and ('%d sats' % amount) in recipient_story
        q.key('\r'); change_story='\n'.join(story('Output 2'))
        assert 'Verified PQSB change' in change_story and '10000 sats' in change_story
        q.key('\r'); story('Approve PQSB'); search_start=time.monotonic(); q.key('\r')
        checkpoint('search-started')
        def search_finished():
            screen=q.screen()
            if 'PQSB unavailable' in screen:
                raise AssertionError('\n'.join(q.story()))
            return 'PIN' in screen
        q.wait(search_finished,'native search completion and fresh PIN',timeout=args.search_timeout)
        evidence['search_seconds']=round(time.monotonic()-search_start,3)
        q.pin(); story('Signed PSBT (P)')
        memory('committed')
        choose('1','Save to microSD'); signed=save_then_capture('P','signed')
        story('Final transaction (T)'); choose('2','Save to microSD'); raw_tx=save_then_capture('T','transaction')
        result=camera('result', 'signed', wallet_id=wid, request_id=request_id)
        assert result['verified'] and result['state']=='authorized'
        assert store.payment_result(request_id,'T')==raw_tx
        assert camera('result', 'transaction', wallet_id=wid, request_id=request_id)==result
        # Modified output and a replay as a new intent must be rejected.
        bad=payment.parse_tx(raw_tx)
        bad['outputs'][0]=(bad['outputs'][0][0]-1,bad['outputs'][0][1])
        try: payment.reconcile(request,payment.serialize_tx(bad),'T',verifier=verifier)
        except ValueError: pass
        else: raise AssertionError('changed payment accepted')
        try:
            store.prepare_payment(wid,'receive','0',funding_tx=funding,vout=vout,recipient=recipient,
                amount=amount,fee=fee,request_id='replay-new-intent')
        except ValueError: pass
        else: raise AssertionError('one-time vault replay accepted')
        policy=watch.route('/api/watch/request/preflight',selection)
        assert policy['txid']==result['txid']
        if args.legacy_nonstandard:
            try: watch.route('/api/watch/request/broadcast',selection)
            except ValueError: pass
            else: raise AssertionError('Legacy entered ordinary broadcast route')
            assert not policy['allowed'] and 'OP_CODESEPARATOR' in policy['reason'], policy
            # Even acceptnonstdtxn retains this mempool script-policy check.
            # Submit raw bytes directly to the isolated regtest miner; Core
            # still enforces block consensus. Never an app broadcast capability.
            mined=core.call('generateblock',core.miner,[raw_tx.hex()])['hash']
        else:
            assert policy['allowed'], policy
            assert watch.route('/api/watch/request/broadcast',selection)['state']=='broadcast'
            pending=refresh(store,watch,wid)
            assert store.payment(request_id)['state']=='broadcast'
            assert pending['pending']==10000 and pending['pending_spend']==100000
            mined=core.call('generatetoaddress',1,core.miner)[0]
        confirmed=refresh(store,watch,wid)
        assert store.payment(request_id)['state']=='confirmed'
        assert confirmed['confirmed']==10000 and confirmed['available']==10000
        assert core.call('gettxout',payment.txid(funding),vout) is None
        assert core.call('gettxout',result['txid'],1)['confirmations']==1
        # Reorg: standard spends return to mempool; Legacy remains authorized
        # off-chain because policy rejects re-entry. Neither releases authority.
        core.call('invalidateblock',mined)
        refresh(store,watch,wid)
        assert store.payment(request_id)['state']==('authorized' if args.legacy_nonstandard else 'broadcast')
        core.call('reconsiderblock',mined)
        refresh(store,watch,wid)
        assert store.payment(request_id)['state']=='confirmed'
        reopened=Store(output/'watch.sqlite')
        assert reopened.payment_result(request_id,'T')==raw_tx
        assert reopened.payment(request_id)['state']=='confirmed'
        try: reopened.allocate(wid,'receive','must-not-reissue')
        except ValueError: pass
        else: raise AssertionError('funded/spent receive coordinate reissued')
        evidence.update(funding_txid=payment.txid(funding),funding_vout=vout,
            funding_block=funding_block,mined_block=mined,policy=policy,
            confirmed_balance=confirmed['confirmed'],reorg_reservation_preserved=True,
            watch_restart_preserved=True,legacy_explicit_miner=args.legacy_nonstandard)
        # Leave completed operation; use the actual account's readonly re-export.
        q.key('\x1b'); story('Enroll account'); choose('1','PQSB accounts'); choose('1','Re-export signed result')
        choose('5','Select vault'); choose('1','Signed PSBT (P)'); choose('1','Save to microSD')
        reexport=save_then_capture('P','reexport')
        assert reexport==signed
        memory('reexported')
        q.key('\x1b'); story('Allocate receive'); q.key('\x1b'); story('Enroll account')
        choose('3','Scan BBQr PSBT'); q.key('1')
        q.wait(lambda:'Scan PQSB PSBT' in q.screen(),'replay scan prompt')
        for frame in frames: q.scan(frame)
        replay_story='\n'.join(story('PQSB unavailable'))
        assert 'vault missing or already authorized' in replay_story
        evidence['device_replay_rejected']=True
        evidence.update(txid=result['txid'],consensus_verified=True,changed_output_rejected=True,
            new_intent_replay_rejected=True,exact_reexport=True,request_bytes=len(request),
            request_frames=len(frames),signed_psbt_bytes=len(signed),transaction_bytes=len(raw_tx),
            browser_canvas_request_to_q=True,native_lcd_camera_public_import=True,
            native_lcd_camera_psbt_result=True,native_lcd_camera_transaction_result=True)
    evidence['elapsed_seconds']=round(time.monotonic()-started,3)
    (output/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    return evidence



def core_only(args):
    """Isolated node/scanner smoke, PUBLIC pre-existing commitment fixture only."""
    app=args.companion.resolve()/'pqai-btc-everything/implementation-app'
    sys.path.insert(0,str(app))
    from qsb2.coldcard import public, payment
    from qsb2.coldcard.store import Store
    from qsb2.coldcard.web import WatchApp
    output=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='pqsb-core-test-'))
    output.mkdir(parents=True,exist_ok=True)
    fixtures=json.loads((app/'tests/coldcard/public-v1-vectors.json').read_text())
    batch=next(b for b in fixtures if b['network']=='regtest' and b['construction']==args.construction)
    store=Store(output/'watch.sqlite'); store.import_batch(public.encode_public(batch),'Public Core smoke')
    with IsolatedCore(args.core_bin,output/'core',args.legacy_nonstandard) as core:
        script=bytes.fromhex(public.reconstruct_public(batch)[0]['script_pubkey'])
        raw,vout,block=core.fund(script)
        watch=WatchApp(store,{'regtest':core.rpc})
        view=refresh(store,watch,batch['wallet_id'])
        assert view['confirmed']==100000 and view['available']==100000
        return dict(scope='PUBLIC fixture funding and real Core whole-block discovery only; no Q GUI/signing',
            construction=args.construction,txid=payment.txid(raw),vout=vout,block=block,balance=view['available'],
            core_version=core.call('getnetworkinfo')['version'],nonstandard=args.legacy_nonstandard,
            output=str(output))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--python',default=sys.executable)
    p.add_argument('--companion',type=Path,required=True)
    p.add_argument('--consensus-verifier',type=Path,required=True)
    p.add_argument('--construction',choices=('segwit-pins','legacy'),default='segwit-pins')
    p.add_argument('--network',choices=('regtest',),default='regtest')
    p.add_argument('--derivation-version',type=int,choices=(1,2),default=2)
    p.add_argument('--legacy-nonstandard',action='store_true')
    p.add_argument('--core-bin',type=Path,default=ROOT/'toolchains/bitcoin-core-32.1/bitcoin-32.1/bin')
    p.add_argument('--core-only',action='store_true',help='Research isolated node/funding/scanner only; never start Q GUI')
    p.add_argument('--search-timeout',type=int,default=1800)
    p.add_argument('--output',type=Path)
    args=p.parse_args()
    print(json.dumps(core_only(args) if args.core_only else run(args),indent=2))


if __name__=='__main__': main()
