#!/usr/bin/env python3
"""Native search for published test-seed interoperability fixtures only. NEVER FUND."""
import argparse,hashlib,json,sys,time,types,importlib.util,tempfile
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import test_crypto as TC
import test_derivation as vectors

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--companion',required=True);p.add_argument('--verifier',required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
 app,V,_=vectors.fixtures(args.companion);D=vectors.load_firmware(app)
 D.ngu.hash.sha256d=lambda raw:hashlib.sha256(hashlib.sha256(raw).digest()).digest()
 root=D.root_from_binary_seed(bytes.fromhex(V['binary_seed_hex']))
 spec=importlib.util.spec_from_file_location('native_fixture_engine',HERE/'native_engine/test_engine.py');E=importlib.util.module_from_spec(spec);spec.loader.exec_module(E)
 from qsb2.coldcard import payment
 from qsb2.tx import segwit_address
 results=[]
 with tempfile.TemporaryDirectory(prefix='pqsb-reset-engine-') as build, patch.dict(sys.modules,ngu=D.ngu,pqsb_derive=D,stash=types.SimpleNamespace(blank_object=D.blank_object),ubinascii=__import__('binascii'),_pqsb_engine=TC.native_shim()):
  S=TC.load('pqsb_script');sys.modules['pqsb_script']=S;C=TC.load('pqsb_crypto');P=TC.load('pqsb_psbt');J=TC.load('pqsb_journal');sys.modules['pqsb_journal']=J;E.D,E.C,E.L=D,C,E.build(build)
  for construction,profile in [('segwit-pins',64),('legacy',92)]:
   coords=D.encode_coordinates('regtest',construction,profile,bytes(32),'receive',0)
   material=D.derive(root,coords);change=D.derive(root,coords[:38]+b'\1'+bytes(8))
   try:
    batch=material.public_batch(purpose='allocated');batch['vaults'].append(change.public_vault())
    wallet=dict(batch,vaults=[dict(v,state='available') for v in batch['vaults']]);script=bytes.fromhex(payment.vault(wallet,'receive','0')['script_pubkey'])
    funding=payment.serialize_tx(dict(version=2,locktime=0,inputs=[dict(prevout=b'\x11'*32+bytes(4),script_sig=b'',witness=[],sequence=0xffffffff)],outputs=[(100000,script)]))
    raw=payment.build_payment(wallet,'receive','0',funding,0,segwit_address('regtest',0,b'\x22'*20),89000,1000,wallet['vaults'][1])
    tag=material.tag;state,wid=J.enroll(J.provision(b's'*32,1),bytes(range(12)),7,'regtest',construction,profile,0,tag,tag)
    state,_=J.allocate(state,wid,0);state,_=J.allocate(state,wid,1)
    request=P.validate(raw,state,root,'regtest');TC.transaction=lambda:request.tx
    op=E.Native(material);start=tick=time.monotonic()
    while True:
     status=E.L.test_run(op.arena,10000);now=time.monotonic()
     if now-tick>10:print(construction,'nonce',E.L.test_nonce(op.arena),'seconds',round(now-start,2),flush=True);tick=now
     if status<0:raise AssertionError('native search failed')
     if status:break
     if now-start>1800:raise TimeoutError('fixture search exceeded 30-minute bound')
    claim=op.claim();final=C.complete(material,request.tx,100000,claim)
    unlocking=P.compact(len(final['witness']))+b''.join(P.compact(len(x))+x for x in final['witness']) if final['witness'] else final['script_sig']
    signed=P.finalized_psbt(request,final['tx'],unlocking)
    payment.verify_consensus(Path(args.verifier),script,100000,final['raw'])
    results.append(dict(construction=construction,batch=batch,funding=funding.hex(),original=raw.hex(),signed_psbt=signed.hex(),raw=final['raw'].hex()))
    args.output.write_text(json.dumps(dict(format='pqsb-device-payment-fixture',status='PUBLIC TEST ONLY; actual native search and independent consensus',cases=results),indent=2)+'\n')
    public_claim=dict(claim,digests=[[a.hex(),b.hex()] for a,b in claim['digests']])
    args.output.with_name(args.output.stem+'-'+construction+'-claim.json').write_text(json.dumps(dict(coordinates=coords.hex(),claim=public_claim,transaction=P.serialize_unsigned(request.tx).hex(),reference_raw=final['raw'].hex(),reference_script=request.layout.script.hex(),amount=100000),indent=2)+'\n')
    print('PASS',construction,round(time.monotonic()-start,3),flush=True)
   finally:material.close();change.close()
 D.blank_object(root)
if __name__=='__main__':main()
