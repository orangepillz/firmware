#!/usr/bin/env python3
"""Disposable real-Core + normal Q ECDSA regression. No host PQSB secrets.

Starts its OWN simulator process/socket. Q SE/flash are explicit models; no
physical hardware claim. Core owns only disposable ordinary faucet keys.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[3]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def extended_public(text):
    alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n=0
    for char in text:n=n*58+alphabet.index(char)
    raw=bytes(len(text)-len(text.lstrip('1')))+n.to_bytes((n.bit_length()+7)//8,'big')
    assert len(raw)==82 and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4]==raw[-4:]
    body=raw[:-4]
    assert body[45] in (2,3), 'private extended key is forbidden'
    return body,body[45:78]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--firmware',type=Path,default=Path(__file__).resolve().parents[2])
    p.add_argument('--companion',type=Path,default=ROOT/'pqsb')
    p.add_argument('--simulator-binary',type=Path)
    p.add_argument('--python',default=sys.executable)
    p.add_argument('--heap',default='512k')
    p.add_argument('--core-bin',type=Path,default=ROOT/'toolchains/bitcoin-core-32.1/bitcoin-32.1/bin')
    p.add_argument('--verifier',type=Path)
    p.add_argument('--output',type=Path)
    args=p.parse_args()
    args.heap=args.heap.lower()
    if args.heap != '512k':
        p.error('acceptance requires --heap 512k')
    if args.simulator_binary is None:
        args.simulator_binary=Path(os.environ.get('COLDCARD_SIM_BINARY', str(args.firmware/'external/micropython/ports/unix/coldcard-mpy-pqsb-frozen')))
    if args.verifier is None:
        args.verifier=args.companion/'pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify'
    output=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='pqsb-ordinary-regression-'))
    output.mkdir(parents=True,exist_ok=True)
    if (output/'core').exists():raise ValueError('fresh output directory required')
    sys.path.insert(0,str(args.companion.resolve()/'pqai-btc-everything/implementation-app'))
    from qsb2.coldcard import payment
    from qsb2.coldcard.psbt import PSBT,compact
    from ckcc.protocol import CCProtocolPacker
    core_module=load('ordinary_isolated_core',Path(__file__).with_name('recovery_support.py'))
    helper=load('ordinary_owned_q',args.firmware.resolve()/'testing/pqsb/q_simulator.py')
    os.environ['COLDCARD_SIM_BINARY']=str(args.simulator_binary.resolve())
    os.environ['COLDCARD_SIM_HEAP']=args.heap
    evidence=dict(scope='Normal Q P2WPKH ECDSA approval + isolated real regtest; modeled Q SE/flash; no physical hardware',heap=args.heap)
    evidence.update(core_module.git_metadata(args.firmware, 'firmware'))
    evidence.update(core_module.git_metadata(args.companion, 'companion'))
    evidence['simulator_binary_sha256']=hashlib.sha256(args.simulator_binary.read_bytes()).hexdigest()
    start=time.monotonic()
    with core_module.IsolatedCore(args.core_bin,output/'core') as core, helper.QSimulator(args.python,output/'simulator.log') as q:
        assert 'Ready To Sign' in q.menu()
        path="m/84'/1'/0'/0/0";account_path="m/84'/1'/0'"
        root_xpub=q.device.send_recv(CCProtocolPacker.get_xpub('m'))
        account_xpub=q.device.send_recv(CCProtocolPacker.get_xpub(account_path))
        leaf_xpub=q.device.send_recv(CCProtocolPacker.get_xpub(path))
        _,root_public=extended_public(root_xpub);_,leaf_public=extended_public(leaf_xpub)
        fingerprint=hashlib.new('ripemd160',hashlib.sha256(root_public).digest()).digest()[:4]
        keyhash=hashlib.new('ripemd160',hashlib.sha256(leaf_public).digest()).digest()
        script=b'\0\x14'+keyhash
        # Independent public derivation from the account xpub, not the leaf result.
        descriptor=core.call('getdescriptorinfo',f'wpkh({account_xpub}/0/0)')['descriptor']
        address=core.call('deriveaddresses',descriptor)[0]
        decoded=core.call('validateaddress',address)
        assert bytes.fromhex(decoded['scriptPubKey'])==script
        funding,vout,funding_block=core.fund(script)
        recipient=core.recipient
        recipient_script=payment.address_script(recipient,'regtest')
        unsigned=payment.serialize_tx(dict(version=2,locktime=0,
            inputs=[dict(prevout=bytes.fromhex(payment.txid(funding))[::-1]+vout.to_bytes(4,'little'),script_sig=b'',witness=[],sequence=0xfffffffd)],
            outputs=[(99000,recipient_script)]))
        derivation=fingerprint+b''.join(struct.pack('<I',i) for i in (84|0x80000000,1|0x80000000,0x80000000,0,0))
        psbt=PSBT({b'\0':unsigned},[{b'\0':funding,b'\1':(100000).to_bytes(8,'little')+compact(len(script))+script,
                    b'\x06'+leaf_public:derivation,b'\x03':b'\1\0\0\0'}],[{}]).serialize()
        (output/'ordinary-request.psbt').write_bytes(psbt);(output/'ordinary-funding.txn').write_bytes(funding)
        length,checksum=q.device.upload_file(psbt)
        q.device.send_recv(CCProtocolPacker.sign_transaction(length,checksum,True))
        q.wait(lambda:recipient in '\n'.join(q.story()),'normal transaction review',timeout=60)
        review='\n'.join(q.story());(output/'review.txt').write_text(review)
        assert recipient in review
        q.key('\r')
        done=None;deadline=time.monotonic()+60
        while done is None and time.monotonic()<deadline:
            done=q.device.send_recv(CCProtocolPacker.get_signed_txn(),timeout=10000)
            if done is None:time.sleep(.1)
        if done is None:raise AssertionError('normal signer did not return result: '+q.screen())
        raw=q.device.download_file(*done)
        tx=payment.parse_tx(raw)
        assert len(tx['inputs'])==1 and tx['inputs'][0]['script_sig']==b''
        assert len(tx['inputs'][0]['witness'])==2 and tx['inputs'][0]['witness'][1]==leaf_public
        assert tx['outputs']==[(99000,recipient_script)]
        assert tx['inputs'][0]['prevout']==payment.parse_tx(unsigned)['inputs'][0]['prevout']
        payment.verify_consensus(args.verifier.resolve(),script,100000,raw)
        changed=payment.parse_tx(raw);changed['outputs'][0]=(98999,recipient_script)
        try:payment.verify_consensus(args.verifier.resolve(),script,100000,payment.serialize_tx(changed))
        except ValueError:pass
        else:raise AssertionError('mutated ordinary output passed ECDSA consensus')
        policy=core.rpc.preflight(raw);assert policy['allowed'],policy
        txid=core.rpc.broadcast(raw);assert txid==payment.txid(raw)
        mined=core.call('generatetoaddress',1,core.miner)[0]
        assert core.call('gettxout',payment.txid(funding),vout) is None
        assert core.call('gettxout',txid,0)['confirmations']==1
        assert txid in core.call('getblock',mined)['tx']
        (output/'ordinary-signed.txn').write_bytes(raw)
        evidence.update(account_xpub=account_xpub,path=path,address=address,public_key=leaf_public.hex(),
            fingerprint=fingerprint.hex(),funding_txid=payment.txid(funding),funding_vout=vout,funding_block=funding_block,
            txid=txid,mined_block=mined,amount=99000,fee=1000,policy=policy,consensus_verified=True,
            mutated_output_rejected=True,core_version=core.call('getnetworkinfo')['version'],
            own_simulator_pid=q.process.pid,transaction_bytes=len(raw),psbt_bytes=len(psbt))
    evidence['elapsed_seconds']=round(time.monotonic()-start,3)
    (output/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print(json.dumps(dict(evidence,output=str(output)),indent=2))

if __name__=='__main__':main()
