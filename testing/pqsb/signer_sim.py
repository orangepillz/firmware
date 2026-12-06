# Actual native engine + firmware PSBT/signing lifecycle. PUBLIC TEST DATA ONLY.
# File-backed journal and simulated SE epochs are explicit models, not hardware.
# Usage: coldcard-mpy -X heapsize=1M signer_sim.py SHARED PREFIX [segwit-pins|legacy]
import sys
import gc
import ngu
import uctypes
import time
from ubinascii import unhexlify

shared, prefix = sys.argv[1:3]
construction = sys.argv[3] if len(sys.argv)>3 else 'segwit-pins'
sys.path.insert(0,shared)
source=open(shared+'/stash.py').read()
blank_source=source[source.index('def blank_object('):source.index('\ndef len_to_numwords')]
namespace={'ngu':ngu,'uctypes':uctypes};exec(blank_source,namespace)
sys.modules['stash']=type('BlankOnly',(),{'blank_object':staticmethod(namespace['blank_object'])})
del source,blank_source
import pqsb_derive as D
import pqsb_script as S
import pqsb_psbt as P
import pqsb_crypto as C
import pqsb_journal as J
import pqsb_authority as A
import pqsb_context as context

UID=bytes(range(12))
BINARY=unhexlify('c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04')
root=D.root_from_binary_seed(BINARY)
context.root_for_active=lambda version=1: bytearray(root)
sys.modules['chains']=type('ChainModel',(),{'current_chain':staticmethod(lambda:type('Regtest',(),{'ctype':'XRT'}))})
class Session:
    tmp_value=None
    hobbled_mode=False
    is_secondary=False
    def is_successful(self):return True
    def is_deltamode(self):return False
    def get_tc_values(self):return (0,0)
pa=Session()
sys.modules['pincodes']=type('PinModel',(),{'pa':pa})

class Flash:
    def __init__(self):
        for slot in (0,1):
            with open(prefix+'.'+str(slot),'wb') as stream:
                for _ in range(256):stream.write(b'\xff'*256)
    def read(self,slot,offset=0,length=J.SIZE):
        with open(prefix+'.'+str(slot),'rb') as stream:
            stream.seek(offset);return stream.read(length)
    def commit(self,slot,image):
        with open(prefix+'.'+str(slot),'wb') as stream:stream.write(image)
    def commit_compact(self,slot,sealed):
        # File-backed model of bounded native expansion; no whole-slot buffer.
        with open(prefix+'.'+str(slot),'wb') as stream:
            for _,chunk in J._physical_chunks(sealed):stream.write(chunk)
flash=Flash();epoch=7
profile=64 if construction=='segwit-pins' else 92
coords=D.encode_coordinates('regtest',construction,profile,D.enumerable_account(0),'receive',0)
change=D.encode_coordinates('regtest',construction,profile,D.enumerable_account(0),'change',0)
context.source_matches_primary=lambda:True
context.primary_source_binding=lambda:bytearray(b's'*32)
tag=D.wallet_tag(root,coords)
state,wid=J.enroll(J.provision(b's'*32,6),UID,7,'regtest',construction,profile,0,tag,tag)
state,_=J.allocate(state,wid,0,1)
state,_=J.allocate(state,wid,1,1)
# Public fixture bootstrap models previously authenticated provenance/enrollment.
flash.commit(0,J.encode(state,b'k'*32,UID,7))
manager=A.Coordinator(flash,UID,lambda:(epoch,epoch,False),lambda uid:bytearray(b'k'*32))
manager.normal=True;manager.reason=None
A._instance=manager
material=D.derive(root,coords)
layout=S.build(material);material.close();del material
gc.collect()
material=D.derive(root,change)
change_layout=S.build(material);material.close();del material
gc.collect()
gc.collect()
funding=P.serialize_unsigned(dict(version=2,prevout=b'\x11'*32+bytes(4),sequence=0xffffffff,
    outputs=[(100000,layout.script_pubkey)],locktime=0))
tx=dict(version=2,prevout=P._dsha(funding)+bytes(4),sequence=P.SEQUENCE_MIN,
    outputs=[(89000,b'\x00\x14'+b'\x22'*20),(10000,change_layout.script_pubkey)],locktime=P.LOCKTIME_MIN)
global_map={b'\x00':P.serialize_unsigned(tx),P.proprietary(1):b'\x00\x01',P.proprietary(3):P.POLICY,
            P.proprietary(4):wid,P.proprietary(5):b'\x00'}
inp={b'\x00':funding,b'\x03':b'\x01\x00\x00\x00',P.proprietary(1):coords}
if construction=='segwit-pins':
    inp[b'\x01']=(100000).to_bytes(8,'little')+P.compact(len(layout.script_pubkey))+layout.script_pubkey
    inp[b'\x05']=layout.script
psbt=P.PSBT(global_map,[inp],[{}, {P.proprietary(1):change}])
psbt.global_map[P.proprietary(2)]=P.request_binding(psbt)
raw=psbt.serialize()
del state,psbt,global_map,inp,layout,change_layout,tx
import pqsb_signer as signer
operation=signer.Signing(raw)
assert operation.review()['fee']==1000
try:
    signer.export(wid,0,0)
    raise AssertionError('export before authorization')
except J.Locked:pass
gc.collect()
print('BEFORE SEARCH',gc.mem_alloc(),gc.mem_free())
operation.approve(operation.review()['binding'])
del raw
gc.collect()
start=time.ticks_ms();steps=0
while True:
    progress=operation.step(64);steps+=1
    if steps%10000==0:
        print('PROGRESS',construction,progress,'steps',steps,'ms',time.ticks_diff(time.ticks_ms(),start))
    if progress['status']!='running':break
    if steps>100000000:raise AssertionError('bounded test search exhausted')
assert progress['status']=='done',progress
print('FOUND',construction,progress,'steps',steps,'ms',time.ticks_diff(time.ticks_ms(),start))
operation.prepare_commit()
try:
    signer.export(wid,0,0)
    raise AssertionError('export before fresh PIN')
except J.Locked:pass
gc.collect()
print('BEFORE PIN',gc.mem_alloc(),gc.mem_free())
# Diagnostic wrappers expose only allocation errors for these public fixtures.
def observe(name):
    original=getattr(J,name)
    def wrapped(*args,**kwargs):
        try:return original(*args,**kwargs)
        except Exception as exc:
            if not isinstance(exc,J.Locked):
                print('JOURNAL FAILURE',name,gc.mem_alloc(),gc.mem_free())
                sys.print_exception(exc)
            raise
    setattr(J,name,wrapped)
for method in ('encode','decode','freeze','authenticate','transition'):
    observe(method)

token=manager.before()
print('FROZEN',token is not None,gc.mem_alloc(),gc.mem_free())
epoch+=32
manager.after(token,pa,True)
assert manager.normal,manager.reason
assert operation.committed()
result=signer.export(wid,0,0,'P')
raw_tx=signer.export(wid,0,0,'T')
assert signer.export(wid,0,0,'P')==result
assert signer.export(wid,0,0,'T')==raw_tx
assert manager.current().state['vaults'][1]['state']==2
operation.close()
with open(prefix+'.psbt','wb') as stream:stream.write(result)
with open(prefix+'.tx','wb') as stream:stream.write(raw_tx)
with open(prefix+'.funding','wb') as stream:stream.write(funding)
print('PASS committed native signing',construction,'psbt',len(result),'tx',len(raw_tx),'heap',gc.mem_alloc(),gc.mem_free())
print('MODEL LIMIT: synthetic funding and SE/file flash; physical scanner/Q not tested')
D.blank_object(root)
