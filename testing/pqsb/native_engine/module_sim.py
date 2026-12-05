# Native MicroPython operation lifecycle, public compromised fixtures only.
# Usage: unix/coldcard-mpy -X heapsize=1M testing/pqsb/native_engine/module_sim.py shared
import sys,gc,ngu,uctypes
from ubinascii import unhexlify
shared=sys.argv[1];sys.path.insert(0,shared)
source=open(shared+'/stash.py').read()
blank=source[source.index('def blank_object('):source.index('\ndef len_to_numwords')]
namespace={'ngu':ngu,'uctypes':uctypes};exec(blank,namespace)
sys.modules['stash']=type('BlankOnly',(),{'blank_object':staticmethod(namespace['blank_object'])})
del source,blank
import _pqsb_engine as E
import pqsb_derive as D
import pqsb_crypto as C
seed=unhexlify('c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04')
root=D.root_from_binary_seed(seed)
coords=D.encode_coordinates('regtest','segwit-pins',64,D.account_id(bytes(range(12)),7),'receive',0)
tx=dict(version=2,prevout=b'\x11'*32+b'\x03\x00\x00\x00',sequence=0x80000000,outputs=[(90000,b'\x00\x14'+b'\x22'*20)],locktime=500000000)

def expect_failure(action):
    try:action()
    except (ValueError,KeyError,TypeError,OverflowError):return
    raise AssertionError('invalid operation accepted')

for action in ('step','result','begin'):
    gc.collect();op=E.reserve()
    if action=='step':expect_failure(lambda:op.step(1))
    elif action=='result':expect_failure(lambda:op.result())
    else:expect_failure(lambda:op.begin({}))
    expect_failure(lambda:op.begin({}))
    op.clear();op.clear();del op

gc.collect();op=E.reserve();m=D.derive(root,coords);params=C.native_parameters(m,tx,100000)
op.begin(params);m.close();del m,params;gc.collect()
assert op.step(64)['status']=='running'
expect_failure(lambda:op.step('invalid'))
expect_failure(lambda:op.step(1))
op.clear();del op
# Reserve before derived buffers to avoid a fragmented 52 KiB allocation.
gc.collect();op=E.reserve();m=D.derive(root,coords);params=C.native_parameters(m,tx,100000)
op.begin(params);m.close();del m,params;gc.collect()
steps=0
while True:
    progress=op.step(64);steps+=1
    if progress['status']!='running':break
assert progress['status']=='done'
claim=op.result()
assert claim['locktime']==500267903 and claim['sequence']==0x80000000
expect_failure(lambda:op.result());expect_failure(lambda:op.step(1));op.clear();del op;gc.collect()
m=D.derive(root,coords)
finished=C.complete(m,tx,100000,claim)
assert len(finished['raw'])==3996
m.close();namespace['blank_object'](root)
print('PASS native operation lifecycle/deepcopy/full SegWit64 search; steps',steps,'arena',E.info()['arena_bytes'])
print('No physical Q timing or production-secret fixture claim')
