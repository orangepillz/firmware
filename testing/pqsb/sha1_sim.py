# PUBLIC synthetic data only. Actual native module + exact Python fallback.
import sys,json,gc,time,micropython,ngu,uctypes
from ubinascii import unhexlify,hexlify
sys.path.insert(0,sys.argv[1]);sys.path.insert(1,sys.argv[2])
source=open(sys.argv[2]+'/stash.py').read();ns={'ngu':ngu,'uctypes':uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')],ns)
sys.modules['stash']=type('Blank',(),{'blank_object':staticmethod(ns['blank_object'])})
del source
import pqsb_derive as d
from _pqsb_engine import sha1_opening
assert d._native_sha1_opening is sha1_opening
with open(sys.argv[3]) as stream:vectors=json.load(stream)
for encoded,expected in vectors:
    raw=unhexlify(encoded)
    for value in (raw,bytearray(raw),memoryview(raw)):
        assert hexlify(sha1_opening(value)).decode()==expected
        assert hexlify(d._sha1_opening(value)).decode()==expected
        assert hexlify(d._sha1_opening_python(value)).decode()==expected
for value in (bytes(74),bytearray(74),memoryview(bytes(74)),bytes(1000)):
    for fn in (sha1_opening,d._sha1_opening,d._sha1_opening_python):
        try:fn(value)
        except ValueError:pass
        else:raise AssertionError('oversized accepted')
for value in (None,1):
    try:sha1_opening(value)
    except TypeError:pass
    else:raise AssertionError('nonbuffer accepted')
# Allocation failure must not leave live wrapper context, and subsequent work
# still succeeds. Explicit context wiping is additionally reviewed in C source.
value=bytes(range(73));expected=sha1_opening(value);gc.collect()
micropython.heap_lock()
try:
    try:sha1_opening(value)
    except MemoryError:pass
    else:raise AssertionError('result unexpectedly allocated')
finally:micropython.heap_unlock()
assert sha1_opening(value)==expected
for name,fn in (('python',d._sha1_opening_python),('native',sha1_opening)):
    gc.collect();started=time.ticks_us()
    for _ in range(460):assert fn(value)==expected
    print('460 public73-byte openings',name,'us',time.ticks_diff(time.ticks_us(),started))
print('PASS lengths0..73 bytes/bytearray/memoryview, oversized/nonbuffer rejection, heap-allocation failure')
