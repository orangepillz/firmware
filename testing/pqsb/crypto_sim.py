# Actual native MicroPython script/digest/completion checks, PUBLIC fixtures only.
# Invoked by test_crypto.py after pin/hash validation; not a wallet export tool.
import sys, json, gc, ngu, uctypes
from ubinascii import unhexlify, hexlify
bundle, shared = sys.argv[1:]
sys.path.insert(0, shared)
source = open(shared + '/stash.py').read()
namespace = {'ngu':ngu,'uctypes':uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')],namespace)
blank = namespace['blank_object']
sys.modules['stash'] = type('StashBlank',(),{'blank_object':staticmethod(blank)})
del source, namespace
import pqsb_derive as d
import pqsb_script as s
import pqsb_crypto as c

def transaction():
    return dict(version=2,prevout=b'\x11'*32+b'\x03\x00\x00\x00',sequence=0x80000000,
                outputs=[(90000,b'\x00\x14'+b'\x22'*20)],locktime=500000000)

with open(bundle) as stream:
    root = bytearray(unhexlify(json.loads(stream.readline())['root']))
    count = 0
    try:
        for line in stream:
            record = json.loads(line)
            gc.collect()
            scratch = bytearray(10000)
            material = d.derive(root,unhexlify(record['coords']))
            try:
                layout = s.build(material, scratch=scratch)
                assert hexlify(ngu.hash.sha256s(layout.script)).decode() == record['script_hash']
                tx = transaction()
                computed = []
                for sequence,locktime in ((0x80000000,500000000),(0xfffffffd,1036870911)):
                    tx['sequence'],tx['locktime'] = sequence,locktime
                    if layout.construction == 'segwit-pins':
                        computed.extend(hexlify(c.bip143_digest(tx,layout.script[start:],100000)).decode() for start in layout.codes)
                    else:
                        for component,(start,end) in enumerate(layout.pairs):
                            deleted = [s.dummy_signature(i) for i in range(layout.subset_sizes[component-1])] if component else []
                            computed.append(hexlify(c.legacy_digest(tx,layout.script,start,deleted)).decode())
                            computed.append(hexlify(c.legacy_digest(tx,layout.script,end)).decode())
                assert computed == record['digests']
                params = c.native_parameters(material,transaction(),100000,layout,scratch=scratch)
                assert hexlify(ngu.hash.sha256s(params['script'])).decode() == record['native_script_hash']
                del params,computed
                if 'case' in record:
                    case = record['case']
                    claim = case['claim']
                    claim['digests'] = [tuple(unhexlify(v) for v in pair) for pair in claim['digests']]
                    import pqsb_psbt
                    tx=pqsb_psbt.parse_unsigned(unhexlify(case['transaction']))
                    result = c.complete(material,tx,100000,claim,layout,scratch=scratch)
                    assert hexlify(result['raw']).decode() == case['reference_raw']
                    print('native full-profile completion PASS',layout.construction,layout.profile)
                    del case,claim,result
                print('native script/digest PASS',layout.construction,layout.profile)
            finally:
                material.close()
            del material,layout,record,scratch
            count += 1
    finally:
        blank(root)
assert count == 26 and not any(root)
print('PASS: native all26 layouts/digests plus both full-profile completion fixtures')
