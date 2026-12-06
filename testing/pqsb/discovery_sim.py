# Actual native ngu/BIP39, PUBLIC compromised fixtures, modeled active secret only.
import sys,json,gc,ngu,uctypes,bip39
from ubinascii import unhexlify,hexlify
from uhashlib import sha256
bundle,shared,ordinary,output=sys.argv[1:]
sys.path.insert(0,ordinary);sys.path.insert(0,shared)
source=open(ordinary+'/stash.py').read();ns={'ngu':ngu,'uctypes':uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')],ns)
blank=ns['blank_object'];sys.modules['stash']=type('Blank',(),{'blank_object':staticmethod(blank)})
del source
import pqsb_derive as d
with open(bundle) as stream:
    header=json.loads(stream.readline())
    count=0
    for line in stream:
        gc.collect();item=json.loads(line)
        seed=unhexlify(header['seed']);root=d.root_from_binary_seed(seed,item['version']);blank(seed)
        assert hexlify(root).decode()==header['roots'][str(item['version'])]
        material=d.derive(root,unhexlify(item['coords']))
        try:
            assert material.public_batch(purpose='allocated')==item['batch']
            digest=sha256()
            for row in material.scalars:
                for scalar in row:digest.update(scalar)
            for scalar in material.auxiliary:digest.update(scalar)
            digest.update(material.cosigner)
            assert hexlify(digest.digest()).decode()==item['secret_hash']
        finally:material.close();blank(root)
        assert all(not any(s) for row in material.scalars for s in row)
        assert all(not any(s) for s in material.auxiliary) and not any(material.cosigner)
        count+=1;del material,root,item
assert count==26
print('PASS 26 sole-v1 exact native secret/public vectors')

class PA:
    def __init__(self,uid):
        self.uid=uid;self.journal=None;self.tmp_value=None
        self.primary=bytearray(72);self.primary[0]=0x80
    def fetch(self,bypass_tmp=False):
        return bytearray(self.primary if bypass_tmp or self.tmp_value is None else self.tmp_value)
pins=type('Pins',(),{})();pins.pa=PA(b'A'*12);sys.modules['pincodes']=pins
import pqsb_context as c
import pqsb_discovery as disc

def forbidden(*args,**kwargs):raise AssertionError('discovery consulted authority or journal')
c.journal_key=forbidden
sys.modules['pqsb_authority']=type('Forbidden',(),{'coordinator':staticmethod(forbidden)})
sys.modules['pqsb_journal']=type('Forbidden',(),{'load':staticmethod(forbidden)})

def activate(passphrase,source=None):
    source=pins.pa.primary if source is None else source
    entropy=bytearray(memoryview(source)[1:1+16+8*(source[0]&3)])
    words=bip39.b2a_words(entropy);binary=bip39.master_secret(words,passphrase)
    pending=c.PassphraseCapture();node=ngu.hdnode.HDNode();encoded=bytearray(72);encoded[0]=1
    try:
        pending.capture(binary);pending.bind_source(source)
        node.from_master(binary);cc=node.chain_code();sk=node.privkey()
        encoded[1:33]=cc;encoded[33:65]=sk;blank(cc);blank(sk)
        pending.bind(encoded);pins.pa.tmp_value=bytearray(encoded);pending.activate()
    finally:
        pending.close();node.blank()
        for value in (encoded,binary,words,entropy):blank(value)

request=dict(format=disc.FORMAT,version=1,network='regtest',construction='segwit-pins',profile=64,
             account_index='0',role='receive',start='0',count=2)
activate('TREZOR');assert c.source_matches_primary()
source_copy=c.primary_source_binding();assert source_copy==c._active_source
blank(source_copy);assert any(c._active_source)
a=list(disc.public_lines(request));root1=c.root_for_active(1);root2=c.root_for_active(1)
assert root1==root2 and root1 is not root2;blank(root1);blank(root2)
c.clear();pins.pa=PA(b'B'*12);activate('TREZOR')
b=list(disc.public_lines(request));assert a==b and pins.pa.journal is None
print('PASS different UID/fresh journal, same BIP39 passphrase, identical public discovery')
base=json.loads(a[0]);second=json.loads(a[1]);assert base['wallet_id']==second['wallet_id']
assert base['vaults'][0]['scalar_commitments']!=second['vaults'][0]['scalar_commitments']
for field,value in (('account_index','3'),('role','change'),('network','main'),('start','15')):
    changed=dict(request);changed[field]=value;changed['count']=1
    result=next(disc.public_batches(changed))
    assert result['vaults'][0]['scalar_commitments']!=base['vaults'][0]['scalar_commitments']
    if field in ('account_index','network'):assert result['wallet_id']!=base['wallet_id']
activate('wrong passphrase');wrong=next(disc.public_batches(request));assert wrong['wallet_id']!=base['wallet_id']
activate('TREZOR');assert c.source_matches_primary()
temporary=bytearray(72);temporary[0]=0x82
activate('TREZOR',temporary);assert not c.source_matches_primary()
assert next(disc.public_batches(request))['wallet_id']!=base['wallet_id']
activate('TREZOR');saved=(c._active_root,c._active_source)
c.clear();assert all(not any(x) for x in saved)
activate('TREZOR')
print('PASS role/index/account/network/passphrase separation and source provenance distinction')

raw=json.dumps(request).encode();assert disc.parse_request(raw)==request
for invalid in (raw[:-1]+b',"count":2}',raw[:-1]+b',"co\\u0075nt":2}',b' '*2049,b'[]',b'{"count":true}',b'{"count":2,}',b'{"count":02}'):
    try:disc.parse_request(invalid)
    except ValueError:pass
    else:raise AssertionError('malformed discovery JSON accepted')
for key,value in (('count',65),('count',True),('account_index','01'),('start',str(1<<64)),('version',2),('extra',1)):
    bad=dict(request);bad[key]=value
    try:disc.validate_request(bad)
    except ValueError:pass
    else:raise AssertionError('bad discovery coordinate accepted')
assert disc.parse_request(raw.replace(b'"count"',b'"co\\u0075nt"'))==request
copies=[];original=c.root_for_active

def observed(version=1):
    value=original(version);copies.append(value);return value
c.root_for_active=observed
stream=disc.public_lines(request);next(stream);assert copies and all(not any(v) for v in copies)
stream.close();c.root_for_active=original
stream=disc.public_lines(request);next(stream);c.clear()
try:next(stream)
except ValueError:pass
else:raise AssertionError('wallet switch failed to stop discovery')
activate('TREZOR')
large=dict(request,count=64)
with open(output,'wb') as target:
    count=0
    for line in disc.public_lines(large):
        assert target.write(line)==len(line);count+=1
assert count==64
c.clear();gc.collect()
print('PASS strict JSON, bounded64-vault stream, cancellation/switch and per-vault root wipe')
print('native heap',gc.mem_alloc(),gc.mem_free())
