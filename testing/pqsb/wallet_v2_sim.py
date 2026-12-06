# Native facade/lookup regression, intentionally compromised public test seed.
# Authority is explicitly modeled; real PIN/provenance gates are tested separately.
import sys,gc,ngu,uctypes
shared=sys.argv[1];sys.path.insert(0,shared)
source=open(shared+'/stash.py').read();ns={'ngu':ngu,'uctypes':uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')],ns)
blank=ns['blank_object'];del source
sys.modules['stash']=type('Blank',(),{'blank_object':staticmethod(blank)})
import pqsb_derive as d
import pqsb_journal as j
root=d.root_from_binary_seed(bytes(range(64)),version=2)
issued=[]
def active(version=1):
    assert version==2
    value=bytearray(root);issued.append(value);return value
sys.modules['pqsb_context']=type('Context',(),{'root_for_active':staticmethod(active)})
coords=d.encode_coordinates('regtest','segwit-pins',64,bytes(32),'receive',0,version=2)
tag=d.wallet_tag(root,coords)
state,wid=j.enroll_v2(j.provision(bytes(32),7),bytes(range(12)),7,'regtest','segwit-pins',64,0,tag,tag)
class Manager:
    pending=None;busy=False
    def current(self):return j.Snapshot(0,7,b'',state)
    def prepare_state(self,candidate):self.pending=candidate
manager=Manager()
def require(state):
    if 'provenance' not in state:raise ValueError('modeled provenance absent')
sys.modules['pqsb_authority']=type('Authority',(),{'coordinator':staticmethod(lambda:manager),'require_v2':staticmethod(require)})
sys.modules['pincodes']=type('Pins',(),{'pa':type('PA',(),{'hobbled_mode':False})()})
sys.modules['chains']=type('Chains',(),{'current_chain':staticmethod(lambda:type('Chain',(),{'ctype':'XRT'})())})
import pqsb_wallet as wallet
import pqsb_v2_policy as policy
assert wallet.accounts()[0]['derivation_version']==2
assert wallet.prepare_allocate(wid,'receive')==[0]
state=manager.pending;manager.pending=None
batch=wallet.export_batch(wid,'receive',[0])
assert batch['version']==2 and batch['purpose']=='allocated'
assert policy.allocated_public_purpose(state,wid,0,0)=='allocated'
for other in (bytes(32),wid):
    try:
        policy.allocated_public_purpose(state,other,0,1)
        raise AssertionError('unknown account/record accepted')
    except ValueError:pass
state['vaults'][0]['state']=1
try:
    wallet.export_batch(wid,'receive',[0]);raise AssertionError('spent exported as allocated')
except ValueError:pass
state['vaults'][0]['state']=0
gc.collect()
import pqsb_signer as signer
for other in (bytes(32),wid):
    try:
        signer.export(other,0,0);raise AssertionError('missing committed result exported')
    except ValueError:pass
assert all(not any(value) for value in issued)
blank(root)
print('PASS native512 v2 account/public-purpose/result lookups and root cleanup')
