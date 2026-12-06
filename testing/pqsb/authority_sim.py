# Native MicroPython/ngu execution of actual journal/coordinator modules.
# PUBLIC SYNTHETIC TEST DATA ONLY. This is not a physical flash/SE test.
# Run from firmware:
# unix/coldcard-mpy -X heapsize=1M testing/pqsb/authority_sim.py shared /tmp/pqsb-auth-test
# Optional third argument caps this test payload size, without changing protocol limits.
# The file-prefix argument is a disposable path; its .0/.1 files are overwritten.
import sys
import gc
import ngu
import uctypes

shared, prefix = sys.argv[1:3]
requested_result = int(sys.argv[3]) if len(sys.argv) > 3 else None
sys.path.insert(0, shared)
source = open(shared + '/stash.py').read()
blank_source = source[source.index('def blank_object('):source.index('\ndef len_to_numwords')]
namespace = {'ngu': ngu, 'uctypes': uctypes}
exec(blank_source, namespace)
stash = type('StashOnlyBlank', (), {'blank_object': staticmethod(namespace['blank_object'])})
sys.modules['stash'] = stash
del source, blank_source
import pqsb_derive as D
import pqsb_journal as J
import pqsb_authority as A

UID = b'PUBLICTEST12'
assert len(UID) == 12
last_key = None
minimum_free = gc.mem_free()
maximum_alloc = gc.mem_alloc()
last_stage = 'start'

def sample(stage):
    global minimum_free, maximum_alloc, last_stage
    free, allocated = gc.mem_free(), gc.mem_alloc()
    minimum_free = min(minimum_free, free)
    maximum_alloc = max(maximum_alloc, allocated)
    last_stage = stage

def report(stage):
    sample(stage)
    print('MEM', stage, 'alloc', gc.mem_alloc(), 'free', gc.mem_free(), 'sampled_max_alloc', maximum_alloc, 'sampled_min_free', minimum_free)
    gc.collect()
    print('LIVE', stage, 'alloc', gc.mem_alloc(), 'free', gc.mem_free())

# Sampling wrapper boundaries catches overlapping caller/output allocations.
# These are sampled observations, not an exact allocator peak measurement.
def watch(name):
    original = getattr(J, name)
    def wrapped(*args, **kwargs):
        sample(name + ':enter')
        try:
            result = original(*args, **kwargs)
        except Exception as exc:
            if not isinstance(exc, J.Locked):
                print('FAIL', name, 'alloc', gc.mem_alloc(), 'free', gc.mem_free())
                sys.print_exception(exc)
            raise
        sample(name + ':return')
        return result
    setattr(J, name, wrapped)
for name in ('_payload', 'encode', 'decode', 'freeze', 'authenticate', 'transition'):
    watch(name)

class Flash:
    def __init__(self):
        self.commits = 0
        # Host files model durable bytes without charging fake flash to GC heap.
        for slot in (0, 1):
            with open(prefix + '.' + str(slot), 'wb') as f:
                for _ in range(256): f.write(b'\xff' * 256)
    def read(self, slot, offset=0, length=J.SIZE):
        assert slot in (0, 1) and 0 <= offset < J.SIZE and 1 <= length <= J.SIZE-offset
        with open(prefix + '.' + str(slot), 'rb') as f:
            f.seek(offset)
            value = f.read(length)
        assert len(value) == length
        return value
    def commit(self, slot, image):
        assert slot in (0, 1) and type(image) is bytes and len(image) == J.SIZE and image[-8:] == J.MARKER
        sample('flash:commit')
        with open(prefix + '.' + str(slot), 'wb') as f: f.write(image)
        self.commits += 1
    def commit_compact(self, slot, sealed):
        assert slot in (0, 1) and type(sealed) is bytes and sealed[:8] == J.MAGIC
        assert len(sealed) == 64 + int.from_bytes(sealed[24:28], 'big')
        sample('flash:commit_compact')
        with open(prefix + '.' + str(slot), 'wb') as f:
            f.write(sealed)
            remaining = J.SIZE - 8 - len(sealed)
            while remaining:
                count = min(256, remaining)
                f.write(b'\xff' * count)
                remaining -= count
            f.write(J.MARKER)
        self.commits += 1

class Session:
    tmp_value=None
    hobbled_mode=False
    def fetch(self,bypass_tmp=False):return bytearray(b'\x80'+bytes(71))
    is_secondary = False
    def is_successful(self): return True
    def is_deltamode(self): return False
    def get_tc_values(self): return (0, 0)

counter = 7

def probe(): return counter, counter, False

def key_provider(uid):
    global last_key
    assert uid == UID
    if last_key is not None: assert not any(last_key)
    last_key = bytearray(b'k' * 32)
    assert len(last_key) == 32
    return last_key

def root_for_active(version=1):
    # Explicit public-only context model. Native derivation and MAC remain real.
    return D.root_from_binary_seed(bytearray(b'A' * 64))
sys.modules['pqsb_context'] = type('PublicContextModel', (), {'root_for_active': staticmethod(root_for_active), 'source_matches_primary':staticmethod(lambda:True), 'primary_source_binding':staticmethod(lambda:bytearray(b's'*32)), '_source_binding':staticmethod(lambda encoded:bytearray(b's'*32))})
flash = Flash()
coordinator = A.Coordinator(flash, UID, probe, key_provider)
session = Session()
sys.modules['pincodes']=type('Pins',(),{'pa':session})

def login():
    global counter
    token = coordinator.before()
    assert token is not None, coordinator.reason
    counter += 32
    coordinator.after(token, session, True)
    assert coordinator.normal, ('coordinator failed', coordinator.reason, last_stage, gc.mem_free())
    assert last_key is None or not any(last_key)

report('loaded')
login()
assert flash.commits == 0
coordinator._prepare_generated_seed(session.fetch())
login()
coordinator.prepare_enrollment('regtest', 'segwit-pins', 80)
login()
state = coordinator.current().state
wid = J.wallet_id(state['accounts'][0])
report('enrolled')
state, indices = J.allocate(state, wid, 0, 16)
assert indices == list(range(16))
coordinator.prepare_state(state)
del state
login()
report('allocated-16')
# Maximum result fitting this exact one-account / sixteen-vault state. This is
# synthetic journal payload, not a claim of transaction consensus validity.
result_length = J.SIZE - 72 - 39 - 2 - 124 - 16 * 78
if requested_result is not None:
    assert 1 <= requested_result <= result_length
    result_length = requested_result
payload = b'P' * result_length
expected = ngu.hash.sha256s(payload)
state = J.authorize(coordinator.current().state, wid, 0, 0, b'r' * 32, payload)
del payload
coordinator.prepare_state(state)
del state
report('prepared-result')
login()
report('committed-result')
snapshot = coordinator.current()
assert len(J.result(snapshot, wid, 0, 0)) == result_length
assert ngu.hash.sha256s(J.result(snapshot, wid, 0, 0)) == expected
commits = flash.commits
assert ngu.hash.sha256s(J.result(snapshot, wid, 0, 0)) == expected
assert flash.commits == commits
try:
    J.allocate(snapshot.state, wid, 1)
    raise AssertionError('capacity unexpectedly available')
except J.Locked:
    pass
del snapshot
login()
report('carried-result')
snapshot = coordinator.current()
assert ngu.hash.sha256s(J.result(snapshot, wid, 0, 0)) == expected
assert len(snapshot.state['vaults']) == 16
assert not any(last_key)
print('PASS native ngu journal/coordinator; 16 records; result_bytes', result_length,
      'commits', flash.commits, 'sampled_max_alloc', maximum_alloc, 'sampled_min_free', minimum_free)
print('LIMIT: simulated flash and SE; samples are not exact peak; no physical Q memory or durability claim')
