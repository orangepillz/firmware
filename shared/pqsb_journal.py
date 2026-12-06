"""Bounded authenticated PQSB history. Coordinator supplies authenticated epochs.

No flash readback here proves physical power-fault safety. No older-epoch fallback.
A process-local intent latch forbids alternate content during a transition retry.
"""
import ngu
import gc
try:
    from uhashlib import sha256
except ImportError:
    from hashlib import sha256
import pqsb_derive as derive

SIZE = 65536
MAGIC = b'PQSBJNL1'
INTENT_MAGIC = b'PQSBINT1'
MARKER = b'PQSBOK01'
MAX_ACCOUNTS = 8
MAX_VAULTS = 16
_last_attempt = None


class Locked(ValueError):
    pass


class Snapshot:
    def __init__(self, slot, epoch, sealed, state):
        self.slot, self.epoch, self.sealed = slot, epoch, sealed
        self._state = _clone(state)

    @property
    def image(self):
        # Compatibility/debug expansion only. Production retains the original
        # authenticated prefix and never allocates padding for a predecessor.
        return _expand(self.sealed)

    @property
    def state(self):
        return _clone(self._state)


def _bytes(value, size=None):
    if type(value) is not bytes or (size is not None and len(value) != size):
        raise Locked('invalid journal bytes')
    return value


def _key(value):
    # Preserve mutable caller-owned key material for explicit zeroization.
    if type(value) not in (bytes, bytearray) or len(value) != 32:
        raise Locked('invalid journal key')


def _uint(value, width):
    if type(value) is not int or not 0 <= value < 1 << (width * 8):
        raise Locked('invalid journal integer')
    return value.to_bytes(width, 'big')


def _equal(a, b):
    if len(a) != len(b):
        return False
    mismatch = 0
    for x, y in zip(a, b):
        mismatch |= x ^ y
    return mismatch == 0


def wallet_id(account):
    return ngu.hash.sha256s(b'COLDCARD-PQSB/WALLET\0' + account['context'] + account['tag'])


def empty():
    return {'accounts': [], 'vaults': []}


def _clone(state):
    result = {k: [dict(x) for x in state[k]] for k in ('accounts', 'vaults')}
    if 'provenance' in state:
        result['provenance'] = dict(state['provenance'])
    return result


def provision(source, epoch):
    # Only the fresh-generation coordinator intent may install this state.
    return dict(accounts=[], vaults=[], provenance=dict(source=_bytes(source,32),
                epoch=int.from_bytes(_uint(epoch,4),'big'), allocation_frozen=False))


def freeze_allocations(state):
    result = _clone(state)
    if 'provenance' not in result: raise Locked('v2 provenance missing')
    result['provenance']['allocation_frozen'] = True
    return result


def _group(account):
    return account['context'][2:6] + account['namespace_tag']



def _fields(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise Locked('invalid journal fields')


def _payload(state, uid, epoch, materialize=True, segments=False):
    provenance = state.get('provenance')
    _fields(state, ('accounts','vaults','provenance') if provenance is not None else ('accounts','vaults'))
    if provenance is not None:
        _fields(provenance, ('source','epoch','allocation_frozen'))
        _bytes(provenance['source'],32); _uint(provenance['epoch'],4)
        if not 0 < provenance['epoch'] <= epoch or type(provenance['allocation_frozen']) is not bool:
            raise Locked('invalid provenance epoch or allocation latch')
    _bytes(uid, 12); _uint(epoch, 4)
    accounts, vaults = state['accounts'], state['vaults']
    if type(accounts) is not list or type(vaults) is not list or not (0 if provenance is not None else 1) <= len(accounts) <= MAX_ACCOUNTS or len(vaults) > MAX_VAULTS:
        raise Locked('journal capacity or account count')
    prefix = (b'\xff\x02' + provenance['source'] + _uint(provenance['epoch'],4)
              + bytes((int(provenance['allocation_frozen']),))) if provenance is not None else b''
    prefix += bytes((len(accounts),len(vaults)))
    out = [prefix] if materialize else None
    total = len(prefix)
    owners = {}
    for a in sorted(accounts, key=wallet_id):
        v2 = a.get('context',b'')[:2] == b'\x00\x02'
        names = ('context','tag','enrollment_epoch','next_receive','next_change')
        _fields(a, names + ('namespace_tag',) if v2 else names)
        context, tag = _bytes(a['context'], 38), _bytes(a['tag'], 32)
        try:
            derive._coordinates(context + b'\0' * 9)
        except (ValueError, IndexError):
            raise Locked('invalid journal coordinates')
        enrolled = a['enrollment_epoch']
        _uint(enrolled, 4)
        if enrolled > epoch: raise Locked('journal enrollment from future')
        if v2:
            if provenance is None or enrolled < provenance['epoch']:
                raise Locked('v2 provenance missing or account predates it')
            index = int.from_bytes(context[6:],'big')
            if index > 7 or context[6:34] != bytes(28): raise Locked('v2 ordinary account bound')
            _bytes(a['namespace_tag'],32)
            if index == 0 and a['namespace_tag'] != tag: raise Locked('account-zero namespace tag')
        elif context[:2] != b'\x00\x01' or context[6:] != derive.account_id(uid,enrolled):
            raise Locked('journal account enrollment mismatch')
        for floor in (a['next_receive'], a['next_change']):
            if type(floor) is not int or not 0 <= floor <= (16 if v2 else 1 << 64):
                raise Locked('journal allocation floor')
        wid = wallet_id(a)
        if wid in owners:
            raise Locked('duplicate journal account')
        owners[wid] = a
        total += 124 if v2 else 92
        if materialize:
            out.append(context + tag + _uint(enrolled,4) + _uint(a['next_receive'],9) + _uint(a['next_change'],9)
                       + (a['namespace_tag'] if v2 else b''))
    groups = {}
    for account in accounts:
        if account['context'][:2] == b'\x00\x02':
            groups.setdefault(_group(account),[]).append(int.from_bytes(account['context'][6:],'big'))
    if any(sorted(indices) != list(range(len(indices))) for indices in groups.values()):
        raise Locked('v2 account history has gaps')
    seen = set()
    for v in sorted(vaults, key=lambda v: (v['wallet_id'], v['role'], v['index'])):
        _fields(v, ('wallet_id', 'role', 'index', 'state', 'request_hash', 'result'))
        wid, role, index = _bytes(v['wallet_id'], 32), v['role'], v['index']
        _uint(index, 8)
        if type(role) is not int or role not in (0, 1) or wid not in owners:
            raise Locked('unknown journal vault owner or role')
        if index >= owners[wid]['next_receive' if role == 0 else 'next_change']:
            raise Locked('vault above allocation floor')
        coordinate = (wid, role, index)
        if coordinate in seen:
            raise Locked('duplicate journal vault')
        seen.add(coordinate)
        request, result = _bytes(v['request_hash'], 32), _bytes(v['result'])
        if type(v['state']) is not int or v['state'] not in (0, 1, 2):
            raise Locked('invalid journal vault state')
        if (v['state'] == 0 and (request != bytes(32) or result)) or (v['state'] == 1 and not result) or (v['state'] == 2 and result):
            raise Locked('invalid journal disclosure record')
        if len(result) > SIZE - 74:
            raise Locked('journal result capacity')
        total += 78 + len(result)
        if total > SIZE - 72:
            raise Locked('journal capacity')
        if materialize:
            out.append(wid + bytes((role,)) + _uint(index, 8) + bytes((v['state'],)) + request + _uint(len(result), 4))
            out.append(result)
        if total > SIZE - 72:
            raise Locked('journal capacity')
    # Every allocated coordinate has a permanent record; never create holes or
    # discard spent tombstones while retaining a high-water mark.
    for wid, a in owners.items():
        for role, field in ((0, 'next_receive'), (1, 'next_change')):
            indices = sorted(v['index'] for v in vaults if v['wallet_id'] == wid and v['role'] == role)
            if len(indices) != a[field] or any(i != n for n, i in enumerate(indices)):
                raise Locked('journal allocation history incomplete')
    if total > SIZE - 72:
        raise Locked('journal capacity')
    return out if segments else (b''.join(out) if materialize else None)


def encode(state, key, uid, epoch):
    return _encode(state, key, uid, epoch, False)


def seal_intent(state, key, uid, epoch):
    # Domain-separated, compact RAM candidate: never a valid flash journal at
    # the predecessor epoch, even if an attacker adds padding and a marker.
    return _encode(state, key, uid, epoch, True)


def _encode(state, key, uid, epoch, intent, compact=False):
    _key(key)
    gc.collect()
    pieces = _payload(state, uid, epoch, segments=True)
    length = sum(len(piece) for piece in pieces)
    header = (INTENT_MAGIC if intent else MAGIC) + uid + _uint(epoch, 4) + _uint(length, 4) + bytes(4)
    # HMAC the existing pieces without an additional payload-sized body copy.
    # This is ordinary HMAC-SHA256 (fixed 32-byte key), identical to ngu.hmac.
    block = bytearray(64)
    try:
        for i in range(64):
            block[i] = (key[i] if i < 32 else 0) ^ 0x36
        inner = sha256()
        inner.update(block); inner.update(header)
        for piece in pieces:
            inner.update(piece)
        for i in range(64):
            block[i] ^= 0x36 ^ 0x5c
        outer = sha256()
        outer.update(block); outer.update(inner.digest())
        mac = outer.digest()
    finally:
        derive.blank_object(block)
    del block, inner, outer
    pieces.insert(0, header)
    pieces.append(mac)
    gc.collect()
    sealed = b''.join(pieces)
    return sealed if intent or compact else _expand(sealed)


def _expand(sealed):
    padding = SIZE - 8 - len(sealed)
    if padding < 0:
        raise Locked('journal capacity')
    parts = [sealed] + [b'\xff' * 512] * (padding // 512)
    parts.extend((b'\xff' * (padding % 512), MARKER))
    gc.collect()
    return b''.join(parts)


def _physical_chunks(sealed):
    # Canonical full on-flash bytes, including padding and marker, in <=256-byte
    # pieces. Never allocate an entire physical slot for hashing or readback.
    end = len(sealed)
    for offset in range(0, SIZE, 256):
        stop = offset + 256
        parts = []
        if offset < end:
            parts.append(sealed[offset:min(stop, end)])
        pad_start, pad_end = max(offset, end), min(stop, SIZE-8)
        if pad_end > pad_start:
            parts.append(b'\xff' * (pad_end-pad_start))
        if stop > SIZE-8:
            parts.append(MARKER[max(0, offset-(SIZE-8)):])
        yield offset, b''.join(parts)


def _physical_digest(sealed):
    digest = sha256()
    for _, chunk in _physical_chunks(sealed):
        digest.update(chunk)
    return digest.digest()


def decode(image, key, uid, epoch):
    return _decode(image, key, uid, epoch, False)


def open_intent(image, key, uid, epoch):
    return _decode(image, key, uid, epoch, True)


def _decode_compact(sealed, key, uid, epoch):
    # Only freeze/transition establish the omitted physical padding and marker.
    # This retains the journal MAC domain, distinct from a prepared intent.
    return _decode(sealed, key, uid, epoch, False, compact=True)


def _decode(image, key, uid, epoch, intent, compact=False):
    gc.collect()
    _bytes(image); _key(key); _bytes(uid, 12); _uint(epoch, 4)
    if (not 66 <= len(image) <= SIZE or (not intent and not compact and len(image) != SIZE)
            or image[:8] != (INTENT_MAGIC if intent else MAGIC)
            or image[8:20] != uid or image[20:24] != _uint(epoch, 4)
            or image[28:32] != bytes(4) or (not intent and not compact and image[-8:] != MARKER)):
        raise Locked('journal header or epoch mismatch')
    length = int.from_bytes(image[24:28], 'big')
    if not 2 <= length <= SIZE - 72:
        raise Locked('journal length')
    end = 32 + length
    if (intent or compact) and len(image) != end + 32:
        raise Locked('sealed length mismatch')
    if not _equal(ngu.hmac.hmac_sha256(key, memoryview(image)[:end]), image[end:end+32]):
        raise Locked('journal authentication failed')
    if not intent and not compact and any(x != 255 for x in memoryview(image)[end+32:-8]):
        raise Locked('journal padding')
    state, pos = empty(), 32
    if image[32] == 255:
        if length < 41 or image[33] != 2 or image[70] not in (0,1):
            raise Locked('invalid provenance payload')
        state['provenance'] = dict(source=image[34:66],epoch=int.from_bytes(image[66:70],'big'),
                                   allocation_frozen=bool(image[70]))
        pos = 71
    ac,vc = image[pos],image[pos+1]
    if not (0 if 'provenance' in state else 1) <= ac <= MAX_ACCOUNTS or vc > MAX_VAULTS:
        raise Locked('journal record count')
    pos += 2
    def take(n):
        nonlocal pos
        if n < 0 or pos + n > end:
            raise Locked('truncated journal')
        value = image[pos:pos+n]; pos += n
        return value
    for _ in range(ac):
        state['accounts'].append(dict(context=take(38), tag=take(32), enrollment_epoch=int.from_bytes(take(4),'big'),
                                      next_receive=int.from_bytes(take(9),'big'), next_change=int.from_bytes(take(9),'big')))
        if state['accounts'][-1]['context'][:2] == b'\x00\x02':
            state['accounts'][-1]['namespace_tag'] = take(32)
    for _ in range(vc):
        v = dict(wallet_id=take(32), role=take(1)[0], index=int.from_bytes(take(8),'big'), state=take(1)[0], request_hash=take(32))
        v['result'] = take(int.from_bytes(take(4),'big'))
        state['vaults'].append(v)
    _payload(state, uid, epoch, materialize=False)
    account_order = [wallet_id(a) for a in state['accounts']]
    vault_order = [(v['wallet_id'], v['role'], v['index']) for v in state['vaults']]
    if pos != end or account_order != sorted(account_order) or vault_order != sorted(vault_order):
        raise Locked('noncanonical journal')
    return state


def freeze(backend, uid, epoch):
    """Freeze immutable MAC-covered bytes BEFORE login, checking all tail bytes.

    Padding and the marker are uniquely determined by the original header's
    length, so they need not remain allocated after their physical validation.
    No read after login is needed to authenticate this predecessor.
    """
    _bytes(uid, 12); _uint(epoch, 4)
    candidates = []
    def read(slot, offset, length):
        return _bytes(backend.read(slot, offset, length), length)
    for slot in (0, 1):
        header = read(slot, 0, 32)
        if (header[:8] != MAGIC or header[8:20] != uid
                or header[20:24] != _uint(epoch, 4)):
            continue
        length = int.from_bytes(header[24:28], 'big')
        if header[28:32] != bytes(4) or not 2 <= length <= SIZE - 72:
            continue
        if read(slot, SIZE-8, 8) != MARKER:
            continue
        sealed = read(slot, 0, 64 + length)
        if sealed[:32] != header:
            raise Locked('journal header changed during freeze')
        valid = True
        for offset in range(len(sealed), SIZE-8, 256):
            count = min(256, SIZE-8-offset)
            if read(slot, offset, count) != b'\xff' * count:
                valid = False
                break
        if valid and read(slot, SIZE-8, 8) == MARKER:
            candidates.append((slot, sealed))
    if not candidates:
        raise Locked('no committed journal at authenticated epoch')
    return tuple(candidates)


def authenticate(frozen, key, uid, epoch):
    selected = None
    for slot, image in frozen:
        if slot not in (0, 1):
            raise Locked('invalid frozen slot')
        try:
            state = _decode_compact(image, key, uid, epoch)
        except Locked:
            continue
        if selected is not None and selected.sealed != image:
            raise Locked('divergent journals at same epoch')
        selected = Snapshot(slot, epoch, image, state)
    if selected is None:
        raise Locked('no authenticated journal at current epoch')
    return selected


def load(backend, key, uid, epoch):
    return authenticate(freeze(backend, uid, epoch), key, uid, epoch)


def is_erased(backend):
    """Full physical scan in small chunks: a blank header alone is insufficient."""
    for slot in (0, 1):
        for offset in range(0, SIZE, 256):
            if backend.read(slot, offset, 256) != b'\xff' * 256:
                return False
    return True


def _monotonic(old, new, new_epoch):
    before, after = old.get('provenance'), new.get('provenance')
    if before is not None:
        if (after is None or before['source'] != after['source'] or before['epoch'] != after['epoch']
                or (before['allocation_frozen'] and not after['allocation_frozen'])):
            raise Locked('provenance regressed')
    elif after is not None:
        if old['accounts'] or old['vaults'] or new['accounts'] or new['vaults'] or after['epoch'] != new_epoch:
            raise Locked('provenance must be initial and empty')
    owners = {wallet_id(a): a for a in new['accounts']}
    previous = {wallet_id(a): a for a in old['accounts']}
    for wid, a in previous.items():
        b = owners.get(wid)
        if b is None or any(a[k] != b[k] for k in ('context','tag','enrollment_epoch')) or a.get('namespace_tag') != b.get('namespace_tag') or any(b[k] < a[k] for k in ('next_receive','next_change')):
            raise Locked('journal account history regressed')
    if any(a['enrollment_epoch'] != new_epoch for wid, a in owners.items() if wid not in previous):
        raise Locked('cannot import previous account authority')
    if after is not None and after['allocation_frozen']:
        for wid,a in owners.items():
            if a['context'][:2] == b'\x00\x02':
                b = previous.get(wid)
                if b is None or any(a[k] != b[k] for k in ('next_receive','next_change')):
                    raise Locked('v2 allocation is frozen')
    records = {(v['wallet_id'],v['role'],v['index']): v for v in new['vaults']}
    for a in old['vaults']:
        b = records.get((a['wallet_id'],a['role'],a['index']))
        if (b is None or (a['state'] == 1 and b != a)
                or (a['state'] == 2 and b['state'] == 0)
                or (a['state'] == 2 and b['state'] == 2 and b != a)):
            raise Locked('journal disclosure history regressed')


def transition(backend, key, uid, old_epoch, new_epoch, state, prior=None):
    """Caller must supply actual authenticated pre/post-login hardware epochs.

    Missing prior permits only new namespaces enrolled at the fresh epoch.
    This is explicit new enrollment, never recovery of old signing authority.
    """
    global _last_attempt
    _uint(old_epoch,4); _uint(new_epoch,4)
    if new_epoch <= old_epoch:
        raise Locked('a fresh authenticated login epoch is required')
    old = empty()
    if prior is None and 'provenance' in state and not is_erased(backend):
        raise Locked('provenance requires fully erased physical history')
    if prior is not None:
        if prior.epoch != old_epoch or prior.slot not in (0,1):
            raise Locked('frozen predecessor epoch')
        old = _decode_compact(prior.sealed, key, uid, old_epoch)
    sealed = _encode(state, key, uid, new_epoch, False, compact=True)
    state = _clone(state)  # Freeze before backend callbacks; byte fields are immutable.
    _monotonic(old, state, new_epoch)
    digest = _physical_digest(sealed)
    intent = (uid, old_epoch, new_epoch, digest)
    if _last_attempt is not None:
        if _last_attempt[0] != uid or new_epoch < _last_attempt[2] or (new_epoch == _last_attempt[2] and intent != _last_attempt):
            raise Locked('alternate or regressed epoch intent')
    _last_attempt = intent  # Latch before any destructive write, including failures.
    try:
        current = load(backend,key,uid,new_epoch)
    except Locked as exc:
        # A valid divergent current snapshot must never be overwritten.
        try:
            candidates = freeze(backend,uid,new_epoch)
        except Locked:
            candidates = ()
        for _, candidate in candidates:
            try:
                _decode_compact(candidate,key,uid,new_epoch)
            except Locked:
                continue
            if candidate != sealed:
                raise Locked('existing alternate epoch intent')
    else:
        if current.sealed != sealed:
            raise Locked('existing alternate epoch intent')
        return current
    slot = 1 - prior.slot if prior is not None else 0
    if hasattr(backend, 'commit_compact'):
        backend.commit_compact(slot, sealed)
    else:
        # Compatibility for old host fault models; production native backend
        # expands the compact prefix in bounded physical programming units.
        backend.commit(slot, _expand(sealed))
    # Native commit verifies physical flash; independently compare EVERY byte.
    for offset, expected in _physical_chunks(sealed):
        observed = _bytes(backend.read(slot, offset, len(expected)), len(expected))
        if observed != expected:
            raise Locked('journal physical readback mismatch')
    # _encode validated the state and MAC; every physical byte matched above.
    return Snapshot(slot,new_epoch,sealed,state)


def enroll(state, uid, epoch, network, construction, profile, tag):
    result = _clone(state)
    context = derive.encode_coordinates(network,construction,profile,derive.account_id(uid,epoch),'receive',0)[:38]
    account = dict(context=context,tag=_bytes(tag,32),enrollment_epoch=epoch,next_receive=0,next_change=0)
    if any(wallet_id(a) == wallet_id(account) for a in result['accounts']):
        raise Locked('account already enrolled')
    result['accounts'].append(account)
    _payload(result,uid,epoch)
    return result,wallet_id(account)


def enroll_v2(state, uid, epoch, network, construction, profile, index, tag, namespace_tag):
    result = _clone(state)
    provenance = result.get('provenance')
    if provenance is None or provenance['allocation_frozen']:
        raise Locked('unfrozen v2 provenance required')
    if type(index) is not int or not 0 <= index <= 7: raise Locked('v2 account bound')
    context = derive.encode_coordinates(network,construction,profile,derive.enumerable_account(index),
                                        'receive',0,version=2)[:38]
    result['accounts'].append(dict(context=context,tag=_bytes(tag,32),namespace_tag=_bytes(namespace_tag,32),
        enrollment_epoch=epoch,next_receive=0,next_change=0))
    _payload(result,uid,epoch)
    return result,wallet_id(result['accounts'][-1])


def allocate(state, wid, role, count=1):
    _bytes(wid,32)
    if role not in (0,1) or type(role) is not int or type(count) is not int or not 1 <= count <= MAX_VAULTS:
        raise Locked('invalid allocation')
    result = _clone(state)
    account = None
    for candidate in result['accounts']:
        if wallet_id(candidate) == wid:
            account = candidate
            break
    if account is None or len(result['vaults']) + count > MAX_VAULTS:
        raise Locked('unknown account or journal full')
    field = 'next_receive' if role == 0 else 'next_change'
    if account['context'][:2] == b'\x00\x02':
        if result.get('provenance',{}).get('allocation_frozen',True): raise Locked('v2 allocation frozen')
        if account[field] + count > 16: raise Locked('v2 vault index bound')
    start = account[field]
    if start + count > 1 << 64:
        raise Locked('allocation index exhausted')
    indices = list(range(start,start+count))
    for index in indices:
        result['vaults'].append(dict(wallet_id=wid,role=role,index=index,state=0,request_hash=bytes(32),result=b''))
    account[field] += count
    return result,indices


def authorize(state,wid,role,index,request_hash,result_bytes):
    _bytes(wid,32); _uint(index,8)
    if type(role) is not int or role not in (0,1):
        raise Locked('invalid disclosure role')
    _bytes(request_hash,32); _bytes(result_bytes)
    if not result_bytes:
        raise Locked('empty disclosure result')
    result = _clone(state)
    for v in result['vaults']:
        if (v['wallet_id'],v['role'],v['index']) == (wid,role,index):
            if v['state'] == 1 and (v['request_hash'] != request_hash or v['result'] != result_bytes):
                raise Locked('vault already disclosed another result')
            v.update(state=1,request_hash=request_hash,result=result_bytes)
            return result
    raise Locked('vault not allocated')


def result(snapshot,wid,role,index):
    _bytes(wid,32); _uint(index,8)
    if type(role) is not int or role not in (0,1):
        raise Locked('invalid result role')
    for v in snapshot.state['vaults']:
        if (v['wallet_id'],v['role'],v['index']) == (wid,role,index) and v['state'] == 1:
            return v['result']
    raise Locked('no committed result')


def reserve_change(state, wid, role, index, request_hash):
    """Bind one fresh change vault to one authorized payment, atomically with it.

    State 2 may later become a spent input (state 1), never fresh change again.
    No opening has been disclosed from the change vault by this reservation.
    """
    _bytes(wid,32); _uint(index,8); _bytes(request_hash,32)
    if role != 1 or type(role) is not int:
        raise Locked('invalid change reservation')
    result = _clone(state)
    for vault in result['vaults']:
        if (vault['wallet_id'],vault['role'],vault['index']) == (wid,role,index):
            if vault['state'] == 2 and vault['request_hash'] == request_hash:
                return result
            if vault['state'] != 0:
                raise Locked('change vault already reserved or spent')
            vault.update(state=2,request_hash=request_hash,result=b'')
            return result
    raise Locked('change vault not allocated')
