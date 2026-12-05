"""Protocol-v1 transaction hashes, native search parameters and checked completion.

Completion is INTERNAL device work: returned bytes enable spending and must be
committed by the authority coordinator before export. This module never broadcasts.
"""
import ngu
import gc
try:
    from uhashlib import sha256
except ImportError:
    from hashlib import sha256
from stash import blank_object
import pqsb_derive as derivation
import pqsb_script as scripts

MIN_LOCKTIME, MAX_LOCKTIME = 500000000, 1036870911
MIN_SEQUENCE, MAX_SEQUENCE = 0x80000000, 0xfffffffd
MAX_MONEY = 21000000 * 100000000


def _uint(value, size):
    if type(value) is not int or not 0 <= value < (1 << (size*8)):
        raise ValueError('transaction integer out of range')
    return value.to_bytes(size, 'little')


def compact_size(value):
    if type(value) is not int or not 0 <= value < (1 << 64):
        raise ValueError('invalid CompactSize')
    if value < 253:
        return bytes((value,))
    if value <= 65535:
        return b'\xfd' + _uint(value, 2)
    if value <= 0xffffffff:
        return b'\xfe' + _uint(value, 4)
    return b'\xff' + _uint(value, 8)


def _varbytes(raw):
    return compact_size(len(raw)) + raw


def _transaction(tx):
    if type(tx) is not dict or set(tx) != {'version','prevout','sequence','outputs','locktime'}:
        raise ValueError('unsupported transaction shape')
    if type(tx['version']) is not int or tx['version'] != 2 or type(tx['prevout']) is not bytes or len(tx['prevout']) != 36:
        raise ValueError('one-input version-2 transaction required')
    _uint(tx['sequence'],4); _uint(tx['locktime'],4)
    if not MIN_SEQUENCE <= tx['sequence'] <= MAX_SEQUENCE or not MIN_LOCKTIME <= tx['locktime'] <= MAX_LOCKTIME:
        raise ValueError('nonce outside protocol domain')
    outputs = tx['outputs']
    if type(outputs) not in (list, tuple) or not 1 <= len(outputs) <= 2:
        raise ValueError('one recipient and optional change required')
    total = 0
    for output in outputs:
        if type(output) not in (tuple, list) or len(output) != 2:
            raise ValueError('invalid transaction output')
        value, script = output
        if type(value) is not int or not 0 <= value <= MAX_MONEY or type(script) is not bytes or len(script) > 10000:
            raise ValueError('invalid transaction output')
        total += value
    if total > MAX_MONEY:
        raise ValueError('transaction amount sum')


def outputs_bytes(tx):
    _transaction(tx)
    pieces = list(_output_parts(tx))
    gc.collect()
    return b''.join(pieces)


def _output_parts(tx):
    yield compact_size(len(tx['outputs']))
    for value, script in tx['outputs']:
        yield _uint(value, 8)
        yield compact_size(len(script))
        yield script


def serialize(tx, script_sig=b'', witness=()):
    _transaction(tx)
    if type(script_sig) is not bytes or len(script_sig) > 10000 or type(witness) not in (tuple,list):
        raise ValueError('invalid unlocking shape')
    if len(witness) > 100 or any(type(v) is not bytes or len(v) > 10000 for v in witness):
        raise ValueError('invalid witness shape')
    pieces = [_uint(tx['version'],4), b'\x00\x01' if witness else b'', b'\x01',
              tx['prevout'], compact_size(len(script_sig)), script_sig, _uint(tx['sequence'],4),
              compact_size(len(tx['outputs']))]
    for value, script in tx['outputs']:
        pieces.extend((_uint(value,8), compact_size(len(script)), script))
    if witness:
        pieces.append(compact_size(len(witness)))
        for item in witness:
            pieces.extend((compact_size(len(item)), item))
    pieces.append(_uint(tx['locktime'],4))
    gc.collect()
    return b''.join(pieces)


def _hash256(data):
    return ngu.hash.sha256d(data)


def bip143_preimage(tx, code, amount):
    _transaction(tx)
    if type(amount) is not int or not 0 <= amount <= MAX_MONEY:
        raise ValueError('invalid authenticated prevout amount')
    if type(code) is not bytes or len(code) > 10000:
        raise ValueError('invalid scriptCode')
    output_data = outputs_bytes(tx)
    return (_uint(tx['version'],4) + _hash256(tx['prevout']) + _hash256(_uint(tx['sequence'],4))
            + tx['prevout'] + _varbytes(code) + _uint(amount,8) + _uint(tx['sequence'],4)
            + _hash256(output_data[1:]) + _uint(tx['locktime'],4) + b'\x01\x00\x00\x00')


def bip143_digest(tx, code, amount):
    return _hash256(bip143_preimage(tx, code, amount))


def legacy_preimage(tx, script, start=0, signatures=()):
    _transaction(tx)
    code = scripts.legacy_code(script, start, signatures)
    return (_uint(tx['version'],4) + b'\x01' + tx['prevout'] + _varbytes(code)
            + _uint(tx['sequence'],4) + outputs_bytes(tx) + _uint(tx['locktime'],4) + b'\x01\x00\x00\x00')


def legacy_digest(tx, script, start=0, signatures=()):
    _transaction(tx)
    code = scripts.legacy_code(script, start, signatures)
    digest = sha256()
    for part in (_uint(tx['version'],4), b'\x01', tx['prevout'], compact_size(len(code)),
                 code, _uint(tx['sequence'],4), compact_size(len(tx['outputs']))):
        digest.update(part)
    for value, output_script in tx['outputs']:
        digest.update(_uint(value,8)); digest.update(compact_size(len(output_script)))
        digest.update(output_script)
    digest.update(_uint(tx['locktime'],4)); digest.update(b'\x01\x00\x00\x00')
    return ngu.hash.sha256s(digest.digest())


def native_parameters(material, tx, amount, layout=None, output_data=None, scratch=None):
    """Device-internal only: scalar buffers must never cross a transport boundary."""
    _transaction(tx)
    if type(amount) is not int or not 0 <= amount <= MAX_MONEY:
        raise ValueError('invalid amount')
    if tx['locktime'] != MIN_LOCKTIME or tx['sequence'] != MIN_SEQUENCE:
        raise ValueError('search must start at the protocol-v1 origin')
    gc.collect()
    if scratch is None:
        scratch = bytearray(10000 if material.coordinates[3] == 1 else 2176)
    verified = scripts.build(material, scratch=scratch,
                             expected_script=layout.script if layout is not None else None)
    if layout is not None and layout.script != verified.script:
        raise ValueError('layout differs from derived vault')
    layout = verified
    if output_data is None:
        output_data = outputs_bytes(tx)
    else:
        # Reuse immutable unsigned-transaction storage owned by the caller.
        # Every byte is checked independently against the approved tx fields.
        if type(output_data) not in (bytes, memoryview):
            raise ValueError('invalid output buffer')
        position = 0
        for part in _output_parts(tx):
            end = position + len(part)
            if output_data[position:end] != part:
                raise ValueError('output buffer differs from transaction')
            position = end
        if position != len(output_data):
            raise ValueError('output buffer length')
    params = dict(construction=layout.construction, profile=layout.profile, scalars=material.scalars,
                  script=layout.script, prevout=tx['prevout'], outputs=output_data, amount=amount)
    if layout.construction == 'segwit-pins':
        params['starts'] = list(layout.codes)
    else:
        # Only offsets consumed by the native engine need mapping. Storing
        # every opcode offset allocates a large temporary dict on the Q heap.
        needed = set(layout.dummy_offsets)
        for a, b in layout.pairs:
            needed.add(a); needed.add(b)
        gc.collect()
        stripped, positions, used = scratch, {}, 0
        for start, end, opcode, _ in scripts.instructions(layout.script):
            if start in needed:
                positions[start] = used
            if opcode != scripts.SEP:
                size = end - start
                stripped[used:used+size] = layout.script[start:end]
                used += size
            if end in needed:
                positions[end] = used
        gc.collect()
        # Native begin deep-copies this buffer before the parameters die.
        params['script'] = memoryview(stripped)[:used]
        params['starts'] = [(positions[a], positions[b]) for a,b in layout.pairs]
        params['dummy_offsets'] = [positions[p] for p in layout.dummy_offsets]
    return params


def pin_selection(size, pins, entries):
    if len(set(entries)) != len(entries) or any(type(e) is not int or not 0 <= e < size for e in entries):
        raise ValueError('invalid or repeated gate entry')
    pool, indices, tags = list(range(size)), [], []
    for gate, entry in enumerate(entries):
        if entry not in pool:
            raise ValueError('pin consumes a gate entry')
        position = pool.index(entry)
        pool.pop(position); indices.append(position)
        if gate < pins:
            if position+gate >= len(pool):
                raise ValueError('pin outside remaining pool')
            tag = pool.pop(position+gate)
            if tag in entries[gate+1:]:
                raise ValueError('pin consumes a later gate entry')
            tags.append(tag)
    return indices, tags


def arrangements(size, pins, entries, tags, cutoff):
    # Explicit bounded-depth traversal; stop as soon as rejection is established.
    factorial = 1
    for n in range(2, len(entries)-pins+1):
        factorial *= n
    stack, count = [((), ())], 0
    while stack:
        chosen, consumed = stack.pop()
        depth = len(chosen)
        if depth == pins:
            count += factorial
            if count > cutoff:
                return count
            continue
        removed = set(chosen) | set(consumed)
        pool = [n for n in range(size) if n not in removed]
        for entry in entries:
            if entry in removed:
                continue
            neighbor = pool.index(entry)+depth+1
            if neighbor < len(pool) and pool[neighbor] in tags and pool[neighbor] not in consumed:
                stack.append((chosen+(entry,), consumed+(pool[neighbor],)))
    return count


def _claim(tx, claim, gate_count, legacy):
    fields = {'locktime','sequence','picks','digests','subsets'}
    if type(claim) is not dict or set(claim) != fields:
        raise ValueError('invalid engine completion fields')
    final = dict(tx)
    final['outputs'] = list(tx['outputs'])
    final['locktime'], final['sequence'] = claim['locktime'], claim['sequence']
    _transaction(final)
    if type(claim['picks']) not in (list,tuple) or len(claim['picks']) != gate_count:
        raise ValueError('invalid engine picks')
    if type(claim['digests']) not in (list,tuple) or len(claim['digests']) != gate_count:
        raise ValueError('invalid engine digests')
    for pick in claim['picks']:
        if type(pick) not in (list,tuple) or len(pick) != 2 or type(pick[0]) is not int or type(pick[1]) is not int or pick[1] not in (-1,1):
            raise ValueError('invalid signed scalar selection')
    for digests in claim['digests']:
        if type(digests) not in (list,tuple) or len(digests) != 2 or any(type(d) is not bytes or len(d) != 32 for d in digests):
            raise ValueError('invalid engine digest pair')
    if not legacy and claim['subsets'] not in ([], ()):
        raise ValueError('unexpected SegWit subsets')
    return final


def _gate(native, z0, z1, scalar, sign, length, commitment, legacy):
    value = int.from_bytes(scalar, 'big')
    if not 0 < value < derivation.ORDER:
        raise ValueError('invalid committed scalar')
    u = (2*(int.from_bytes(z0,'big')-int.from_bytes(z1,'big')) + sign*value) % derivation.ORDER
    u = min(u, derivation.ORDER-u)
    if not (1 << (8*(length-28)-9)) <= u <= (1 << (8*(length-28)-1))-1:
        raise ValueError('engine hit fails exact-length predicate')
    if derivation._commit_scalar(value, legacy) != commitment:
        raise ValueError('scalar opening does not match vault commitment')
    opening = derivation._signature(value)
    try:
        short, a, b = native.gate_items(z0, z1, scalar, sign)
        expected_short = derivation._signature(u)
        try:
            if short != expected_short:
                raise ValueError('native short signature differs from exact predicate')
        finally:
            blank_object(expected_short)
        if type(short) is not bytes or len(short) != length or short[-1] != 1 or not derivation._strict_der(short):
            raise ValueError('invalid short signature')
        if any(type(pub) is not bytes or len(pub) != 33 or pub[0] not in (2,3) for pub in (a,b)):
            raise ValueError('invalid gate public key')
        for pub, sig, digest in ((a,opening,z1),(b,short,z1),(b,opening,z0),(a,short,z0)):
            if not native.verify_sig(pub, bytes(sig[:-1]), digest):
                raise ValueError('gate ECDSA verification failed')
        return short, a, bytes(opening), b
    finally:
        blank_object(opening)


def _cosign(native, material, layout, digest):
    signature = native.cosign(material.cosigner, digest)
    if (type(signature) is not bytes or not derivation._strict_der(signature) or signature[-1] != 1
            or not native.verify_sig(layout.public_key, signature[:-1], digest)):
        raise ValueError('cosignature verification failed')
    return signature


def complete(material, tx, amount, claim, layout=None, scratch=None):
    """Check a native hit and return {tx,script_sig,witness,raw,txid} INTERNALLY.

    Caller must freeze the resulting exact bytes in durable authority before any
    transport export. Input material remains caller-owned and must be closed.
    """
    import _pqsb_engine as native
    _transaction(tx)
    if type(amount) is not int or not 0 <= amount <= MAX_MONEY:
        raise ValueError('invalid authenticated amount')
    checked = scripts.build(material, scratch=scratch,
                            expected_script=layout.script if layout is not None else None)
    if layout is not None and layout.script != checked.script:
        raise ValueError('layout changed')
    layout = checked
    legacy = layout.construction == 'legacy'
    final = _claim(tx, claim, len(layout.lengths), legacy)
    selections = [pick[0] for pick in claim['picks']]
    if any(not 0 <= p < len(material.scalars[i if legacy else 0]) for i,p in enumerate(selections)):
        raise ValueError('engine scalar index outside pool')
    witness, script_sig = [], b''
    if not legacy:
        indices, tags = pin_selection(len(material.scalars[0]), layout.pins, selections)
        if arrangements(len(material.scalars[0]), layout.pins, selections, tags, layout.cutoff) > layout.cutoff:
            raise ValueError('pin arrangement cutoff exceeded')
        digests = [bip143_digest(final, layout.script[start:], amount) for start in layout.codes]
        groups = []
        for gate, (entry, sign) in enumerate(claim['picks']):
            z0, z1 = digests[gate+1], digests[gate]
            if tuple(claim['digests'][gate]) != (z0,z1):
                raise ValueError('native digest mismatch')
            short,a,opening,b = _gate(native,z0,z1,material.scalars[0][entry],sign,layout.lengths[gate],material.commitments[0][entry],False)
            group = []
            if gate < layout.pins:
                secret = derivation._signature(int.from_bytes(material.scalars[0][tags[gate]],'big'))
                try:
                    group.append(ngu.hash.sha256s(secret))
                finally:
                    blank_object(secret)
            group.extend((short,a,opening,b,scripts.encode_num(indices[gate])))
            groups.append(group)
        witness = [_cosign(native,material,layout,digests[-1])]
        for group in reversed(groups):
            witness.extend(group)
        witness.append(layout.script)
    else:
        selectors, labels = scripts.legacy_selectors(material,layout,selections,claim['subsets'],scratch=scratch)
        items = dict(selectors)
        for component, (entry, sign) in enumerate(claim['picks']):
            before, after = layout.pairs[component]
            subset = claim['subsets'][component-1] if component else []
            dummies = [scripts.dummy_signature(e) for e in subset]
            z0 = legacy_digest(final,layout.script,after)
            z1 = legacy_digest(final,layout.script,before,dummies)
            if tuple(claim['digests'][component]) != (z0,z1):
                raise ValueError('native legacy digest mismatch')
            short,a,opening,b = _gate(native,z0,z1,material.scalars[component][entry],sign,layout.lengths[component],material.commitments[component][entry],True)
            for kind,value in (('short',short),('a',a),('sigma',opening),('b',b)):
                items[(kind,component)] = value
            for position, auxiliary in enumerate(subset):
                dummy = dummies[position]
                key = native.dummy_recover(dummy,z1)
                if type(key) is not bytes or len(key) != 33 or not native.verify_sig(key,dummy[:-1],z1):
                    raise ValueError('dummy signature key verification failed')
                if derivation._commit_aux(material.auxiliary[auxiliary]) != material.aux_commitments[auxiliary]:
                    raise ValueError('auxiliary commitment mismatch')
                value = bytearray(material.auxiliary[auxiliary])
                try:
                    for _ in range(component-1):
                        hashed = ngu.hash.sha256s(value)
                        blank_object(value)
                        value = bytearray(hashed); blank_object(hashed)
                    items[('opening',component,position)] = bytes(value)
                finally:
                    blank_object(value)
                items[('dummy-key',component,position)] = key
        items[('cosign',)] = _cosign(native,material,layout,legacy_digest(final,layout.script))
        script_sig = b''.join(scripts.number(items[label]) if type(items[label]) is int else scripts.push(items[label]) for label in labels)
    raw = serialize(final,script_sig,witness)
    txid = bytes(reversed(_hash256(serialize(final,script_sig) if witness else raw)))
    return dict(tx=final,script_sig=script_sig,witness=witness,raw=raw,txid=txid)
