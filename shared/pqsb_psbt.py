"""Bounded PSBTv0 codec, independently authored in companion C0 and adapted here.

The semantic layer below validates Q PQSB payment requests before review.

Transaction ownership, PQSB metadata, and returned signatures must additionally
be validated by the request/device layers. Unknown records survive serialization.
"""
import ngu
import gc
try:
    from uhashlib import sha256
except ImportError:
    from hashlib import sha256
from ubinascii import unhexlify

MAX_BYTES = 512_000
MAX_RECORDS = 1024
MAX_KEY = 1024
MAX_IO = 256
PREFIX = b'COLDCARD-PQSB'
MAGIC = b'psbt\xff'


def compact(n):
    if type(n) is not int or not 0 <= n <= 0xffffffffffffffff:
        raise ValueError('invalid CompactSize integer')
    if n < 253:
        return bytes([n])
    width = 2 if n <= 65535 else 4 if n <= 0xffffffff else 8
    return bytes([{2: 253, 4: 254, 8: 255}[width]]) + n.to_bytes(width, 'little')


class Reader:
    def __init__(self, raw):
        if type(raw) is not bytes or len(raw) > MAX_BYTES:
            raise ValueError('expected bounded binary data')
        self.raw, self.at = raw, 0

    def take(self, n):
        if n < 0 or n > len(self.raw) - self.at:
            raise ValueError('truncated binary data')
        out = self.raw[self.at:self.at + n]
        self.at += n
        return out

    def number(self):
        first = self.take(1)[0]
        if first < 253:
            return first
        width = {253: 2, 254: 4, 255: 8}[first]
        value = int.from_bytes(self.take(width), 'little')
        if value < {2: 253, 4: 65536, 8: 0x100000000}[width]:
            raise ValueError('noncanonical CompactSize')
        return value

    def blob(self, maximum=MAX_BYTES):
        length = self.number()
        if length > maximum:
            raise ValueError('length exceeds limit')
        return self.take(length)

    def skip_blob(self, maximum=MAX_BYTES):
        length = self.number()
        if length > maximum:
            raise ValueError('length exceeds limit')
        if length > len(self.raw) - self.at:
            raise ValueError('truncated binary data')
        self.at += length
        return length

    def end(self):
        if self.at != len(self.raw):
            raise ValueError('unexpected trailing bytes')


def key_type(key):
    reader = Reader(key)
    return reader.number(), reader.raw[reader.at:]


def proprietary(subtype, data=b'', prefix=PREFIX):
    if type(prefix) is not bytes or not prefix or type(data) is not bytes:
        raise ValueError('invalid proprietary key')
    return b'\xfc' + compact(len(prefix)) + prefix + compact(subtype) + data


def proprietary_parts(key):
    kind, rest = key_type(key)
    if kind != 252:
        return None
    reader = Reader(rest)
    prefix = reader.blob(MAX_KEY)
    subtype = reader.number()
    return prefix, subtype, reader.raw[reader.at:]


def _check_key(key):
    if type(key) is not bytes or not 1 <= len(key) <= MAX_KEY:
        raise ValueError('invalid PSBT key')
    kind, _ = key_type(key)
    if kind == 252:
        proprietary_parts(key)


def read_map(reader):
    result = {}
    while True:
        key = reader.blob(MAX_KEY)
        if not key:
            return result
        _check_key(key)
        if key in result:
            raise ValueError('duplicate PSBT key')
        if len(result) >= MAX_RECORDS:
            raise ValueError('too many PSBT records')
        result[key] = reader.blob()


def _map_parts(mapping):
    if type(mapping) is not dict or len(mapping) > MAX_RECORDS:
        raise ValueError('invalid PSBT map')
    length = 0
    for key in sorted(mapping):
        _check_key(key)
        value = mapping[key]
        if type(value) is not bytes or len(value) > MAX_BYTES:
            raise ValueError('invalid PSBT value')
        for part in (compact(len(key)), key, compact(len(value)), value):
            length += len(part)
            if length > MAX_BYTES:
                raise ValueError('PSBT map exceeds limit')
            yield part
    yield b'\x00'


def write_map(mapping):
    parts = list(_map_parts(mapping))
    gc.collect()
    return b''.join(parts)


def unsigned_shape(raw):
    """Strict legacy-serialization unsigned TX; no witness/scriptSig, bounded IO."""
    reader = Reader(raw)
    reader.take(4)
    inputs = reader.number()
    if not 1 <= inputs <= MAX_IO:
        raise ValueError('invalid unsigned transaction input count')
    outpoints = set()
    for _ in range(inputs):
        outpoint = reader.take(36)
        if outpoint in outpoints:
            raise ValueError('duplicate transaction input')
        outpoints.add(outpoint)
        if reader.skip_blob(10_000):
            raise ValueError('unsigned transaction has scriptSig')
        reader.take(4)
    outputs = reader.number()
    if not 1 <= outputs <= MAX_IO:
        raise ValueError('invalid unsigned transaction output count')
    total = 0
    for _ in range(outputs):
        value = int.from_bytes(reader.take(8), 'little')
        total += value
        if total > 21_000_000 * 100_000_000:
            raise ValueError('transaction amount exceeds money range')
        reader.skip_blob(10_000)
    reader.take(4)
    reader.end()
    return inputs, outputs


class PSBT:
    def __init__(self, global_map, inputs, outputs):
        self.global_map, self.inputs, self.outputs = global_map, inputs, outputs

    def validate_shape(self):
        for key in self.global_map:
            kind, data = key_type(key)
            if kind in (0, 251) and data:
                raise ValueError('global singleton field has key data')
            if kind in (2, 3, 4, 5, 6):
                raise ValueError('PSBTv2 field in PSBTv0')
        if b'\x00' not in self.global_map:
            raise ValueError('missing unsigned transaction')
        if self.global_map.get(b'\xfb', b'\x00' * 4) != b'\x00' * 4:
            raise ValueError('only PSBTv0 is supported')
        count_in, count_out = unsigned_shape(self.global_map[b'\x00'])
        if len(self.inputs) != count_in or len(self.outputs) != count_out:
            raise ValueError('PSBT map count does not match transaction')
        return count_in, count_out

    def parts(self):
        self.validate_shape()
        total = len(MAGIC)
        yield MAGIC
        for mapping in [self.global_map] + self.inputs + self.outputs:
            for part in _map_parts(mapping):
                total += len(part)
                if total > MAX_BYTES:
                    raise ValueError('PSBT exceeds limit')
                yield part

    def serialize(self):
        parts = list(self.parts())
        gc.collect()
        return b''.join(parts)

    @classmethod
    def parse(cls, raw):
        reader = Reader(raw)
        if reader.take(5) != MAGIC:
            raise ValueError('invalid PSBT magic')
        global_map = read_map(reader)
        if b'\x00' not in global_map:
            raise ValueError('missing unsigned transaction')
        count_in, count_out = unsigned_shape(global_map[b'\x00'])
        result = cls(global_map, [read_map(reader) for _ in range(count_in)],
                     [read_map(reader) for _ in range(count_out)])
        reader.end()
        result.validate_shape()
        return result

# Device admission is stricter than the generic wire contract. Preserve unknown
# records, but do not allow them to consume the complete Q/journal memory budget.
MAX_REQUEST_BYTES = 32768
MAX_MONEY = 21000000 * 100000000
POLICY = unhexlify('1dcd65003dcd64ff80000000fffffffd')
LOCKTIME_MIN, LOCKTIME_MAX = 500000000, 1036870911
SEQUENCE_MIN, SEQUENCE_MAX = 0x80000000, 0xfffffffd


def _dsha(raw):
    return ngu.hash.sha256s(ngu.hash.sha256s(raw))


def _output(reader):
    value = int.from_bytes(reader.take(8), 'little')
    if value > MAX_MONEY:
        raise ValueError('output exceeds money range')
    return value, reader.blob(10000)


def parse_unsigned(raw):
    inputs, outputs = unsigned_shape(raw)
    if inputs != 1 or outputs not in (1, 2):
        raise ValueError('PQSB requires one input and one recipient with optional change')
    reader = Reader(raw)
    version = int.from_bytes(reader.take(4), 'little')
    reader.number()
    prevout = reader.take(36)
    if reader.blob(10000):
        raise ValueError('unsigned scriptSig')
    sequence = int.from_bytes(reader.take(4), 'little')
    reader.number()
    values = [_output(reader) for _ in range(outputs)]
    locktime = int.from_bytes(reader.take(4), 'little')
    reader.end()
    return dict(version=version, prevout=prevout, sequence=sequence, outputs=values, locktime=locktime)


def serialize_unsigned(tx):
    return (tx['version'].to_bytes(4, 'little') + b'\x01' + tx['prevout'] + b'\x00'
            + tx['sequence'].to_bytes(4, 'little') + compact(len(tx['outputs']))
            + b''.join(value.to_bytes(8, 'little') + compact(len(script)) + script
                       for value, script in tx['outputs'])
            + tx['locktime'].to_bytes(4, 'little'))


def funding_output(raw, selected, expected_script=None):
    """Parse full funding bytes and compute the non-witness txid locally.

    No chain inclusion/confirmation claim follows from a transaction alone.
    """
    if type(selected) is not int or not 0 <= selected < MAX_IO:
        raise ValueError('funding output index out of bounds')
    if expected_script is not None and type(expected_script) is not bytes:
        raise ValueError('expected immutable funding script')
    reader = Reader(raw)
    version = reader.take(4)
    has_witness = reader.raw[reader.at:reader.at+2] == b'\x00\x01'
    if has_witness:
        reader.take(2)
    count = reader.number()
    if not 1 <= count <= MAX_IO:
        raise ValueError('invalid funding input count')
    start_inputs = reader.at
    seen = set()
    for _ in range(count):
        prevout = reader.take(36)
        if prevout in seen:
            raise ValueError('duplicate funding input')
        seen.add(prevout)
        reader.skip_blob(10000)
        reader.take(4)
    end_inputs = reader.at
    outputs = reader.number()
    if not 1 <= outputs <= MAX_IO or selected >= outputs:
        raise ValueError('funding output missing')
    start_outputs = reader.at
    total, result = 0, None
    for index in range(outputs):
        value = int.from_bytes(reader.take(8), 'little')
        if value > MAX_MONEY:
            raise ValueError('output amount exceeds money range')
        length = reader.skip_blob(10000)
        total += value
        if total > MAX_MONEY:
            raise ValueError('funding total exceeds money range')
        if index == selected:
            start = reader.at - length
            if expected_script is None:
                script = raw[start:reader.at]
            else:
                if memoryview(raw)[start:reader.at] != expected_script:
                    raise ValueError('funding script does not match owned vault')
                script = expected_script
            result = value, script
    end_outputs = reader.at
    if has_witness:
        present = False
        for _ in range(count):
            items = reader.number()
            if items > 1024:
                raise ValueError('funding witness count exceeds limit')
            present |= bool(items)
            for _ in range(items):
                reader.skip_blob()
        if not present:
            raise ValueError('superfluous funding witness serialization')
    locktime = reader.take(4)
    reader.end()
    # Hash the independently parsed non-witness regions without concatenating
    # another near-10 KiB Legacy funding transaction on the constrained heap.
    digest = sha256()
    for part in (version, compact(count), memoryview(raw)[start_inputs:end_inputs],
                 compact(outputs), memoryview(raw)[start_outputs:end_outputs], locktime):
        digest.update(part)
    return ngu.hash.sha256s(digest.digest()), result


def _scope(mapping, allowed, own_subtypes, forbidden):
    fields = {}
    for key, value in mapping.items():
        kind, data = key_type(key)
        if kind in allowed:
            if data:
                raise ValueError('standard singleton field has key data')
        elif kind in forbidden:
            raise ValueError('unsupported standard PSBT field')
        if kind == 252:
            prefix, subtype, extra = proprietary_parts(key)
            if prefix == PREFIX:
                if extra or subtype not in own_subtypes:
                    raise ValueError('unsupported PQSB field or scope')
                fields[subtype] = value
    return fields


def peek_version(raw, maximum=MAX_REQUEST_BYTES):
    """Bounded global version dispatch only; full validation remains mandatory.

    Skip values by offsets, never materializing the unsigned transaction or other
    large global values. Reject duplicate/non-singleton own version fields before
    selecting any secret root. This does not validate input/output maps.
    """
    if type(maximum) is not int or not 1 <= maximum <= MAX_BYTES or type(raw) is not bytes or len(raw) > maximum:
        raise ValueError('PQSB version peek exceeds byte limit')
    reader = Reader(raw)
    if reader.take(5) != MAGIC:
        raise ValueError('invalid PSBT magic')
    version = None
    records = 0
    while True:
        key = reader.blob(MAX_KEY)
        if not key:
            break
        records += 1
        if records > MAX_RECORDS:
            raise ValueError('too many global PSBT records')
        kind, _ = key_type(key)
        own = False
        if kind == 252:
            prefix, subtype, extra = proprietary_parts(key)
            if prefix == PREFIX and subtype == 1:
                if extra or version is not None:
                    raise ValueError('duplicate or nonsingleton protocol version')
                own = True
        length = reader.number()
        if length > len(raw) - reader.at:
            raise ValueError('truncated global PSBT value')
        if own:
            if length != 2:
                raise ValueError('invalid protocol version size')
            value = reader.take(2)
            if value not in (b'\x00\x01', b'\x00\x02'):
                raise ValueError('unsupported PQSB protocol version')
            version = int.from_bytes(value, 'big')
        else:
            reader.at += length
    if version is None:
        raise ValueError('missing PQSB protocol version')
    return version


def request_binding(psbt):
    global_map = dict(psbt.global_map)
    global_map.pop(proprietary(2), None)
    digest = sha256()
    version = global_map.get(proprietary(1))
    if version not in (b'\x00\x01', b'\x00\x02'):
        raise ValueError('unsupported PQSB protocol version')
    digest.update(b'COLDCARD-PQSB/REQUEST\0' + version)
    for part in PSBT(global_map, psbt.inputs, psbt.outputs).parts():
        digest.update(part)
    return digest.digest()


def recipient_kind(script):
    if len(script) == 25 and script[:3] == b'\x76\xa9\x14' and script[-2:] == b'\x88\xac':
        return 'p2pkh'
    if len(script) == 23 and script[:2] == b'\xa9\x14' and script[-1:] == b'\x87':
        return 'p2sh'
    if len(script) == 22 and script[:2] == b'\x00\x14':
        return 'p2wpkh'
    if len(script) == 34 and script[:2] == b'\x00\x20':
        return 'p2wsh'
    if len(script) == 34 and script[:2] == b'\x51\x20':
        return 'p2tr'
    raise ValueError('unsupported recipient script')


def _owned(state, wid, coords, root, change=False):
    import pqsb_derive as derive
    import pqsb_journal as journal
    _, _, _, _, role, index = derive._coordinates(coords)
    if change and role != 'change':
        raise ValueError('change coordinate must have change role')
    owner = None
    for account in state['accounts']:
        if journal.wallet_id(account) == wid:
            owner = account
            break
    if owner is None or owner['context'] != coords[:38] or derive.wallet_tag(root, coords) != owner['tag']:
        raise ValueError('wallet coordinate does not belong to active BIP39 context')
    record = None
    for vault in state['vaults']:
        if (vault['wallet_id'], vault['role'], vault['index']) == (wid, coords[38], index):
            record = vault
            break
    if record is None or record['state'] not in ((0,) if change else (0,2)):
        raise ValueError('vault missing or already authorized')
    return record


class Request:
    """Public validated request and review facts, not a signing capability."""
    def __init__(self, psbt, tx, wallet_id, coordinates, amount, fee, outputs, layout, change):
        self.psbt, self.tx = psbt, tx
        self.wallet_id, self.coordinates = wallet_id, coordinates
        self.amount, self.fee, self.outputs = amount, fee, outputs
        self.layout, self.change = layout, change
        self.binding = psbt.global_map[proprietary(2)]


def validate(raw, state, root, network, scratch=None, expected_version=None):
    """Independently reconstruct input/change before the Q displays approval.

    state comes only from the authenticated local journal; root belongs to the
    active BIP39 context. Neither parameter is accepted from transport metadata.
    """
    import pqsb_derive as derive
    from pqsb_script import build_from_root
    if type(raw) is not bytes or len(raw) > MAX_REQUEST_BYTES:
        raise ValueError('PQSB request exceeds device admission limit')
    if network not in derive.NETWORKS:
        raise ValueError('PQSB requires mainnet or regtest chain selection')
    psbt = PSBT.parse(raw)
    tx = parse_unsigned(psbt.global_map[b'\x00'])
    if tx['version'] != 2 or tx['locktime'] != LOCKTIME_MIN or tx['sequence'] != SEQUENCE_MIN:
        raise ValueError('unsupported initial transaction/search state')
    fields = _scope(psbt.global_map, (0,251), (1,2,3,4,5), (1,2,3,4,5,6))
    if set(fields) != {1,2,3,4,5} or fields[1] not in (b'\x00\x01', b'\x00\x02') or fields[3] != POLICY or fields[5] != b'\x00':
        raise ValueError('missing or invalid PQSB global metadata')
    protocol = fields[1]
    if expected_version is not None and (type(expected_version) is not int
            or expected_version not in (1,2) or int.from_bytes(protocol,'big') != expected_version):
        raise ValueError('protocol changed after version dispatch')
    wid, binding = fields[4], fields[2]
    if len(wid) != 32 or len(binding) != 32 or request_binding(psbt) != binding:
        raise ValueError('PQSB request binding mismatch')
    inp = psbt.inputs[0]
    fields = _scope(inp, (0,1,3,5), (1,), tuple(x for x in range(25) if x not in (0,1,3,5)))
    if set(fields) != {1} or inp.get(b'\x03') != b'\x01\x00\x00\x00' or b'\x00' not in inp:
        raise ValueError('missing PQSB input metadata or SIGHASH_ALL funding')
    coords = fields[1]
    if coords[:2] != protocol:
        raise ValueError('input coordinate version mismatch')
    values = derive._coordinates(coords)
    if values[0] != network:
        raise ValueError('wrong PQSB network')
    _owned(state, wid, coords, root)
    gc.collect()
    if scratch is None:
        scratch = bytearray(10000)
    layout = build_from_root(root, coords, scratch=scratch)
    txid, (amount, funding_script) = funding_output(inp[b'\x00'], int.from_bytes(tx['prevout'][32:], 'little'),
                                                  expected_script=layout.script_pubkey)
    if txid != tx['prevout'][:32] or not amount or funding_script != layout.script_pubkey:
        raise ValueError('funding transaction/outpoint does not match owned vault')
    # The authenticated comparison permits sharing the canonical public bytes.
    funding_script = layout.script_pubkey
    gc.collect()
    if values[1] == 'segwit-pins':
        witness_utxo = amount.to_bytes(8,'little') + compact(len(funding_script)) + funding_script
        if inp.get(b'\x01') != witness_utxo or inp.get(b'\x05') != layout.script:
            raise ValueError('witness UTXO or witnessScript mismatch')
    elif b'\x01' in inp or b'\x05' in inp:
        raise ValueError('Legacy uses complete bare-script funding, not witness/redeem metadata')
    outputs, total, recipient_count, change = [], 0, 0, None
    for position, ((value, script), mapping) in enumerate(zip(tx['outputs'], psbt.outputs)):
        if not value:
            raise ValueError('zero-value output unsupported')
        total += value
        fields = _scope(mapping, (), (1,), tuple(range(8)))
        if fields:
            if change is not None:
                raise ValueError('multiple change outputs')
            change_coords = fields[1]
            if change_coords[:2] != protocol:
                raise ValueError('change coordinate version mismatch')
            if change_coords == coords:
                raise ValueError('input vault cannot receive its own change')
            _owned(state, wid, change_coords, root, change=True)
            gc.collect()
            change_layout = build_from_root(root, change_coords, scratch=scratch,
                                           expected_script=script if values[1] == 'legacy' else None)
            if script != change_layout.script_pubkey:
                raise ValueError('fake PQSB change script')
            del change_layout
            change = change_coords
            kind = 'pqsb-change'
        else:
            if script == funding_script:
                raise ValueError('input vault funding script cannot be reused as recipient')
            kind = recipient_kind(script)
            recipient_count += 1
        outputs.append(dict(index=position, amount=value, script=script, kind=kind))
    if recipient_count != 1 or total > amount:
        raise ValueError('invalid recipient count or negative fee')
    return Request(psbt, tx, wid, coords, amount, amount-total, outputs, layout, change)


def finalized_psbt(request, final_tx, unlocking):
    """Wrap independently verified unlocking bytes without losing any request map.

    Caller MUST run the cryptographic final verifier before invoking this wire
    function. It verifies permitted transaction edits, not script execution.
    """
    original = parse_unsigned(request.psbt.global_map[b'\x00'])
    if request_binding(request.psbt) != request.binding or request.tx != original:
        raise ValueError('request changed after review')
    if set(final_tx) != set(original) or any(final_tx[k] != original[k] for k in ('version','prevout','outputs')):
        raise ValueError('final transaction changed approved fields')
    if (type(final_tx['locktime']) is not int or not LOCKTIME_MIN <= final_tx['locktime'] <= LOCKTIME_MAX
            or type(final_tx['sequence']) is not int or not SEQUENCE_MIN <= final_tx['sequence'] <= SEQUENCE_MAX):
        raise ValueError('final transaction outside search policy')
    if type(unlocking) is not bytes or not unlocking:
        raise ValueError('missing final unlocking bytes')
    # The independently parsed comparison transaction is no longer needed.
    # Its Legacy change script is large; release it before joining final bytes.
    del original
    maps = [dict(x) for x in request.psbt.inputs]
    global_map = dict(request.psbt.global_map)
    global_map[b'\x00'] = serialize_unsigned(final_tx)
    global_map[proprietary(5)] = b'\x01'
    final_key = b'\x08' if request.coordinates[3] == 0 else b'\x07'
    maps[0][final_key] = unlocking
    result = PSBT(global_map,maps,[dict(x) for x in request.psbt.outputs]).serialize()
    if len(result) > 64000:
        raise ValueError('final PSBT exceeds journal result admission')
    return result
