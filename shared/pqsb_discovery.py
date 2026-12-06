"""Journal-independent v2 PUBLIC discovery. Never allocates or authorizes signing.

Entry-point UX must separately freeze any existing local v2 allocation authority
before exposing unallocated ranges. This mathematical layer never reads a journal
and works on a replacement Q with only the active BIP39 seed/passphrase.
"""
import gc
import json
import pqsb_derive as derive
import pqsb_context as context
from stash import blank_object

FORMAT = 'coldcard-pqsb-discovery-request'
MAX_REQUEST_BYTES = 2048
MAX_COUNT = 64
FIELDS = ('format', 'version', 'network', 'construction', 'profile', 'account_index', 'role', 'start', 'count')


def _decimal(value, bits):
    if (type(value) is not str or not 1 <= len(value) <= 20
            or any(c not in '0123456789' for c in value)
            or (len(value) > 1 and value[0] == '0')):
        raise ValueError('canonical decimal discovery coordinate required')
    number = int(value)
    if number >= 1 << bits:
        raise ValueError('discovery coordinate out of range')
    return number


def validate_request(value):
    if type(value) is not dict or len(value) != len(FIELDS) or any(k not in value for k in FIELDS):
        raise ValueError('exact discovery request fields required')
    if value['format'] != FORMAT or type(value['version']) is not int or value['version'] != 2:
        raise ValueError('unsupported discovery request version')
    account = _decimal(value['account_index'], 32)
    start = _decimal(value['start'], 64)
    count = value['count']
    if type(count) is not int or not 1 <= count <= MAX_COUNT or start + count > 1 << 64:
        raise ValueError('discovery range requires 1..64 nonoverflowing indexes')
    derive.encode_coordinates(value['network'], value['construction'], value['profile'],
                              derive.enumerable_account(account), value['role'], start, version=2)
    return dict(value)


def _flat_json(raw):
    # MicroPython json.loads has no object_pairs_hook. Parse this flat schema
    # before constructing a dict, rejecting escaped duplicate keys as well.
    text = raw.decode('utf8') if isinstance(raw, bytes) else raw
    length, at, result = len(text), 0, {}
    def space(pos):
        while pos < length and text[pos] in ' \r\n\t': pos += 1
        return pos
    def string(pos):
        start = pos
        if pos >= length or text[pos] != '"': raise ValueError('JSON string required')
        pos += 1
        while pos < length:
            char = text[pos]
            if ord(char) < 32: raise ValueError('JSON string control character')
            if char == '"': return json.loads(text[start:pos+1]), pos+1
            if char == '\\':
                pos += 1
                if pos >= length or text[pos] not in '"\\/bfnrtu': raise ValueError('invalid JSON escape')
                if text[pos] == 'u':
                    if pos+4 >= length or any(c not in '0123456789abcdefABCDEF' for c in text[pos+1:pos+5]):
                        raise ValueError('invalid Unicode escape')
                    pos += 4
            pos += 1
        raise ValueError('unterminated JSON string')
    at = space(at)
    if at >= length or text[at] != '{': raise ValueError('discovery object required')
    at = space(at+1)
    if at < length and text[at] == '}': at += 1
    else:
        while True:
            key, at = string(at)
            if key in result: raise ValueError('duplicate discovery JSON key')
            at = space(at)
            if at >= length or text[at] != ':': raise ValueError('JSON colon required')
            at = space(at+1)
            if at < length and text[at] == '"': value, at = string(at)
            else:
                start = at
                while at < length and text[at] not in ',} \r\n\t': at += 1
                token = text[start:at]
                if not token or any(c not in '0123456789' for c in token) or len(token)>20 or (len(token)>1 and token[0]=='0'):
                    raise ValueError('integer discovery field required')
                value = int(token)
            result[key] = value
            if len(result)>len(FIELDS): raise ValueError('too many discovery fields')
            at = space(at)
            if at < length and text[at] == '}': at += 1; break
            if at >= length or text[at] != ',': raise ValueError('JSON comma required')
            at = space(at+1)
    if space(at) != length: raise ValueError('trailing discovery JSON')
    return result


def parse_request(raw):
    if type(raw) not in (bytes, str) or len(raw)>MAX_REQUEST_BYTES:
        raise ValueError('discovery request exceeds 2048 bytes')
    if type(raw) is str: raw=raw.encode('utf8')
    if len(raw)>MAX_REQUEST_BYTES: raise ValueError('discovery request exceeds 2048 bytes')
    return validate_request(_flat_json(raw))


def public_batches(request):
    """Yield only public dictionaries; all scalar/root buffers are closed first."""
    request = validate_request(request)
    account = derive.enumerable_account(_decimal(request['account_index'], 32))
    start = _decimal(request['start'], 64)
    expected_generation = context.generation()
    for index in range(start, start+request['count']):
        if context.generation() != expected_generation:
            raise ValueError('active wallet changed during discovery')
        gc.collect()
        root = material = None
        try:
            root = context.root_for_active(version=2)
            coords = derive.encode_coordinates(request['network'], request['construction'], request['profile'],
                                               account, request['role'], index, version=2)
            material = derive.derive(root, coords)
            batch = material.public_batch()
        finally:
            if material is not None: material.close()
            blank_object(root)
        del root, material
        if context.generation() != expected_generation:
            raise ValueError('active wallet changed during discovery')
        yield batch
        del batch


def public_lines(request):
    """NDJSON stream, one vault per line. Never accumulate an entire sweep."""
    for batch in public_batches(request):
        line = json.dumps(batch).encode('utf8') + b'\n'
        if len(line)>2*1024*1024+1: raise ValueError('public discovery batch exceeds limit')
        yield line


SWEEP_TOTAL = 3328
SWEEP_FORMAT = 'coldcard-pqsb-discovery-checkpoint'


def sweep_request(network, cursor):
    """One on-demand interval in the fixed account/profile/role/index sweep."""
    if network not in derive.NETWORKS or type(cursor) is not int or not 0 <= cursor < SWEEP_TOTAL:
        raise ValueError('invalid public sweep cursor/network')
    interval, index = divmod(cursor,16)
    group, role = divmod(interval,2)
    account, profile_index = divmod(group,13)
    profiles = sorted(derive.SEGWIT) + sorted(derive.LEGACY)
    construction = 'segwit-pins' if profile_index < len(derive.SEGWIT) else 'legacy'
    return validate_request(dict(format=FORMAT,version=2,network=network,construction=construction,
        profile=profiles[profile_index],account_index=str(account),role=derive.ROLES[role],
        start=str(index),count=16-index))


def sweep_checkpoint(network, cursor):
    if network not in derive.NETWORKS or type(cursor) is not int or not 0 <= cursor <= SWEEP_TOTAL:
        raise ValueError('invalid public sweep checkpoint')
    return json.dumps(dict(format=SWEEP_FORMAT,version=2,network=network,next=str(cursor))).encode()


def parse_checkpoint(raw, network):
    if type(raw) is not bytes or not 2 <= len(raw) <= 512:
        raise ValueError('bounded public checkpoint required')
    value = _flat_json(raw)
    if (set(value) != {'format','version','network','next'} or value['format'] != SWEEP_FORMAT
            or type(value['version']) is not int or value['version'] != 2 or value['network'] != network):
        raise ValueError('checkpoint schema/network mismatch')
    cursor = _decimal(value['next'],32)
    sweep_checkpoint(network,cursor)
    return cursor
