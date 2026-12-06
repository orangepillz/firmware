# Independently authored COLDCARD PQSB derivation v1/v2.
"""Sensitive derivation only; no signing authority or seed-export interface.

Callers own/wipe the binary seed and root. Material.close() wipes owned buffers.
Python bigint arithmetic cannot be explicitly zeroized: cleanup is best effort,
not a complete heap-erasure guarantee. This
module must only run inside the device's validated active-seed context.
"""
import ngu
import gc
from stash import blank_object
from ubinascii import hexlify
try:
    from _pqsb_engine import sha1_opening as _native_sha1_opening
except ImportError:
    _native_sha1_opening = None

ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
SHORT_R = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63
MAX_ATTEMPTS = 65536
NETWORKS = ('main', 'regtest')
CONSTRUCTIONS = ('segwit-pins', 'legacy')
ROLES = ('receive', 'change')
SEGWIT = {
    64: ((58,) + (59,) * 8, 79, 4), 72: ((57,) + (59,) * 8, 79, 4),
    80: ((56,) + (59,) * 8, 79, 4), 87: ((55,) + (59,) * 7, 88, 6),
    88: ((55,) + (59,) * 8, 79, 4), 95: ((55, 58) + (59,) * 6, 88, 6),
}
LEGACY = {
    92: ((57, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    100: ((56, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    108: ((56, 56, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    116: ((56, 56, 56, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    124: ((56, 56, 56, 56), (4, 4, 4), 206, (30, 37, 40, 43)),
    132: ((55, 56, 56, 56), (4, 4, 4), 222, (48, 26, 26, 27)),
    140: ((56, 56, 55, 55), (3, 4, 5), 230, (28, 29, 30, 28)),
}


def _uint(value, width):
    if type(value) is not int or not 0 <= value < (1 << (8 * width)):
        raise ValueError('coordinate integer out of range')
    return value.to_bytes(width, 'big')


def _buffer(value, size):
    if not isinstance(value, (bytes, bytearray)) or len(value) != size:
        raise ValueError('invalid buffer size')


def _version(version):
    if type(version) is not int or version not in (1, 2):
        raise ValueError('unsupported derivation version')
    return version


def enumerable_account(index):
    return bytes(28) + _uint(index, 4)


def encode_coordinates(network, construction, profile, account, role, index, version=1):
    _buffer(account, 32)
    _version(version)
    if version == 2 and account[:28] != bytes(28):
        raise ValueError('noncanonical v2 account index')
    if network not in NETWORKS or construction not in CONSTRUCTIONS or role not in ROLES:
        raise ValueError('unsupported coordinate')
    profiles = SEGWIT if construction == 'segwit-pins' else LEGACY
    if type(profile) is not int or profile not in profiles:
        raise ValueError('unsupported profile')
    return (_uint(version, 2) + bytes((NETWORKS.index(network), CONSTRUCTIONS.index(construction)))
            + _uint(profile, 2) + bytes(account) + bytes((ROLES.index(role),)) + _uint(index, 8))


def _coordinates(raw):
    _buffer(raw, 47)
    version = int.from_bytes(raw[:2], 'big')
    _version(version)
    if raw[2] > 1 or raw[3] > 1 or raw[38] > 1:
        raise ValueError('unsupported coordinates')
    values = (NETWORKS[raw[2]], CONSTRUCTIONS[raw[3]], int.from_bytes(raw[4:6], 'big'),
              bytes(raw[6:38]), ROLES[raw[38]], int.from_bytes(raw[39:], 'big'))
    encode_coordinates(*values, version=version)
    return values


def _mutable(value):
    try:
        return bytearray(value)
    finally:
        blank_object(value)


def _hmac(key, message):
    return _mutable(ngu.hmac.hmac_sha512(key, message))


def root_from_binary_seed(seed64, version=1):
    _buffer(seed64, 64)
    return _hmac(seed64, b'COLDCARD-PQSB/ROOT\x00' + _uint(_version(version), 2))


def account_id(uid12, epoch):
    _buffer(uid12, 12)
    return ngu.hash.sha256s(b'COLDCARD-PQSB/ACCOUNT\x00\x00\x01' + bytes(uid12) + _uint(epoch, 4))


def wallet_tag(root, coords47):
    _buffer(root, 64)
    _coordinates(coords47)
    digest = _hmac(root, b'COLDCARD-PQSB/WALLET-TAG\x00' + bytes(coords47[:38]))
    try:
        return bytes(memoryview(digest)[:32])
    finally:
        blank_object(digest)


class _Stream:
    def __init__(self, root, coords, purpose, vector=0, item=0):
        self.root = root
        self.prefix = (b'COLDCARD-PQSB/STREAM\x00' + coords + bytes((len(purpose),))
                       + purpose + _uint(vector, 4) + _uint(item, 4))
        self.block = bytearray(64)
        self.position = 64
        self.counter = 0

    def close(self):
        blank_object(self.block)
        self.root = None

    def read(self, length):
        if type(length) is not int or not 0 <= length <= 64:
            raise ValueError('invalid stream read')
        result = bytearray(length)
        try:
            for i in range(length):
                if self.position == 64:
                    blank_object(self.block)
                    self.block = _hmac(self.root, self.prefix + _uint(self.counter, 8))
                    self.counter += 1
                    self.position = 0
                result[i] = self.block[self.position]
                self.block[self.position] = 0
                self.position += 1
            return result
        except BaseException:
            blank_object(result)
            raise

    def uniform(self, upper):
        if type(upper) is not int or not 1 <= upper <= (1 << 256):
            raise ValueError('invalid sample bound')
        bits, n = 0, upper - 1
        while n:
            bits += 1
            n >>= 1
        if not bits:
            return 0
        for _ in range(MAX_ATTEMPTS):
            candidate = self.read((bits + 7) // 8)
            try:
                value = int.from_bytes(candidate, 'big') & ((1 << bits) - 1)
            finally:
                blank_object(candidate)
            if value < upper:
                return value
        raise RuntimeError('sampling exhausted')


def _signature(scalar):
    # Scalars occupy the reviewed positive low-s interval; DER still handles padding.
    def integer(value):
        width = 1
        while value >= 1 << (8 * width):
            width += 1
        raw = _mutable(value.to_bytes(width, 'big'))
        result = bytearray((2, width + int(bool(raw[0] & 128))))
        try:
            if raw[0] & 128:
                result.append(0)
            result.extend(raw)
            return result
        finally:
            blank_object(raw)
    r, s = integer(SHORT_R), integer(scalar)
    try:
        result = bytearray((0x30, len(r) + len(s)))
        result.extend(r)
        result.extend(s)
        result.append(1)
        return result
    finally:
        blank_object(r)
        blank_object(s)


def _strict_der(raw):
    if not 9 <= len(raw) <= 73 or raw[0] != 48 or raw[1] != len(raw) - 3:
        return False
    if raw[2] != 2 or not raw[3]:
        return False
    boundary = 4 + raw[3]
    if boundary + 2 >= len(raw) or raw[boundary] != 2:
        return False
    start = boundary + 2
    end = start + raw[boundary + 1]
    if end != len(raw) - 1 or start == end:
        return False
    for first, last in ((4, boundary), (start, end)):
        if raw[first] & 128 or (last-first > 1 and raw[first] == 0 and not raw[first+1] & 128):
            return False
    return True


def _sha1_opening(data):
    if len(data) > 73:
        raise ValueError('opening too large')
    if _native_sha1_opening is not None:
        return _native_sha1_opening(data)
    return _sha1_opening_python(data)


def _sha1_opening_python(data):
    # Original bounded fallback for older simulators and independent host tests.
    # Only DER openings of <=73 bytes are accepted; at most two compression blocks.
    if len(data) > 73:
        raise ValueError('opening too large')
    padded = bytearray(data)
    padded.append(128)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded.extend((len(data) * 8).to_bytes(8, 'big'))
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    w = [0] * 80
    def rotate(v, n):
        return ((v << n) | (v >> (32-n))) & 0xffffffff
    try:
        for offset in range(0, len(padded), 64):
            for i in range(16):
                j = offset + i * 4
                w[i] = int.from_bytes(memoryview(padded)[j:j+4], 'big')
            for i in range(16, 80):
                w[i] = rotate(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)
            a, b, c, d, e = h
            for i in range(80):
                if i < 20:
                    f, k = (b & c) | ((~b) & d), 0x5a827999
                elif i < 40:
                    f, k = b ^ c ^ d, 0x6ed9eba1
                elif i < 60:
                    f, k = (b & c) | (b & d) | (c & d), 0x8f1bbcdc
                else:
                    f, k = b ^ c ^ d, 0xca62c1d6
                a, b, c, d, e = (rotate(a, 5) + f + e + k + w[i]) & 0xffffffff, a, rotate(b, 30), c, d
            for i, v in enumerate((a, b, c, d, e)):
                h[i] = (h[i] + v) & 0xffffffff
        return b''.join(v.to_bytes(4, 'big') for v in h)
    finally:
        blank_object(padded)
        for i in range(80):
            w[i] = 0
        for i in range(5):
            h[i] = 0


def _commit_scalar(value, legacy):
    opening = _signature(value)
    try:
        return _sha1_opening(opening) if legacy else ngu.hash.hash160(opening)
    finally:
        blank_object(opening)


def _commit_aux(value):
    hashed = _mutable(ngu.hash.sha256s(value))
    try:
        return ngu.hash.hash160(hashed)
    finally:
        blank_object(hashed)


class Material:
    def __init__(self, coords, tag):
        self.coordinates, self.tag = coords, tag
        self.scalars, self.auxiliary, self.commitments, self.aux_commitments = [], [], [], []
        self.cosigner = None
        self.closed = False

    def close(self):
        for vector in self.scalars:
            for scalar in vector:
                blank_object(scalar)
        for value in self.auxiliary:
            blank_object(value)
        blank_object(self.cosigner)
        self.closed = True

    def public_key(self):
        if self.closed:
            raise ValueError('material closed')
        # Wipeable native scalar-to-point container, not BIP32 derivation.
        node = ngu.hdnode.HDNode()
        try:
            node.from_chaincode_privkey(bytes(32), self.cosigner)
            return node.pubkey()
        finally:
            node.blank()

    def has_commitment(self, candidate):
        # Reuse the accepted public rows. A hash set rehash retains two tables
        # at once and fragments the constrained heap during Legacy admission.
        # At most 356 accepted commitments: bounded comparisons, no extra pool.
        for row in self.commitments:
            if candidate in row:
                return True
        return candidate in self.aux_commitments

    def public_vault(self):
        public_key = self.public_key()
        values = _coordinates(self.coordinates)
        hx = lambda v: hexlify(v).decode()
        return dict(role=values[4], index=str(values[5]), cosigner=hx(public_key),
                    scalar_commitments=[[hx(v) for v in row] for row in self.commitments],
                    auxiliary_commitments=[hx(v) for v in self.aux_commitments])

    def public_batch(self, purpose=None):
        network, construction, profile, account, role, index = _coordinates(self.coordinates)
        identity = ngu.hash.sha256s(b'COLDCARD-PQSB/WALLET\x00' + self.coordinates[:38] + self.tag)
        version = int.from_bytes(self.coordinates[:2], 'big')
        result = dict(format='coldcard-pqsb-public', version=version, derivation_version=version,
                    network=network, construction=construction, profile=profile,
                    account=hexlify(account).decode(), wallet_tag=hexlify(self.tag).decode(),
                    wallet_id=hexlify(identity).decode(), vaults=[self.public_vault()])
        if version == 2:
            if purpose is None: purpose = 'discovery'
            if purpose not in ('discovery','allocated'): raise ValueError('invalid public purpose')
            result['purpose'] = purpose
        elif purpose is not None:
            raise ValueError('v1 has no purpose field')
        return result


def derive(root, coords47):
    _buffer(root, 64)
    _buffer(coords47, 47)
    context = bytes(coords47)
    _, construction, profile, _, _, _ = _coordinates(context)
    legacy = construction == 'legacy'
    if legacy:
        lengths, selections, auxiliary_count, sizes = LEGACY[profile]
    else:
        lengths, size, pins = SEGWIT[profile]
        sizes, auxiliary_count = (size,), 0
    limit = (1 << (8 * (max(lengths)-28)-1)) - 1
    lower, upper = limit+1, (ORDER-1)//2-limit
    material = Material(context, wallet_tag(root, context))
    try:
        for vector, size in enumerate(sizes):
            width = (upper-lower+1)//size
            spread = width-2*limit-1
            if spread < (1 << 200):
                raise ValueError('insufficient scalar cell entropy')
            cells = list(range(size))
            stream = _Stream(root, context, b'scalar-cell-shuffle', vector)
            try:
                for position in range(size-1, 0, -1):
                    other = stream.uniform(position+1)
                    cells[position], cells[other] = cells[other], cells[position]
            finally:
                stream.close()
            row, commitments = [], []
            material.scalars.append(row)
            material.commitments.append(commitments)
            for position, cell in enumerate(cells):
                # Keep long-lived scalar/commitment buffers densely allocated.
                # Otherwise transient bigint/HMAC work can scatter a few KiB of
                # retained material across the entire noncompacting Q heap.
                if position % 4 == 0:
                    gc.collect()
                stream = _Stream(root, context, b'scalar-offset', vector, position)
                try:
                    for _ in range(MAX_ATTEMPTS):
                        value = lower+cell*width+stream.uniform(spread)
                        commitment = _commit_scalar(value, legacy)
                        if not material.has_commitment(commitment) and (not legacy or not _strict_der(commitment)):
                            row.append(_mutable(value.to_bytes(32, 'big')))
                            commitments.append(commitment)
                            break
                    else:
                        raise RuntimeError('scalar commitment rejection exhausted')
                finally:
                    stream.close()
        for position in range(auxiliary_count):
            if position % 16 == 0:
                gc.collect()
            stream = _Stream(root, context, b'legacy-auxiliary', item=position)
            try:
                for _ in range(MAX_ATTEMPTS):
                    value = stream.read(32)
                    try:
                        commitment = _commit_aux(value)
                        accepted = not material.has_commitment(commitment) and not _strict_der(commitment)
                        if accepted:
                            material.auxiliary.append(value)
                            material.aux_commitments.append(commitment)
                            value = None
                            break
                    finally:
                        blank_object(value)
                else:
                    raise RuntimeError('auxiliary rejection exhausted')
            finally:
                stream.close()
        stream = _Stream(root, context, b'cosigner')
        try:
            material.cosigner = _mutable((1+stream.uniform(ORDER-1)).to_bytes(32, 'big'))
        finally:
            stream.close()
        return material
    except BaseException:
        material.close()
        raise
