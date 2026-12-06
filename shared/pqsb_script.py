"""Independently authored bounded PQSB scripts and symbolic stack layouts.

Only protocol-v1 published profiles are accepted. Stack labels model positions,
not secret values. Script construction does not grant funding/signing authority.
"""
import gc
import ngu
import pqsb_derive as derivation

# Bitcoin opcode values used by the two constructions.
DROP2, DUP2, DROP, DUP, OVER, PICK, ROLL, DEPTH = 0x6d, 0x6e, 0x75, 0x76, 0x78, 0x79, 0x7a, 0x74
SIZE, EQVERIFY, ADD, MIN = 0x82, 0x88, 0x93, 0xa3
RIPEMD, SHA1, SHA256, HASH160 = 0xa6, 0xa7, 0xa8, 0xa9
SEP, CHECK, VERIFY, MULTIVERIFY = 0xab, 0xac, 0xad, 0xaf
# Mathematically enumerated x in [1,127] for which x^3+7 is a square mod secp256k1 p.
DUMMY_X = (1,2,3,4,6,8,12,13,14,16,20,22,25,27,32,33,38,39,43,44,45,47,48,52,56,57,59,61,63,64,66,69,73,74,76,77,81,82,83,85,88,89,90,91,95,97,102,104,106,107,110,111,112,115,118,119,123,126)


def encode_num(value):
    if type(value) is not int or not -(1 << 31) < value < (1 << 31):
        raise ValueError('script number out of bounds')
    magnitude = abs(value)
    out = bytearray()
    while magnitude:
        out.append(magnitude & 255)
        magnitude >>= 8
    if out:
        if out[-1] & 128:
            out.append(128 if value < 0 else 0)
        elif value < 0:
            out[-1] |= 128
    return bytes(out)


def push(raw):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 10000:
        raise ValueError('invalid script push')
    n = len(raw)
    if n < 76:
        return bytes((n,)) + raw
    if n <= 255:
        return b'\x4c' + bytes((n,)) + raw
    return b'\x4d' + n.to_bytes(2, 'little') + raw


def number(value):
    if type(value) is not int:
        raise ValueError('invalid script integer')
    if value == -1:
        return b'\x4f'
    if 0 <= value <= 16:
        return bytes((0 if value == 0 else 0x50+value,))
    return push(encode_num(value))


def instructions(script):
    """Yield (start,end,opcode,payload-or-None); reject malformed pushes."""
    if not isinstance(script, (bytes, bytearray)) or len(script) > 10000:
        raise ValueError('script bounds')
    position = 0
    while position < len(script):
        start = position
        opcode = script[position]; position += 1
        size = None
        if opcode <= 75:
            size = opcode
        elif opcode in (76, 77, 78):
            width = (1, 2, 4)[opcode-76]
            if position+width > len(script):
                raise ValueError('truncated push length')
            size = int.from_bytes(script[position:position+width], 'little'); position += width
        if size is not None:
            if position+size > len(script):
                raise ValueError('truncated push')
            payload = script[position:position+size]; position += size
        else:
            payload = None
        yield start, position, opcode, payload


def legacy_code(script, start=0, signatures=()):
    """Opcode-boundary FindAndDelete of full signature pushes, then separators.

    Unlike byte replacement, pushed data containing 0xab or a signature-looking
    subsequence stays unchanged. Each specified signature is deleted at every
    opcode boundary at which its canonical push occurs.
    """
    boundaries = {0}
    for _, end, _, _ in instructions(script):
        boundaries.add(end)
    if type(start) is not int or start not in boundaries:
        raise ValueError('scriptCode offset is not an opcode boundary')
    needles = {push(s) for s in signatures}
    out = bytearray()
    for begin, end, opcode, _ in instructions(script[start:]):
        chunk = script[start+begin:start+end]
        if opcode != SEP and chunk not in needles:
            out.extend(chunk)
    return bytes(out)


def dummy_signature(index):
    if type(index) is not int or not 0 <= index < 230:
        raise ValueError('dummy signature index')
    return bytes((48, 6, 2, 1, DUMMY_X[index % 58], 2, 1, index // 58 + 1, 1))


class _LabelSlots:
    """Fixed public symbolic slots, avoiding a contiguous multi-KiB allocation."""
    def __init__(self, capacity):
        from array import array
        if type(capacity) is not int or not 1 <= capacity <= 700:
            raise ValueError('symbolic slot capacity')
        self.capacity = capacity
        self.chunks = [array('I', bytes(min(64, capacity-offset)*4))
                       for offset in range(0, capacity, 64)]

    def __len__(self):
        return self.capacity

    def __getitem__(self, index):
        if not 0 <= index < self.capacity:
            raise IndexError('symbolic slot index')
        return self.chunks[index >> 6][index & 63]

    def __setitem__(self, index, value):
        if not 0 <= index < self.capacity:
            raise IndexError('symbolic slot index')
        # Encoded symbolic identities fit in 25 bits; zero is valid only inside
        # the live count. Discarded slots are zeroed and are never iterated.
        self.chunks[index >> 6][index & 63] = 0 if value is None else value


class _Labels:
    # Store symbolic identities as immediate integers, avoiding hundreds of
    # retained tuple allocations for Legacy. These are positions, not secrets.
    KINDS = ('cosign', 'tag', 'short', 'a', 'sigma', 'b', 'selector', 'pool',
             'selector-copy', 'opening-copy', 'scalar-index', 'dummy-key',
             'opening', 'aux-index', 'short-copy', 'b-copy', 'sigma-copy',
             'commit', 'floor', 'dummy', 'aux-commit', 'null-dummy',
             'multi-sigma', 'aux-copy', 'selected-dummy', 'multi-short',
             'm', 'multi-a', 'multi-b', 'n')

    @classmethod
    def encode(cls, label):
        if not 1 <= len(label) <= 3:
            raise ValueError('symbolic label shape')
        result = cls.KINDS.index(label[0]) << 20
        for position in range(1, len(label)):
            value = label[position]
            if type(value) is not int or not 0 <= value < 1023:
                raise ValueError('symbolic label index')
            result |= (value+1) << (10 if position == 1 else 0)
        return result

    @classmethod
    def decode(cls, value):
        result = (cls.KINDS[value >> 20],)
        component, entry = (value >> 10) & 1023, value & 1023
        if component: result += (component-1,)
        if entry: result += (entry-1,)
        return result

    def __init__(self, initial, capacity):
        self.items = _LabelSlots(capacity)
        self.count = 0
        for label in initial:
            self.append(label)

    def __len__(self):
        return self.count

    def __iter__(self):
        for i in range(self.count):
            yield self.decode(self.items[i])

    def index(self, label):
        encoded = self.encode(label)
        for i in range(self.count):
            if self.items[i] == encoded:
                return i
        raise ValueError('missing symbolic stack item')

    def first(self, kind, component):
        prefix = self.encode((kind, component))
        for i in range(self.count):
            if self.items[i] & ~1023 == prefix:
                return i
        raise ValueError('missing symbolic stack component')

    def append(self, label):
        if self.count == len(self.items):
            raise ValueError('symbolic stack bound exceeded')
        self.items[self.count] = self.encode(label)
        self.count += 1

    def pop(self):
        if not self.count:
            raise ValueError('symbolic stack underflow')
        self.count -= 1
        value = self.items[self.count]
        self.items[self.count] = None
        return self.decode(value)

    def remove(self, label):
        at = self.index(label)
        for i in range(at, self.count-1):
            self.items[i] = self.items[i+1]
        self.pop()

    def discard(self, count):
        if count > self.count:
            raise ValueError('symbolic stack underflow')
        for _ in range(count):
            self.pop()

    def clear(self):
        self.discard(self.count)
        self.items = []


class _Builder:
    def __init__(self, stack, capacity=10000, scratch=None, expected=None):
        # Reserve once before allocating symbolic labels: repeated bytearray
        # growth interleaved with labels fragments the constrained Q heap.
        gc.collect()
        if scratch is not None and (type(scratch) is not bytearray or len(scratch) < capacity):
            raise ValueError('script scratch capacity')
        self.code = bytearray(capacity) if scratch is None else scratch
        self.expected = expected
        self.position = 0
        self.stack = _Labels(stack, 700 if capacity == 10000 else 160)

    def append(self, raw):
        end = self.position + len(raw)
        if end > len(self.code):
            raise ValueError('script exceeds bounded builder')
        self.code[self.position:end] = raw
        self.position = end

    def finish(self):
        self.stack.clear()
        gc.collect()
        view = memoryview(self.code)[:self.position]
        if self.expected is not None:
            if view != self.expected:
                raise ValueError('derived script differs from expected script')
            return self.expected
        return bytes(view)

    def op(self, *values):
        self.append(bytes(values))

    def depth(self, label):
        return len(self.stack)-1-self.stack.index(label)

    def integer(self, value, label=None):
        self.append(number(value))
        if label is not None:
            self.stack.append(label)

    def constant(self, value, label=None):
        self.append(push(value))
        if label is not None:
            self.stack.append(label)

    def move(self, label):
        self.integer(self.depth(label)); self.op(ROLL)
        self.stack.remove(label); self.stack.append(label)

    def copy(self, label, duplicate):
        self.integer(self.depth(label)); self.op(PICK)
        self.stack.append(duplicate)

    def discard(self, count):
        self.stack.discard(count)

    def dynamic_roll(self, label, renamed=None):
        self.op(ROLL)
        self.stack.pop()  # dynamic selector
        self.stack.remove(label)
        self.stack.append(label if renamed is None else renamed)


class Layout:
    pass


class _PublicMaterial:
    """Public projection for script reconstruction after secret buffers are wiped."""
    closed = False

    def __init__(self, material):
        self.coordinates = material.coordinates
        self.commitments = material.commitments
        self.aux_commitments = material.aux_commitments
        self.key = material.public_key()

    def public_key(self):
        return self.key


def build_from_root(root, coordinates, scratch=None, expected_script=None):
    # Admission needs public commitments, not live opening/scalar buffers while
    # constructing the large Legacy symbolic stack. Own and wipe the temporary
    # material before building; signing derives its own material after approval.
    material = derivation.derive(root, coordinates)
    try:
        public = _PublicMaterial(material)
    finally:
        material.close()
    del material
    gc.collect()
    return build(public, scratch=scratch, expected_script=expected_script)


def _segwit(commitments, pub, lengths, pins, scratch=None, expected=None):
    gates, size = len(lengths), len(commitments)
    labels = [('cosign',)]
    for gate in range(gates-1, -1, -1):
        if gate < pins:
            labels.append(('tag', gate))
        labels.extend((kind, gate) for kind in ('short', 'a', 'sigma', 'b', 'selector'))
    builder = _Builder(labels, 2176, scratch, expected)
    for entry in range(size-1, -1, -1):
        builder.constant(commitments[entry], ('pool', entry))
    pool = list(range(size))
    for gate in range(gates):
        selector = ('selector', gate)
        if gate < pins:
            builder.copy(selector, ('selector-copy', gate))
        else:
            builder.move(selector)
        entry = pool.pop(0)
        builder.dynamic_roll(('pool', entry))
        builder.copy(('sigma', gate), ('opening-copy', gate))
        builder.op(HASH160, EQVERIFY); builder.discard(2)
        if gate < pins:
            builder.move(selector)
            if gate:
                builder.integer(gate); builder.op(ADD)
            neighbor = pool.pop(gate)
            builder.dynamic_roll(('pool', neighbor))
            builder.move(('tag', gate))
            builder.op(RIPEMD, EQVERIFY); builder.discard(2)
    builder.op(*([DROP2] * (len(pool)//2) + [DROP] * (len(pool)%2)))
    starts = [0]
    for length in lengths:
        builder.op(OVER); builder.integer(3); builder.op(PICK, VERIFY)
        builder.integer(3); builder.op(PICK, SIZE); builder.integer(length)
        builder.op(EQVERIFY, OVER, VERIFY, SEP)
        starts.append(builder.position)
        builder.op(VERIFY, VERIFY)
    builder.constant(pub); builder.op(CHECK)
    return builder.finish(), starts


def legacy_labels(subset_sizes):
    labels = []
    for component in (3, 2, 1):
        count = subset_sizes[component-1]
        labels.extend((kind, component) for kind in ('scalar-index', 'sigma', 'short', 'a', 'b'))
        for kind in ('dummy-key', 'opening', 'aux-index'):
            labels.extend((kind, component, j) for j in range(count))
    labels.extend((kind, 0) for kind in ('scalar-index', 'sigma', 'b', 'short', 'a'))
    labels.append(('cosign',))
    return labels


def _legacy(rows, auxiliary, pub, lengths, subset_sizes, picks=None, subsets=None, scratch=None, expected=None):
    # Selected commitments affect symbolic identities and witness selectors, but
    # not the generated opcodes/depth constants. Defaults choose disjoint entries.
    if picks is None:
        picks = [0]*4
    if subsets is None:
        subsets, start = [], 0
        for count in subset_sizes:
            subsets.append(list(range(start, start+count))); start += count
    if len(picks) != 4 or any(type(p) is not int or not 0 <= p < len(rows[i]) for i, p in enumerate(picks)):
        raise ValueError('invalid scalar picks')
    if len(subsets) != 3 or any(len(s) != subset_sizes[i] for i, s in enumerate(subsets)):
        raise ValueError('invalid auxiliary subset size')
    flat = [entry for subset in subsets for entry in subset]
    if len(set(flat)) != len(flat) or any(type(e) is not int or not 0 <= e < len(auxiliary) for e in flat):
        raise ValueError('auxiliary subsets overlap or exceed bounds')
    labels = legacy_labels(subset_sizes)
    b = _Builder(labels, scratch=scratch, expected=expected)
    selectors, dummy_offsets = {}, [0]*len(auxiliary)
    b.op(DEPTH); b.integer(len(labels)); b.op(EQVERIFY)
    b.constant(pub); b.op(VERIFY); b.discard(1)
    b.copy(('sigma', 0), ('sigma-copy', 0))
    b.op(OVER, VERIFY); b.discard(1)  # OVER's temporary a copy is immediately consumed
    b.op(OVER, SIZE); b.integer(lengths[0]); b.op(EQVERIFY)
    b.stack.append(('short-copy', 0))
    b.copy(('b', 0), ('b-copy', 0)); b.op(VERIFY); b.discard(2)
    b.op(SEP); middle = b.position
    b.op(VERIFY, DUP2, VERIFY); b.discard(2)

    def scalar(component):
        b.move(('scalar-index', component))
        deepest = b.stack.first('commit', component)
        b.integer(len(b.stack)-2-deepest); b.op(MIN)
        chosen = ('commit', component, picks[component])
        selectors[('scalar-index', component)] = b.depth(chosen)-1
        b.dynamic_roll(chosen)
        b.copy(('sigma', component), ('sigma-copy', component))
        b.op(SHA1, EQVERIFY); b.discard(2)

    for entry in range(len(rows[0])-1, -1, -1):
        b.constant(rows[0][entry], ('commit', 0, entry))
    scalar(0)
    for component in (3, 2, 1):
        for entry in range(len(rows[component])-1, -1, -1):
            b.constant(rows[component][entry], ('commit', component, entry))
    b.constant(b'\x42', ('floor',))
    for entry in range(len(auxiliary)-1, -1, -1):
        dummy_offsets[entry] = b.position
        b.constant(dummy_signature(entry), ('dummy', entry))
        b.constant(auxiliary[entry], ('aux-commit', entry))
    for component in (1, 2, 3):
        count = subset_sizes[component-1]
        scalar(component)
        b.integer(0, ('null-dummy', component))
        b.copy(('sigma', component), ('multi-sigma', component))
        for position, entry in enumerate(subsets[component-1]):
            label = ('aux-index', component, position)
            b.move(label)
            selectors[label] = b.depth(('aux-commit', entry))
            b.op(DUP, PICK); b.stack.append(('aux-copy', component, position))
            b.move(('opening', component, position))
            b.op(*((SHA256, HASH160) if component == 1 else (HASH160,) if component == 2 else (RIPEMD,)))
            b.op(EQVERIFY); b.discard(2)
            b.dynamic_roll(('dummy', entry), ('selected-dummy', component, position))
        b.copy(('short', component), ('multi-short', component))
        b.op(SIZE); b.integer(lengths[component]); b.op(EQVERIFY)
        b.integer(count+2, ('m', component))
        b.copy(('a', component), ('multi-a', component))
        for position in range(count):
            b.move(('dummy-key', component, position))
        b.copy(('b', component), ('multi-b', component))
        b.integer(count+2, ('n', component)); b.op(MULTIVERIFY)
        b.discard(2*count+7)
    pairs = [(0, middle)]
    for component in (1, 2, 3):
        b.op(SEP); pairs.append((middle, b.position))
        for kind in ('short', 'a', 'sigma', 'b'):
            b.move((kind, component))
        b.op(VERIFY, CHECK if component == 3 else VERIFY); b.discard(4)
    return b.finish(), pairs, selectors, dummy_offsets, labels


def build(material, scratch=None, expected_script=None):
    if expected_script is not None and type(expected_script) is not bytes:
        raise ValueError('expected script must be immutable bytes')
    if material.closed:
        raise ValueError('closed derivation material')
    _, construction, profile, _, _, _ = derivation._coordinates(material.coordinates)
    # Reject malformed dimensions before the bounded quadratic public check.
    if construction == 'segwit-pins':
        expected_sizes, expected_aux = (derivation.SEGWIT[profile][1],), 0
    else:
        expected_sizes, expected_aux = derivation.LEGACY[profile][3], derivation.LEGACY[profile][2]
    if (len(material.commitments) != len(expected_sizes)
            or len(material.aux_commitments) != expected_aux
            or any(len(row) != size for row, size in zip(material.commitments, expected_sizes))):
        raise ValueError('commitment shape')
    # At most 356 public entries for the current profiles: 63,190 comparisons.
    # Avoid a contiguous multi-KiB flattened reference list while Legacy change
    # validation retains both PSBT scripts and the reserved search arena.
    rows = tuple(material.commitments) + (material.aux_commitments,)
    for row_number, row in enumerate(rows):
        for column, value in enumerate(row):
            if type(value) is not bytes or len(value) != 20:
                raise ValueError('commitments must be twenty public bytes')
            if construction == 'legacy' and derivation._strict_der(value):
                raise ValueError('legacy commitment must not be a DER signature')
            for previous_row in range(row_number + 1):
                limit = column if previous_row == row_number else len(rows[previous_row])
                for previous_column in range(limit):
                    if value == rows[previous_row][previous_column]:
                        raise ValueError('repeated vault commitment')
    del rows
    gc.collect()
    public = material.public_key()
    layout = Layout()
    layout.construction, layout.profile, layout.public_key = construction, profile, public
    if construction == 'segwit-pins':
        layout.lengths, size, layout.pins = derivation.SEGWIT[profile]
        if len(material.commitments) != 1 or len(material.commitments[0]) != size:
            raise ValueError('scalar commitment shape')
        layout.script, layout.codes = _segwit(material.commitments[0], public, layout.lengths, layout.pins, scratch, expected_script)
        layout.script_pubkey = b'\x00\x20' + ngu.hash.sha256s(layout.script)
        layout.cutoff = 1
        for factor in range(2, len(layout.lengths)-layout.pins+1):
            layout.cutoff *= factor
    else:
        layout.lengths, layout.subset_sizes, count, sizes = derivation.LEGACY[profile]
        if tuple(map(len, material.commitments)) != sizes or len(material.aux_commitments) != count:
            raise ValueError('legacy commitment shape')
        layout.script, layout.pairs, _, layout.dummy_offsets, layout.labels = _legacy(
            material.commitments, material.aux_commitments, public, layout.lengths, layout.subset_sizes,
            scratch=scratch, expected=expected_script)
        layout.script_pubkey = layout.script
    if len(layout.script) > 10000:
        raise ValueError('script exceeds consensus limit')
    return layout


def legacy_selectors(material, layout, picks, subsets, scratch=None):
    script, pairs, selectors, _, labels = _legacy(material.commitments, material.aux_commitments,
        layout.public_key, layout.lengths, layout.subset_sizes, picks, subsets,
        scratch=scratch, expected=layout.script)
    if script != layout.script or pairs != layout.pairs:
        raise ValueError('selection changed script layout')
    return selectors, labels
