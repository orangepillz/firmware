"""Q public PQSB transport. Framing is not payment approval or signing authority.

Dedicated strict collector; ordinary scanner/BBQr behavior is unchanged. Encoded
packets and rendered frames use PSRAM; no transport state survives request return.
"""
import gc
import ngu
from io import IOBase
from ubinascii import unhexlify

MAX_REQUEST = 32768
MAX_DISCOVERY = 2048
MAX_DISCOVERY_ENCODED = 8192
MAX_PARTS = 1295
MAX_FRAME = 4296
MAX_ENCODED = 1024000
SLOT = 2680                         # max Base32 QR payload, aligned for PSRAM
VERSIONS = ((15, 758), (25, 1853), (40, 4296))


def _base36(n):
    chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    return chars[n // 36] + chars[n % 36]


def _body(text, encoding):
    if encoding == 'H':
        if len(text) % 2 or any(c not in '0123456789ABCDEF' for c in text):
            raise ValueError('Invalid PQSB hex frame')
        return unhexlify(text)
    if len(text) % 8 not in (0, 2, 4, 5, 7) or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' for c in text):
        raise ValueError('Invalid PQSB Base32 frame')
    data = ngu.codecs.b32_decode(text)
    if ngu.codecs.b32_encode(data) != text:
        raise ValueError('Noncanonical PQSB Base32 bits')
    return data


class _Header:
    def __init__(self, encoding, total, index, file_type):
        self.encoding, self.num_parts, self.which = encoding, total, index
        self.file_type = file_type
    def file_label(self):
        return 'PQSB PSBT' if self.file_type == 'P' else 'PQSB discovery'


class _PartStream(IOBase):
    # DecompIO's native source callback requests single bytes. Cache one bounded
    # packet rather than allocating a PSRAM read for every compressed byte.
    def __init__(self, storage, sizes, total):
        self.storage, self.sizes, self.total = storage, sizes, total
        self.index = self.offset = self.position = 0
        self.chunk = b''
    def readinto(self, target):
        count = 0
        while count < len(target) and self.index < self.total:
            if not self.chunk:
                self.chunk = self.storage.read_at(self.index * SLOT, self.sizes[self.index])
                if len(self.chunk) != self.sizes[self.index]:
                    raise ValueError('PQSB packet storage read failed')
            here = min(len(target) - count, len(self.chunk) - self.offset)
            target[count:count+here] = memoryview(self.chunk)[self.offset:self.offset+here]
            self.offset += here
            self.position += here
            count += here
            if self.offset == len(self.chunk):
                self.index += 1
                self.offset = 0
                self.chunk = b''
        return count
    def read(self, length):
        if type(length) is not int or not 0 <= length <= 1024:
            raise ValueError('Bounded PQSB stream read required')
        target = bytearray(length)
        count = self.readinto(target)
        return bytes(memoryview(target)[:count])
    def close(self):
        self.chunk = b''
        self.storage = self.sizes = None


class Collector:
    def __init__(self, storage=None, progress=None, *, file_type='P', decoded_limit=MAX_REQUEST,
                 encoded_limit=MAX_ENCODED):
        if type(file_type) is not str or file_type not in ('P', 'J'):
            raise ValueError('unsupported PQSB intake type')
        ceiling = MAX_REQUEST if file_type == 'P' else MAX_DISCOVERY
        encoded_ceiling = MAX_ENCODED if file_type == 'P' else MAX_DISCOVERY_ENCODED
        if type(decoded_limit) is not int or not 1 <= decoded_limit <= ceiling:
            raise ValueError('invalid PQSB decoded limit')
        if type(encoded_limit) is not int or not 10 <= encoded_limit <= encoded_ceiling:
            raise ValueError('invalid PQSB encoded limit')
        self.file_type, self.decoded_limit, self.encoded_limit = file_type, decoded_limit, encoded_limit
        if storage is None:
            import glob
            glob.ALLOWED_DOWNLOAD = None
            storage = glob.PSRAM
        if storage.length < MAX_PARTS * SLOT:
            raise ValueError('PQSB scanner needs Q PSRAM')
        self.storage, self.progress = storage, progress
        self.header = None
        self.hdr = None
        self.parts = {}
        self.normal_size = None
        self.encoded_size = self.binary_size = 0
        self.closed = False
    def close(self):
        self.parts.clear()
        self.storage = self.progress = None
        self.closed = True
    def is_complete(self):
        return not self.closed and self.hdr is not None and len(self.parts) == self.hdr.num_parts
    def collect(self, frame):
        if self.closed:
            raise ValueError('PQSB scan is closed')
        try:
            return self._collect(frame)
        except BaseException:
            self.close()
            raise
    def _collect(self, frame):
        if (type(frame) is not str or not 9 <= len(frame) <= MAX_FRAME or frame[:2] != 'B$'
                or frame[2] not in 'H2Z' or frame[3] != self.file_type
                or any(c not in '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ' for c in frame[4:8])):
            raise ValueError('Scan a framed PQSB request (type %s)' % self.file_type)
        total, index = int(frame[4:6], 36), int(frame[6:8], 36)
        if not 1 <= total <= MAX_PARTS or index >= total:
            raise ValueError('Invalid PQSB frame index/count')
        if self.header is not None and self.header != frame[:6]:
            raise ValueError('Mixed PQSB scan sessions')
        self.header = frame[:6]
        self.hdr = _Header(frame[2], total, index, self.file_type)
        body = frame[8:]
        raw = _body(body, frame[2])
        if not raw or len(raw) > SLOT:
            raise ValueError('Invalid PQSB frame payload')
        if index < total - 1:
            if len(body) % (2 if frame[2] == 'H' else 8):
                raise ValueError('Unaligned PQSB frame')
            if self.normal_size is not None and len(raw) != self.normal_size:
                raise ValueError('Nonuniform PQSB frames')
            self.normal_size = len(raw)
        final_size = len(raw) if index == total - 1 else self.parts.get(total - 1)
        if final_size is not None and self.normal_size is not None and final_size > self.normal_size:
            raise ValueError('Oversized final PQSB frame')
        if index in self.parts:
            if len(raw) != self.parts[index] or self.storage.read_at(index * SLOT, len(raw)) != raw:
                raise ValueError('Conflicting duplicate PQSB frame')
        else:
            if self.encoded_size + len(frame) > self.encoded_limit:
                raise ValueError('PQSB encoded scan exceeds limit')
            if frame[2] != 'Z' and self.binary_size + len(raw) > self.decoded_limit:
                raise ValueError('PQSB request exceeds %d bytes' % self.decoded_limit)
            padded = raw + bytes((-len(raw)) % 4)
            self.storage.write_at(index * SLOT, len(padded))[:] = padded
            self.parts[index] = len(raw)
            self.encoded_size += len(frame)
            self.binary_size += len(raw)
        if self.progress:
            self.progress(self.hdr, self.parts)
        return not self.is_complete()
    def finish(self):
        if not self.is_complete():
            self.close()
            raise ValueError('Incomplete PQSB scan')
        source = _PartStream(self.storage, self.parts, self.hdr.num_parts)
        try:
            gc.collect()
            if self.hdr.encoding == 'Z':
                from uzlib import DecompIO
                stream = DecompIO(source, -10)
            else:
                stream = source
            out = bytearray(self.decoded_limit)
            size = 0
            while True:
                # At the exact limit, read just one byte to distinguish EOF from
                # an oversized stream. No unbounded decompression API is used.
                here = stream.read(min(1024, self.decoded_limit - size + 1))
                if not here:
                    break
                if size + len(here) > self.decoded_limit:
                    raise ValueError('PQSB request exceeds %d bytes' % self.decoded_limit)
                out[size:size+len(here)] = here
                size += len(here)
            if source.position != self.binary_size:
                raise ValueError('Trailing PQSB compressed data')
            if not size:
                raise ValueError('Empty PQSB request')
            return bytes(memoryview(out)[:size])
        finally:
            source.close()
            self.close()


async def scan_request():
    # Signing intake remains strictly P-only with the original 32768-byte limit.
    return await _scan('P', MAX_REQUEST, MAX_ENCODED, 'Scan PQSB PSBT')


async def scan_discovery_request():
    # Bytes only: caller must validate the untrusted JSON request and review it.
    return await _scan('J', MAX_DISCOVERY, MAX_DISCOVERY_ENCODED, 'Scan discovery J')


async def _scan(file_type, decoded_limit, encoded_limit, title):
    import uasyncio as asyncio
    from glob import SCAN, dis
    from ux import ux_wait_keydown
    from charcodes import KEY_CANCEL
    if not SCAN:
        raise ValueError('Q scanner unavailable')
    collector = Collector(progress=dis.draw_bbqr_progress, file_type=file_type,
                          decoded_limit=decoded_limit, encoded_limit=encoded_limit)
    task = None
    try:
        dis.fullscreen(title, .0)
        task = asyncio.create_task(SCAN.scan_once(collector))
        while not task.done():
            if await ux_wait_keydown(KEY_CANCEL, 100) == KEY_CANCEL:
                return None
        received = await task
        if received is None:
            return None
        if received is not collector:
            raise ValueError('PQSB requests require BBQr type %s framing' % file_type)
        return collector.finish()
    finally:
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        collector.close()
        dis.clear()
        dis.show()
        gc.collect()


def _layout(length, density):
    version, capacity = VERSIONS[density]
    packet = ((capacity - 8) // 8) * 5
    count = (length + packet - 1) // packet
    if not 1 <= count <= MAX_PARTS:
        raise ValueError('Choose a denser PQSB QR or file transfer')
    return version, packet, count


def _frame(raw, file_type, packet, count, index):
    return 'B$2' + file_type + _base36(count) + _base36(index) + ngu.codecs.b32_encode(raw[index*packet:(index+1)*packet])


async def display(raw, file_type, label, check=None):
    import glob
    from glob import PSRAM, dis
    from ux import ux_wait_keydown
    from charcodes import KEY_CANCEL, KEY_ENTER, KEY_LEFT, KEY_RIGHT
    import uqr
    if type(raw) is not bytes or not raw or file_type not in ('J', 'P', 'T'):
        raise ValueError('PQSB display requires public bytes and J/P/T type')
    if len(raw) > (2097152 if file_type == 'J' else 512000):
        raise ValueError('PQSB output exceeds transport limit')
    if type(label) is not str:
        raise ValueError('PQSB display label required')
    glob.ALLOWED_DOWNLOAD = None
    density = 0
    while density < 2 and (len(raw) + ((VERSIONS[density][1]-8)//8*5) - 1) // ((VERSIONS[density][1]-8)//8*5) > MAX_PARTS:
        density += 1
    intervals = (150, 250, 500, 1000)
    speed, paused = 1, False
    try:
        while True:
            version, packet, count = _layout(len(raw), density)
            stride = width = scan_width = raw_size = 0
            dis.fullscreen('Generating PQSB QR')
            for index in range(count):
                code = uqr.make(_frame(raw, file_type, packet, count, index),
                                min_version=version, max_version=version, encoding=uqr.Mode_ALPHANUMERIC)
                sw, w, packed = code.packed()
                if index == 0:
                    scan_width, width, raw_size = sw, w, len(packed)
                    stride = (raw_size + 3) & ~3
                    if stride * count > PSRAM.length:
                        raise ValueError('PQSB QR cache exceeds Q PSRAM')
                if (sw, w, len(packed)) != (scan_width, width, raw_size):
                    raise ValueError('Inconsistent PQSB QR geometry')
                PSRAM.write_at(stride*index, stride)[:raw_size] = packed
                del code, packed
                dis.progress_sofar(index+1, count)
                if await ux_wait_keydown(KEY_CANCEL, 1) == KEY_CANCEL:
                    return
            gc.collect()
            index = 0
            while True:
                info = '%s %d/%d %dms V%d\nENT %s 1spd 2size ESC' % (
                    label[:8], index+1, count, intervals[speed], version, 'play' if paused else 'pause')
                pixels = PSRAM.read_at(stride*index, raw_size)
                if check is not None:
                    check()
                dis.draw_qr_display((scan_width, width, pixels), info, True, None, None, False,
                                    partial_bar=(index, count), force_msg=True)
                del pixels
                key = await ux_wait_keydown(KEY_CANCEL+KEY_ENTER+KEY_LEFT+KEY_RIGHT+'12',
                                            None if paused or count == 1 else intervals[speed])
                if key == KEY_CANCEL:
                    return
                if key == KEY_ENTER:
                    paused = not paused
                elif key == '1':
                    speed = (speed + 1) % len(intervals)
                elif key == '2':
                    for step in range(1, 4):
                        candidate = (density + step) % 3
                        try:
                            _layout(len(raw), candidate)
                            density = candidate
                            break
                        except ValueError:
                            pass
                    break
                elif key in (KEY_LEFT, KEY_RIGHT):
                    paused = True
                    index = (index + (1 if key == KEY_RIGHT else -1)) % count
                elif key is None:
                    index = (index + 1) % count
    finally:
        dis.real_clear()
        gc.collect()
