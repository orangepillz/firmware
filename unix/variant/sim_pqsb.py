"""Opt-in PQSB SE-counter/flash MODEL for the Q simulator, never hardware.

Enabled only by --pqsb-model. Files stay in the simulator's working directory;
--segregate gives each test a separate directory. No physical durability claim.
The actual authority coordinator, PIN hooks and native signer remain unchanged.
"""
import sys
import ckcc

COUNTER_FILE = 'pqsb-model-counter.txt'


def enable_external_psram():
    # The normal Unix PSRAM model consumes a 4 MiB Python bytearray. Real Q
    # PSRAM is external to its GC heap. Keep the same byte-addressable model
    # outside the GC heap for explicit bounded-heap integration runs. This one
    # process-lifetime allocation is released by the OS when the simulator exits.
    import psram, ffilib, uctypes
    class ExternalPSRAM(psram.PSRAMWrapper):
        def __init__(self):
            self.psram_write_count = 0
            self.base = ffilib.libc().func('p', 'calloc', 'LL')(1, self.length)
            if not self.base:
                raise MemoryError('PQSB simulator external PSRAM allocation')
            self._wr = uctypes.bytearray_at(self.base, self.length)
        def read_at(self, offset, length):
            if not 0 <= offset <= self.length or not 0 <= length <= self.length-offset:
                raise ValueError('model PSRAM read bounds')
            return bytes(self._wr[offset:offset+length])
    psram.PSRAMWrapper = ExternalPSRAM


class FlashModel:
    SIZE = 65536

    def __init__(self):
        for slot in (0, 1):
            path = self.path(slot)
            try:
                with open(path, 'rb') as stream:
                    stream.seek(0, 2)
                    if stream.tell() != self.SIZE:
                        raise ValueError('malformed PQSB model flash')
            except OSError:
                with open(path, 'wb') as stream:
                    for _ in range(256):
                        stream.write(b'\xff' * 256)

    def path(self, slot):
        if slot not in (0, 1):
            raise ValueError('model slot')
        return 'pqsb-model-slot%d.bin' % slot

    def read(self, slot, offset=0, length=65536):
        if not 0 <= offset <= self.SIZE or not 0 <= length <= self.SIZE-offset:
            raise ValueError('model flash read bounds')
        with open(self.path(slot), 'rb') as stream:
            stream.seek(offset)
            result = stream.read(length)
        if len(result) != length:
            raise ValueError('short model flash read')
        return result

    def commit_compact(self, slot, sealed):
        import pqsb_journal
        with open(self.path(slot), 'wb') as stream:
            for _, chunk in pqsb_journal._physical_chunks(sealed):
                if stream.write(chunk) != len(chunk):
                    raise ValueError('short model flash write')

    def commit(self, slot, image):
        if len(image) != self.SIZE:
            raise ValueError('model image size')
        with open(self.path(slot), 'wb') as stream:
            if stream.write(image) != len(image):
                raise ValueError('short model flash write')


try:
    with open(COUNTER_FILE) as stream:
        counter, failures = [int(v) for v in stream.read(80).split()]
    if not 0 <= failures <= counter <= 0x1fffff:
        raise ValueError('malformed PQSB model counters')
    ckcc.SE_STATE.num_fails = failures
    ckcc.SE_STATE.attempts_left = max(0, 13-failures)
except OSError:
    counter = 0

original_gate = ckcc.gate


def gate(method, buf_io, arg2):
    global counter
    if method == 21 and arg2 == 3:
        buf_io[:] = counter.to_bytes(4, 'little')
        return 0
    if method == 18 and arg2 == 2:
        if counter >= 0x1fffff:
            raise ValueError('PQSB model counter exhausted')
        counter += 1
        result = original_gate(method, buf_io, arg2)
        with open(COUNTER_FILE, 'w') as stream:
            stream.write('%d %d' % (counter, ckcc.SE_STATE.num_fails))
        return result
    return original_gate(method, buf_io, arg2)


sys.modules['_pqsb_journal'] = FlashModel()
ckcc.gate = gate
print('PQSB MODEL: file flash and simulated authentication counter; not physical Q evidence')
