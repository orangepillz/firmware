#!/usr/bin/env python3
"""Run real MicroPython ngu/uzlib/uqr transport tests, with file-backed fake PSRAM.
No camera, physical flash or Q timing claims. No third-party Python packages.
"""
import argparse
import base64
from pathlib import Path
import subprocess
import tempfile
import zlib

MODEL = r'''
import sys, gc, io
sys.path.insert(0, ORIGINAL_SHARED)
sys.path.insert(0, SHARED)
import pqsb_transport as t
import uasyncio as asyncio

def module(name, **attrs):
    class Namespace: pass
    obj = Namespace()
    for k, v in attrs.items(): setattr(obj, k, v)
    sys.modules[name] = obj
    return obj

class Window:
    def __init__(self, storage, offset, size):
        self.storage, self.offset, self.size = storage, offset, size
    def __setitem__(self, key, value):
        start = key.start or 0
        end = self.size if key.stop is None else key.stop
        assert 0 <= start <= end <= self.size and len(value) == end-start
        with open(self.storage.path, 'r+b') as f:
            f.seek(self.offset+start); assert f.write(value) == len(value)
class Storage:
    length = 4194304
    def __init__(self, path):
        self.path = path
        with open(path, 'wb') as f: f.write(b'')
    def write_at(self, offset, size):
        assert offset % 4 == size % 4 == 0 and 0 <= offset <= self.length-size
        return Window(self, offset, size)
    def read_at(self, offset, size):
        assert 0 <= offset <= self.length-size
        with open(self.path, 'rb') as f:
            f.seek(offset); return f.read(size)
store = Storage(FLASH)

def failed(fn):
    try: fn()
    except (ValueError, OSError, EOFError): return
    raise AssertionError('accepted invalid transport')

def collect(frames):
    c = t.Collector(store)
    for frame in frames: c.collect(frame)
    return c

def decode(frames): return collect(frames).finish()

for case in CASES:
    frames, length, valid = case
    if valid:
        c = collect(frames)
        assert c.finish() == b'A' * length
        assert c.closed and c.storage is None and not c.parts
    else: failed(lambda: decode(frames))

# Canonical frame shape, public type boundary and session checks.
for frame in ('psbt', 'B$2J0100IE', 'B$2T0100IE', 'B$2P0000IE',
              'B$2P0101IE', 'B$2P0100IF', 'B$HP01006a', 'B$2P0100ie',
              'B$2P0100I=', 'B$2P0100', 'B$2P0a00IE'):
    failed(lambda: decode([frame]))
frames = [t._frame(b'A'*1001, 'P', 500, 3, i) for i in range(3)]
assert decode([frames[2], frames[0], frames[0], frames[1]]) == b'A'*1001
failed(lambda: decode([frames[0], frames[0][:-1]+'B']))
failed(lambda: decode([frames[0], frames[1].replace('03', '04', 1)]))
failed(lambda: decode([frames[0]]))
c = t.Collector(store)
c.collect('B$ZP0200IFAUCQKB')
c.encoded_size = t.MAX_ENCODED
failed(lambda: c.collect('B$ZP0201IE'))
assert c.closed
# Last legal slot and exact maximum body; reject oversized QR before PSRAM write.
c = t.Collector(store)
c.collect('B$2PZZZYIE')
assert c.parts[1294] == 1
c.close()
failed(lambda: decode(['B$2P0100'+'A'*4289]))
# Full QR-version payloads use real native encoders below.
print('PASS strict framing, duplicate/session/order and bounded decompression')

def jcollector(): return t.Collector(store,file_type='J',decoded_limit=2048,encoded_limit=8192)
def jdecode(frames):
    c=jcollector()
    for frame in frames:c.collect(frame)
    return c.finish()
for frames_j,length,valid in JCASES:
    if valid:assert jdecode(frames_j)==b'A'*length
    else:failed(lambda:jdecode(frames_j))
jframes=[frame[:3]+'J'+frame[4:] for frame in frames]
assert jdecode([jframes[2],jframes[0],jframes[0],jframes[1]])==b'A'*1001
failed(lambda:jdecode([jframes[0],jframes[0][:-1]+'B']))
failed(lambda:jdecode([jframes[0],jframes[1].replace('03','04',1)]))
failed(lambda:jdecode(frames))
failed(lambda:decode(jframes))
for bad in ('B$2J0100IF','B$2J0000IE','B$2J0101IE','B$2J0100ie','bare JSON'):
    failed(lambda:jdecode([bad]))
failed(lambda:t.Collector(store,file_type='T'))
failed(lambda:t.Collector(store,file_type='J',decoded_limit=2049,encoded_limit=8192))
failed(lambda:t.Collector(store,file_type='J',decoded_limit=2048,encoded_limit=8193))
c=jcollector();payload=t.ngu.codecs.b32_encode(bytes(2680))
c.collect('B$ZJ0300'+payload)
failed(lambda:c.collect('B$ZJ0301'+payload));assert c.closed
print('PASS strict J2048/P32768 separation, bounded J inflation and encoded cap')

# Import actual ordinary scanner and BBQr state, stub only surrounding boot UI.
module('utils', B2A=lambda x: x, problem_file_line=lambda x: str(x))
module('imptask', IMPT=None)
module('queues', Queue=None)
module('exceptions', QRDecodeExplained=ValueError)
module('version', MAX_TXN_LEN=2097152)
class Display:
    def __init__(self): self.draws=[]; self.progress=[]
    def fullscreen(self, *a): pass
    def draw_bbqr_progress(self, *a): pass
    def clear(self): pass
    def show(self): pass
    def real_clear(self): pass
    def progress_sofar(self, *a): self.progress.append(a)
    def draw_qr_display(self, qr, msg, *a, **kw):
        assert len(qr[2]) > 0
        self.draws.append((msg, kw))
dis = Display()
glob = module('glob', PSRAM=store, dis=dis, ALLOWED_DOWNLOAD=None)
import scanner
class Scanner(scanner.QRScanner):
    def __init__(self, frames):
        self.frames=list(frames); self.calls=[]; self.setup_done=True
        self.needs_reinit=False; self.busy_scanning=False
        self.lock=asyncio.Lock()
    async def wakeup(self): self.calls.append('wake')
    async def tx(self, cmd): self.calls.append(cmd)
    async def txrx(self, cmd, **kw): self.calls.append(cmd)
    async def goto_sleep(self): self.calls.append('sleep')
    async def _readline(self):
        if self.frames: return self.frames.pop(0)
        await asyncio.Event().wait()

def cleaned(s):
    assert not s.busy_scanning
    assert s.calls[-3:] == ['S_CMD_020D','S_CMD_03L0','sleep']

async def scanner_tests():
    s=Scanner(['ordinary text'])
    assert await s.scan_once() == 'ordinary text'; cleaned(s)
    s=Scanner(['B$HP010041'])
    ordinary=await s.scan_once()
    assert ordinary.is_complete(); cleaned(s)
    assert ordinary.storage.finalize() == ('P',1,'PSRAM')
    assert store.read_at(0,1) == b'A'
    s=Scanner([frames[2],frames[0],frames[1]])
    ordinary=await s.scan_once()
    assert ordinary.is_complete(); cleaned(s)
    assert ordinary.storage.finalize() == ('P',1001,'PSRAM')
    assert store.read_at(0,1001) == b'A'*1001
    s=Scanner(frames); c=t.Collector(store)
    assert await s.scan_once(c) is c
    assert c.finish() == b'A'*1001; cleaned(s)
    s=Scanner(['B$2J0100IE'])
    try: await s.scan_once(t.Collector(store))
    except ValueError: pass
    else: raise AssertionError('wrong type accepted')
    cleaned(s)
    s=Scanner([])
    task=asyncio.create_task(s.scan_once(t.Collector(store)))
    await asyncio.sleep_ms(1); task.cancel()
    assert await task is None; cleaned(s)

asyncio.run(scanner_tests())
print('PASS actual scanner default, strict hook, error and cancellation cleanup')

# Native QR rasterization, all public output types, controls, and scan wrapper.
import uqr
original_uqr=uqr
for density in range(3):
    version, packet, count = t._layout(32768, density)
    text = t._frame(b'A'*packet, 'P', packet, 1, 0)
    code = uqr.make(text, min_version=version, max_version=version, encoding=uqr.Mode_ALPHANUMERIC)
    assert code.packed()[1] == 17 + 4*version
    del code
rendered=[]
def make(text, **kw):
    rendered.append((text,kw['min_version']))
    return original_uqr.make(text, **kw)
module('uqr', make=make, Mode_ALPHANUMERIC=original_uqr.Mode_ALPHANUMERIC)
keys=[]; waits=[]
async def key(allowed=None, timeout_ms=None):
    waits.append(timeout_ms)
    await asyncio.sleep_ms(0)
    if timeout_ms == 1: return None
    if keys: return keys.pop(0)
    return None
module('ux', ux_wait_keydown=key)
async def ui_tests():
    checks=[]
    def grant_check():
        checks.append(True)
        if len(checks)>1:raise ValueError('expired discovery grant')
    before=len(dis.draws)
    try:await t.display(b'A'*1001,'J','guarded',check=grant_check)
    except ValueError:pass
    else:raise AssertionError('expired grant displayed')
    assert len(dis.draws)==before+1 and len(checks)==2
    for kind in ('J','P','T'):
        keys.append('\x1b')
        await t.display(b'A', kind, 'test')
        assert rendered[-1][0] == 'B$2'+kind+'0100IE'
    keys.extend(['\r', '1', '2', '\x0c', '\x1b'])
    await t.display(b'A'*1001, 'P', 'request')
    assert any(v==25 for _,v in rendered)
    assert None in waits
    assert any('500ms' in msg for msg,_ in dis.draws)
    assert all('partial_bar' in kw for _,kw in dis.draws)
    glob.SCAN=Scanner(frames)
    assert await t.scan_request() == b'A'*1001
    glob.SCAN=Scanner(['unframed'])
    try: await t.scan_request()
    except ValueError: pass
    else: raise AssertionError('bare QR accepted')
    glob.SCAN=Scanner(jframes)
    assert await t.scan_discovery_request()==b'A'*1001
    for wrong in (frames,['bare JSON']):
        glob.SCAN=Scanner(wrong)
        try:await t.scan_discovery_request()
        except ValueError:pass
        else:raise AssertionError('discovery accepted wrong/unframed input')
        cleaned(glob.SCAN)
    glob.SCAN=Scanner(jframes)
    try:await t.scan_request()
    except ValueError:pass
    else:raise AssertionError('signing accepted discovery JSON')
    cleaned(glob.SCAN)
    glob.SCAN=Scanner([]);keys.append('\x1b')
    assert await t.scan_discovery_request() is None
    if glob.SCAN.calls:cleaned(glob.SCAN)
    glob.SCAN=Scanner([]); keys.append('\x1b')
    assert await t.scan_request() is None
    # Cancellation can arrive before the scanner task starts, or while scanning.
    if glob.SCAN.calls: cleaned(glob.SCAN)
asyncio.run(ui_tests())
gc.collect()
print('PASS native QR rendering, controls, single-frame headers and scan UX')
print('memory', gc.mem_alloc(), gc.mem_free())
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--simulator', type=Path)
    parser.add_argument('--firmware', type=Path)
    args = parser.parse_args()
    firmware = Path(__file__).resolve().parents[2]
    original=(args.firmware or firmware).resolve()
    simulator = (args.simulator or original/'unix/coldcard-mpy').resolve()
    def frames(raw, encoding):
        if encoding == 'Z':
            comp = zlib.compressobj(wbits=-10)
            raw = comp.compress(raw) + comp.flush()
        packet = 1000
        count = (len(raw)+packet-1)//packet
        b36 = lambda n: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'[n//36]+'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'[n%36]
        return ['B$'+encoding+'P'+b36(count)+b36(i)+(chunk.hex().upper() if encoding=='H' else base64.b32encode(chunk).decode().rstrip('=')) for i in range(count) for chunk in [raw[i*packet:(i+1)*packet]]]
    cases = []
    for encoding in ('H','2','Z'):
        for length in (1,1001,32768,32769):
            cases.append((frames(b'A'*length,encoding),length,length<=32768))
    cases.append((frames(b'A'*1048576,'Z'),1048576,False))
    cases.append((frames(b'','Z'),0,False))
    compressed = zlib.compressobj(wbits=-10)
    wire = compressed.compress(b'A'*20)+compressed.flush()
    for bad in (wire+b'junk', wire[:-1], wire+wire):
        cases.append((['B$ZP0100'+base64.b32encode(bad).decode().rstrip('=')],0,False))
    jcases=[]
    for encoding in ('H','2','Z'):
        for length in (1,1001,2048,2049):
            jcases.append(([f[:3]+'J'+f[4:] for f in frames(b'A'*length,encoding)],length,length<=2048))
    jcases.append(([f[:3]+'J'+f[4:] for f in frames(b'A'*1048576,'Z')],1048576,False))
    for bad in (wire+b'junk',wire[:-1],wire+wire):
        jcases.append((['B$ZJ0100'+base64.b32encode(bad).decode().rstrip('=')],0,False))
    with tempfile.TemporaryDirectory(prefix='pqsb-transport-') as tmp:
        script=Path(tmp)/'transport.py'
        script.write_text('SHARED=%r\nORIGINAL_SHARED=%r\nFLASH=%r\nCASES=%r\nJCASES=%r\n' % (str(firmware/'shared'),str(original/'shared'),str(Path(tmp)/'psram'),cases,jcases)+MODEL)
        subprocess.run([str(simulator),'-X','heapsize=512K',str(script)],check=True,cwd=firmware)

if __name__ == '__main__': main()
