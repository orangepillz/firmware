"""Isolated actual Q UI process helper; explicit SE/flash model, not hardware."""
import ast
import os
from pathlib import Path
import signal
import subprocess
import time


class QSimulator:
    def __init__(self, python, log, flags=()):
        self.python, self.log_path, self.flags = str(python), Path(log), list(flags)
        self.firmware = Path(__file__).resolve().parents[2]

    def __enter__(self):
        from ckcc.client import ColdcardDevice
        self.log = self.log_path.open('w')
        self.process = subprocess.Popen([self.python, '-u', 'simulator.py', '--headless', '--q1',
            '--eff', '--segregate', '--early-usb', '--pqsb-model', '--set', 'chain=XRT', *self.flags],
            cwd=self.firmware/'unix', stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        self.socket = Path('/tmp/ckcc-simulator-%d.sock' % self.process.pid)
        self.work = Path('/tmp/cc-simulators') / str(self.process.pid)
        try:
            deadline = time.monotonic()+25
            while not self.socket.exists():
                if self.process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('Q simulator startup failed: '+self.log_path.read_text())
                time.sleep(.1)
            # The socket path can appear before the native process calls listen.
            # Retry only refused initial connections, never replace a connected
            # client (which would reset the simulated USB encryption session).
            while True:
                try:
                    self.device = ColdcardDevice(sn=str(self.socket))
                    break
                except RuntimeError as exc:
                    if ('Cannot connect to simulator' not in str(exc)
                            or self.process.poll() is not None or time.monotonic() > deadline):
                        raise
                    time.sleep(.1)
            self.wait(lambda: 'Ready To Sign' in self.menu(), 'normal Q menu')
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if getattr(self, 'device', None):
            self.device.close()
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            self.process.wait(timeout=10)
        self.socket.unlink(missing_ok=True)
        self.log.close()

    def execute(self, code, binary=False):
        result = self.device.send_recv(b'EXEC'+code.encode(), encrypt=False, timeout=30000)
        if b'Traceback' in result:
            raise RuntimeError(result.decode())
        return result if binary else result.decode()

    def value(self, expression):
        return ast.literal_eval(self.execute('RV.write(repr('+expression+'))'))

    def menu(self):
        return ast.literal_eval(self.execute('from ux import the_ux; RV.write(repr([i.label for i in the_ux.top_of_stack().items]))'))

    def screen(self):
        return self.execute('RV.write(sim_display.full_contents)')

    def story(self):
        pieces = []
        for offset in range(0, 65536, 2048):
            piece = self.execute("data='\\0'.join(sim_display.story or []).encode(); RV.write(data[%d:%d])" % (offset, offset+2048), True)
            pieces.append(piece)
            if len(piece) < 2048:
                return b''.join(pieces).decode().split('\0', 1)
        raise RuntimeError('unbounded UI story')

    def key(self, key):
        from ckcc.protocol import CCProtocolPacker
        self.device.send_recv(CCProtocolPacker.sim_keypress(key.encode('ascii')))
        time.sleep(.04)

    def wait(self, predicate, label, timeout=20):
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError('Q exited while waiting for '+label+': '+self.log_path.read_text())
            try:
                if predicate(): return
            except RuntimeError:
                pass
            time.sleep(.1)
        raise AssertionError('Timed out waiting for '+label+'; screen='+self.screen())

    def wait_story(self, text):
        self.wait(lambda: text in '\n'.join(self.story()), text)
        return self.story()

    def choose_menu(self, label):
        items = self.menu()
        self.key('\x1c')
        for _ in range(items.index(label)):
            self.key('\n')
        self.key('\r')

    def pin(self):
        # Public simulator PIN; never obtains a real user's credential.
        self.wait(lambda: 'PIN' in self.screen(), 'fresh PIN prompt')
        self.key('1'); self.key('2'); self.key('\r')
        time.sleep(.7)  # actual prefix-word callgate model
        self.key('1'); self.key('2'); self.key('\r')

    def scan(self, frame):
        if not frame.startswith('B$'):
            raise ValueError('test requires actual BBQr framing')
        self.execute('glob.SCAN._q.put_nowait(%r)' % frame.encode())

    def capture_qr(self):
        """Record actual native-rendered LCD QR pixels, never pre-encoding text."""
        folder = self.work/'MicroSD/qr-capture'
        folder.mkdir(exist_ok=True)
        for old in folder.glob('*.bin'):
            old.unlink()
        self.execute('''
import glob, ngu
class Capture:
    def __init__(self):
        import glob
        self.original = glob.dis.dis.show_qr_data
        self.seen = set()
        self.count = 0
    def draw(self, x, y, w, expand, scan_w, packed, trim_lines=0):
        import ngu
        digest = ngu.hash.sha256s(packed)
        if digest not in self.seen:
            self.seen.add(digest)
            with open('MicroSD/qr-capture/%04d.bin' % self.count, 'wb') as f:
                f.write(w.to_bytes(2,'little')+scan_w.to_bytes(2,'little'))
                f.write(packed)
            self.count += 1
        return self.original(x,y,w,expand,scan_w,packed,trim_lines)
glob._pqsb_capture = Capture()
glob.dis.dis.show_qr_data = glob._pqsb_capture.draw
''')
        return folder

    def stop_capture(self):
        self.execute('glob.dis.dis.show_qr_data = glob._pqsb_capture.original; del glob._pqsb_capture')

    @staticmethod
    def render_captured(folder):
        from PIL import Image, ImageOps
        files = []
        for source in sorted(folder.glob('*.bin')):
            data = source.read_bytes()
            width, scan_width = int.from_bytes(data[:2],'little'), int.from_bytes(data[2:4],'little')
            assert len(data)-4 == scan_width*width//8
            # The Q LCD maps set packed bits to black, matching simulator.py.
            image = ImageOps.invert(Image.frombytes('1',(width,width),data[4:]).convert('L'))
            image = ImageOps.expand(image,4,255).resize(((width+8)*4,)*2,Image.Resampling.NEAREST)
            destination = source.with_suffix('.png'); image.save(destination); files.append(destination)
        return files
