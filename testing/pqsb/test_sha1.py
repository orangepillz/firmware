import hashlib,importlib.util,sys,types,unittest
from pathlib import Path
from unittest.mock import patch
path=Path(__file__).resolve().parents[2]/'shared/pqsb_derive.py'
def blank(value):
    if isinstance(value,bytearray):value[:]=bytes(len(value))
def load(native):
    with patch.dict(sys.modules,ngu=types.SimpleNamespace(),stash=types.SimpleNamespace(blank_object=blank),
                    ubinascii=__import__('binascii'),_pqsb_engine=native):
        spec=importlib.util.spec_from_file_location('draft_derive',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
class Tests(unittest.TestCase):
    def test_fallback_absent_or_old_module_all_lengths(self):
        for native in (None,types.SimpleNamespace()):
            d=load(native);self.assertIsNone(d._native_sha1_opening)
            for n in range(74):
                raw=bytes((17*i+n)%256 for i in range(n))
                self.assertEqual(d._sha1_opening(raw),hashlib.sha1(raw).digest())
            with self.assertRaises(ValueError):d._sha1_opening(bytes(74))
    def test_native_errors_not_hidden_and_no_input_copy(self):
        calls=[]
        def fn(data):calls.append(data);raise ValueError('native sentinel')
        d=load(types.SimpleNamespace(sha1_opening=fn));data=bytearray(73)
        with self.assertRaisesRegex(ValueError,'native sentinel'):d._sha1_opening(data)
        self.assertIs(calls[0],data)
        with self.assertRaises(ValueError):d._sha1_opening(bytes(74))
        self.assertEqual(len(calls),1)
if __name__=='__main__':
    import argparse,json,subprocess,tempfile
    parser=argparse.ArgumentParser()
    parser.add_argument('--simulator',type=Path)
    args=parser.parse_args()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful():raise SystemExit(1)
    if args.simulator:
        with tempfile.TemporaryDirectory(prefix='pqsb-sha1-public-') as directory:
            vectors=Path(directory)/'vectors.json'
            values=[bytes((17*i+n)%256 for i in range(n)) for n in range(74)]
            vectors.write_text(json.dumps([(v.hex(),hashlib.sha1(v).hexdigest()) for v in values]))
            shared=path.parent
            subprocess.run([str(args.simulator.resolve()),'-X','heapsize=512K',
                str(Path(__file__).with_name('sha1_sim.py')),str(shared),str(shared),str(vectors)],check=True)
