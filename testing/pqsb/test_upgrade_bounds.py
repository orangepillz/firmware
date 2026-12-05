"""Execute the actual header validator at Q journal boundaries."""
import ast
from pathlib import Path
import struct
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'shared'))
import sigheader as S
source = ast.parse((ROOT/'shared/utils.py').read_text())
function = next(x for x in source.body if isinstance(x,ast.FunctionDef) and x.name=='check_firmware_hdr')
namespace = {}
exec(compile(ast.Module(body=[function],type_ignores=[]),'actual-header-validator','exec'),namespace)

class UpgradeTests(unittest.TestCase):
    def check(self, model, size, supplied=None):
        flags = S.MK_Q1_OK if model=='q1' else S.MK_4_OK
        header=struct.pack(S.FWH_PY_FORMAT,S.FW_HEADER_MAGIC,bytes(8),b'test',0,size,0,flags,bytes(8),bytes(20),bytes(64))
        with patch.dict(sys.modules,version=types.SimpleNamespace(hw_label=model),ustruct=struct,
                        callgate=types.SimpleNamespace(get_highwater=lambda: bytes(8))):
            return namespace['check_firmware_hdr'](header, size if supplied is None else supplied)
    def test_q_limit_includes_signature_trailer_shape(self):
        self.assertIsNone(self.check('q1',0x140000))
        self.assertIsNone(self.check('q1',0x140000,0x140080))
        self.assertIn('PQSB journal',self.check('q1',0x141000))
        self.assertIn('PQSB journal',self.check('q1',0x140001))
        self.assertIsNotNone(self.check('q1',0x140000,0x140081))
    def test_mk4_size_unchanged(self):
        self.assertIsNone(self.check('mk4',0x141000))

if __name__=='__main__': unittest.main()
