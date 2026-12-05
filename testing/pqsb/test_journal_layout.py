"""Q reservation regression tests, including actual ARM linker boundary checks.

These tests do not model physical flash ECC or prove hardware durability.
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LAYOUT = ROOT / 'stm32/COLDCARD_Q1/layout.ld'


def regions(path):
    text = path.read_text()
    found = {}
    for name, origin, size, unit in re.findall(r'(\w+)\s*\([^)]*\)\s*:\s*ORIGIN\s*=\s*(0x[0-9a-fA-F]+),\s*LENGTH\s*=\s*(\d+)(K?)', text):
        found[name] = (int(origin, 16), int(size) * (1024 if unit else 1))
    return found


class JournalLayoutTests(unittest.TestCase):
    def test_q_only_reservation_does_not_move_settings(self):
        self.assertFalse(LAYOUT.is_symlink())
        q, mk4 = regions(LAYOUT), regions(ROOT / 'stm32/COLDCARD_MK4/layout.ld')
        self.assertEqual(q['FLASH_FS'], (0x08180000, 512 * 1024))
        self.assertEqual(q['FLASH_FS'], mk4['FLASH_FS'])
        self.assertEqual(q['FLASH_ISR'], mk4['FLASH_ISR'])
        self.assertEqual(q['FLASH_TEXT'], (0x08024000, 1264 * 1024))
        self.assertEqual(mk4['FLASH_TEXT'], (0x08024000, 1392 * 1024))
        self.assertEqual(q['PQSB_JOURNAL'], (0x08160000, 128 * 1024))
        self.assertEqual(sum(q['FLASH_TEXT']), q['PQSB_JOURNAL'][0])
        self.assertEqual(sum(q['PQSB_JOURNAL']), q['FLASH_FS'][0])
        self.assertEqual(q['PQSB_JOURNAL'][0] - q['FLASH_ISR'][0], 0x140000)
        self.assertNotRegex(LAYOUT.read_text(), r'>\s*PQSB_JOURNAL')

    def test_module_constants_and_board_guard_agree(self):
        source = (ROOT / 'stm32/pqsb_journal/module.c').read_text()
        for name, expected in [('JOURNAL_START', 0x08160000), ('JOURNAL_END', 0x08180000), ('SLOT_SIZE', 65536), ('MARKER_SIZE', 8)]:
            value = re.search(r'#define ' + name + r' \((0x[0-9a-f]+|\d+)u\)', source)[1]
            self.assertEqual(int(value, 0), expected)
        make = (ROOT / 'stm32/pqsb_journal/micropython.mk').read_text()
        self.assertIn('ifeq ($(BOARD),COLDCARD_Q1)', make)
        self.assertEqual((ROOT / 'external/c-modules/pqsb-journal').resolve(), ROOT / 'stm32/pqsb_journal')
        self.assertIn('volatile const uint8_t *source', source)
        self.assertNotIn('storage_flush(', source)
        self.assertNotIn('flash_bdev_read', source)

    def test_compiled_native_range_checks(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('C compiler required for native bounds check')
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            source = folder / 'bounds.c'
            source.write_text('''
#include <assert.h>
#include <stdint.h>
#include "bounds.h"
int main(void) {
 assert(pqsb_journal_valid_range(0,65536));
 assert(pqsb_journal_valid_range(65528,8));
 assert(pqsb_journal_valid_range(0,32));
 assert(pqsb_journal_valid_range(65535,1));
 assert(!pqsb_journal_valid_range(-1,1));
 assert(!pqsb_journal_valid_range(0,-1));
 assert(!pqsb_journal_valid_range(0,0));
 assert(!pqsb_journal_valid_range(65536,1));
 assert(!pqsb_journal_valid_range(65528,9));
 assert(!pqsb_journal_valid_range(1,65536));
 assert(!pqsb_journal_valid_range(INT64_MAX,1));
 assert(!pqsb_journal_valid_range(1,INT64_MAX));
 assert(!pqsb_journal_valid_range(INT64_MIN,INT64_MIN));
 return 0;
}
''')
            executable = folder / 'bounds'
            subprocess.run([compiler, '-std=c99', '-Wall', '-Wextra', '-Werror', '-I',
                            str(ROOT / 'stm32/pqsb_journal'), str(source), '-o', str(executable)], check=True, capture_output=True)
            subprocess.run([str(executable)], check=True, capture_output=True)

    def test_compiled_compact_image_validation_and_expansion(self):
        compiler = shutil.which('cc')
        if not compiler:
            self.skipTest('C compiler required for compact transport check')
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            source = folder / 'compact.c'
            source.write_text(r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "compact.h"
static uint8_t source[65536], expanded[65536];
static void header(uint32_t payload) {
 memcpy(source,"PQSBJNL1",8);
 source[24]=payload>>24; source[25]=payload>>16;
 source[26]=payload>>8; source[27]=payload;
 memset(source+28,0,4);
}
int main(void) {
 const uint32_t sizes[]={2,3,7,8,9,15,16,17,255,256,257,32768,65463,65464};
 for (size_t c=0;c<sizeof(sizes)/sizeof(sizes[0]);++c) {
  uint32_t payload=sizes[c]; size_t length=64+payload;
  for (size_t i=0;i<sizeof(source);++i) source[i]=(uint8_t)(i*31+7);
  header(payload);
  assert(pqsb_journal_valid_compact(source,length));
  memset(expanded,255,sizeof(expanded)); memcpy(expanded,source,length);
  memcpy(expanded+65528,"PQSBOK01",8);
  /* Every aligned program unit, including mixed payload/padding boundaries. */
  for (size_t offset=0;offset<65536;offset+=8) {
   uint64_t word;
   for (size_t i=0;i<8;++i) ((uint8_t *)&word)[i]=pqsb_journal_expected(source,length,offset+i);
   assert(!memcmp(&word,expanded+offset,8));
  }
  for (size_t i=0;i<65536;++i) {
   assert(pqsb_journal_expected(expanded,65536,i)==expanded[i]);
   assert(pqsb_journal_expected(NULL,0,i)==255);
  }
  assert(!pqsb_journal_valid_compact(source,length-1));
  assert(!pqsb_journal_valid_compact(source,length+1));
  for (size_t i=28;i<32;++i) {
   source[i]=1; assert(!pqsb_journal_valid_compact(source,length)); source[i]=0;
  }
  memcpy(source,"PQSBINT1",8); assert(!pqsb_journal_valid_compact(source,length));
 }
 header(0); assert(!pqsb_journal_valid_compact(source,64));
 header(1); assert(!pqsb_journal_valid_compact(source,65));
 header(65465); assert(!pqsb_journal_valid_compact(source,65529));
 header(UINT32_MAX); assert(!pqsb_journal_valid_compact(source,66));
 assert(!pqsb_journal_valid_compact(NULL,0));
 return 0;
}
''')
            executable = folder / 'compact'
            subprocess.run([compiler, '-std=c99', '-Wall', '-Wextra', '-Werror', '-I',
                            str(ROOT / 'stm32/pqsb_journal'), str(source), '-o', str(executable)], check=True, capture_output=True)
            subprocess.run([str(executable)], check=True, capture_output=True)

    def test_actual_arm_linker_rejects_overlap(self):
        assembler = shutil.which('arm-none-eabi-as')
        linker = shutil.which('arm-none-eabi-ld')
        if not assembler or not linker:
            self.skipTest('ARM binutils required for actual linker check')
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            script = folder / 'test.ld'
            script.write_text(LAYOUT.read_text() + '''
_estack_reserve = 0;
_ebss = ORIGIN(RAM);
SECTIONS {
 .text : { Reset_Handler = .; *(.text) } > FLASH_TEXT
 .data : { *(.data) } > RAM AT> FLASH_TEXT
}
''')
            for size, data_size, good in [(1264 * 1024, 0, True), (1264 * 1024 + 1, 0, False), (1264 * 1024, 8, False)]:
                asm = folder / 'input.s'
                asm.write_text(f'.section .text\n.space {size}\n.section .data\n.space {data_size}\n')
                subprocess.run([assembler, str(asm), '-o', str(folder/'input.o')], check=True, capture_output=True)
                result = subprocess.run([linker, '-T', str(script), str(folder/'input.o'), '-o', str(folder/'out.elf')], capture_output=True)
                self.assertEqual(result.returncode == 0, good, result.stderr.decode())


if __name__ == '__main__': unittest.main()
