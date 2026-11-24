"""Diagnostic container, record layout and isolated hook-boundary checks."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gyrodiag import format as fmt
from gyrodiag.build import compile_code, make_eg
from gyrodiag.inspect import summarize
from gyrodiag.verify import verify_candidate
from z8prores.package import Package

FIRMWARE = ROOT.parent / 'z8-qemu/.local/firmware/Z_8_0311.bin'
MAIN_SHA = '2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853'


class RecordTests(unittest.TestCase):
    def test_writer_faults_and_deferred_probes(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'writer-test'
            subprocess.run(['clang', '-std=c11', '-O1', '-g',
                            '-fsanitize=address,undefined',
                            '-I', str(ROOT / 'tests'),
                            str(ROOT / 'tests/gyrodiag_writer_harness.c'),
                            '-o', str(binary)], check=True, capture_output=True, text=True)
            result = subprocess.run([str(binary)], check=True, capture_output=True, text=True)
            self.assertIn('fault-injection checks passed', result.stdout)

    def test_writer_uses_stock_bodyvr_event_bit(self):
        source = (ROOT / 'gyrodiag/firmware.c').read_text()
        self.assertIn('#define WRITER_EVENT 2u', source)
        self.assertIn('CREATE_TASK(s->task,writer,WRITER_EVENT,s->descriptor)', source)
        self.assertIn('RUN_TASK(s->task)', source)
        self.assertIn('events&WRITER_EVENT', source)
        self.assertEqual(source.count('SIGNAL_TASK(s->task,WRITER_EVENT)'), 3)
        self.assertNotIn('SIGNAL_TASK(s->task,1)', source)
        movie_hook = source.split('s64 gyro_movie_hook', 1)[1]
        self.assertIn('if(mode==1 && !s->disabled)', movie_hook)
        self.assertNotIn('result>=0', movie_hook)
        self.assertIn('enqueue(KIND_BOOT,0,0,0)', source)
        self.assertIn('enqueue_full(KIND_REQUEST,0,result,type,count', source)
        self.assertIn('enqueue_full(KIND_PROBE,payload', source)
        self.assertIn('enqueue_full(KIND_SAMPLE,payload,aux,status', source)
        self.assertIn('REQUEST_TRACE_INTERVAL 128u', source)
        self.assertIn('DISPATCH_RECORD_LIMIT 16u', source)
        self.assertIn('gyro_dispatch_stage_hook', source)
        self.assertIn('#define KIND_STATUS 8u', source)
        self.assertIn('SAMPLE_STATUS_INTERVAL', source)
        self.assertIn('s->file_fd<0 &&', source)
        self.assertIn('copy(s->descriptor+0x0d,(const u8 *)"GyrDiag",8)', source)
        self.assertNotIn('copy(s->descriptor+0x34,(const u8 *)"GyrDiag",8)', source)

    def test_parser_accepts_one_sample_and_rejects_truncation(self):
        self.assertEqual((fmt.HEADER.size, fmt.RECORD.size), (64, 64))
        blob = bytearray(fmt.HEADER.pack(fmt.MAGIC, 1, 64, 224,
                                         bytes.fromhex(MAIN_SHA), b'BODYVR-T3-DBG1'))
        payload = bytes(range(152))
        blob += fmt.RECORD_V1.pack(fmt.RECORD_MAGIC, 1, fmt.SAMPLE, 7, 4, 0x301,
                                   2, 123456, 999999, 24000000, len(payload), 0,
                                   bytes(8)) + payload + bytes(8)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'sample.bin'
            path.write_bytes(blob)
            parsed = fmt.read(path)
            self.assertEqual(parsed['stock_main_sha256'], MAIN_SHA)
            self.assertEqual(parsed['label'], 'BODYVR-T3-DBG1')
            self.assertEqual(parsed['format_version'], 1)
            self.assertEqual(len(parsed['records']), 1)
            self.assertEqual(parsed['records'][0].payload, payload)
            path.write_bytes(blob[:-1])
            with self.assertRaisesRegex(ValueError, 'truncated'):
                fmt.read(path)

    def test_stage_probe_records_remain_distinct_from_movie_samples(self):
        head = fmt.HEADER.pack(fmt.MAGIC, fmt.VERSION, 64, 224,
                                         bytes.fromhex(MAIN_SHA), b'BODYVR-T3-DBG2')

        def record(kind, sequence, payload=b'', aux=0):
            slot = 0 if kind == fmt.PROBE else 0xffffffff
            meta = fmt.RECORD_V2.pack(fmt.RECORD_MAGIC, fmt.VERSION, kind,
                                   sequence, slot, 0, 0, 0, 1000, 24000000,
                                   len(payload), aux, sequence + 10, 0x03B8B040)
            return meta + payload + bytes(fmt.RECORD_BYTES - len(meta) - len(payload))

        payload = bytes(range(fmt.PAYLOAD_BYTES))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'stages.bin'
            path.write_bytes(head + record(fmt.BOOT, 0) +
                             record(fmt.REQUEST, 1, aux=1) +
                             record(fmt.PROBE, 2, payload, aux=0x3b8b040) +
                             record(fmt.STATUS, 3, aux=7) +
                             record(fmt.DISPATCH, 4, aux=0x3b8b040) +
                             record(fmt.CALLBACK, 5, aux=0x3b8b040) +
                             record(fmt.REQUEST_TRACE, 6, aux=1))
            result = summarize(path)
            self.assertEqual((result['boot_probes'], result['request_probes'],
                              result['reply_probes'], result['samples']),
                             (1, [1], 1, 0))
            self.assertEqual(result['reply_probe_payloads'], 1)
            self.assertEqual(result['status_records'], 1)
            self.assertEqual(result['status_markers'][0]['movie_hook_calls'], 7)
            self.assertEqual(result['dispatch_records'][0]['count'], 14)
            self.assertEqual(result['callback_records'][0]['pointer_low32'], 0x03B8B040)
            self.assertEqual(result['request_trace_counts'], [11, 16])
            self.assertEqual(len(result['uncalibrated_channel_ranges']), 3)


class BuildTests(unittest.TestCase):
    @unittest.skipUnless(FIRMWARE.is_file(), 'official firmware fixture absent')
    def test_isolated_hooks_and_manifest_shape(self):
        original = FIRMWARE.read_bytes()
        stock = Package(original).eg
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

        def instruction(address):
            offset = address - 0x40160000
            return next(md.disasm(stock[offset:offset + 4], address))

        self.assertEqual((instruction(0x41150490).mnemonic,
                          instruction(0x41150490).op_str), ('mov', 'w2, #2'))
        self.assertEqual((instruction(0x40c0023c).mnemonic,
                          instruction(0x40c0023c).op_str),
                         ('str', 'w21, [x20, #0x50]'))
        self.assertEqual((instruction(0x40c00278).mnemonic,
                          instruction(0x40c00278).op_str),
                         ('ldr', 'w1, [x19, #0x50]'))
        self.assertEqual((instruction(0x40c00228).mnemonic,
                          instruction(0x40c00228).op_str),
                         ('add', 'x1, x19, #0xd'))
        self.assertEqual((instruction(0x40c00260).mnemonic,
                          instruction(0x40c00260).op_str),
                         ('b', '#0x40d2d498'))
        self.assertEqual((instruction(0x40c00298).mnemonic,
                          instruction(0x40c00298).op_str), ('mov', 'x1, x0'))
        self.assertEqual((instruction(0x40c0029c).mnemonic,
                          instruction(0x40c0029c).op_str),
                         ('b', '#0x40d2d5cc'))
        self.assertEqual((instruction(0x411504fc).mnemonic,
                          instruction(0x411504fc).op_str),
                         ('tbz', 'w0, #1, #0x41150884'))
        self.assertEqual((instruction(0x40EC06A4).mnemonic,
                          instruction(0x40EC06A4).op_str),
                         ('ldrb', 'w8, [x19, #0x14c]'))
        self.assertEqual(struct.unpack_from('<I', Package(original).eg,
                                            0x411504FC - 0x40160000)[0],
                         0x36081C40)
        package = Package(original)
        code, entries, sections, _ = compile_code('clang')
        self.assertLess(len(code), 0x10000)
        self.assertEqual(entries['gyro_dispatch_trampoline'], 0x40B80000)
        self.assertGreater(entries['gyro_sample_hook'], 0x40B80000)
        self.assertIn('gyro_request_hook', entries)
        self.assertIn('gyro_dispatch_stage_hook', entries)
        self.assertIn('gyro_dispatch_resume', entries)
        trampoline = code[:entries['gyro_dispatch_resume'] - 0x40B80000 + 4]
        instructions = list(md.disasm(trampoline, entries['gyro_dispatch_trampoline']))
        mnemonics = [item.mnemonic for item in instructions]
        self.assertEqual(mnemonics.count('stp'), 10)
        self.assertEqual(mnemonics.count('ldp'), 10)
        self.assertIn('mrs', mnemonics)
        self.assertIn('msr', mnemonics)
        self.assertEqual(mnemonics[-2:], ['ldrb', 'b'])
        self.assertEqual(instructions[-1].op_str, '#0x40ec06a8')
        self.assertEqual([s['name'] for s in sections if not s['executable']],
                         ['.rodata.cst16', '.rodata'])
        header = fmt.HEADER.pack(fmt.MAGIC, fmt.VERSION, 64, 224,
                                 bytes.fromhex(MAIN_SHA), b'BODYVR-T3-DBG4')
        self.assertIn(header, code)
        self.assertIn(b'A:\\Z8GYR00.BIN', code)
        eg, loader, edits = make_eg(package.eg, code, entries, '00.01', 't0')
        self.assertGreaterEqual(int(loader['end'], 16), 0x40B80000 + len(code))
        self.assertEqual(eg[0x4B22FFF], 0xA5)
        self.assertEqual(hashlib.sha256(eg).digest_size, 32)
        self.assertEqual(len(edits), 12)
        packet, _ = package.replace_eg(eg, 'eg2070_0001t0.bi')
        self.assertEqual(verify_candidate(original, packet, code, entries, '00.01', 't0')['status'],
                         'PASS')

    @unittest.skipUnless(FIRMWARE.is_file(), 'official firmware fixture absent')
    def test_h9_identity_build_smoke(self):
        """The h9 diagnostic identity builds and verifies end to end."""
        original = FIRMWARE.read_bytes()
        package = Package(original)
        code, entries, _, _ = compile_code('clang')
        self.assertLess(len(code), 0x10000)
        eg, loader, edits = make_eg(package.eg, code, entries, '04.08', 'h9')
        self.assertGreaterEqual(int(loader['end'], 16), 0x40B80000 + len(code))
        identity = b'04.08.h9'
        self.assertEqual(eg[0x14EAA90:0x14EAA90 + len(identity)], identity)
        self.assertEqual(eg[len(eg) - 11:len(eg) - 11 + len(identity)],
                         identity)
        self.assertEqual(len(edits), 12)
        packet, _ = package.replace_eg(eg, 'eg2070_0408h9.bi')
        self.assertEqual(verify_candidate(original, packet, code, entries, '04.08', 'h9')['status'],
                         'PASS')


if __name__ == '__main__':
    unittest.main()
