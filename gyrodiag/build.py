#!/usr/bin/env python3
"""Build an isolated Z8 C3.11 Body VR diagnostic firmware from official input."""
import argparse
import binascii
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from z8patch.image import Image, BASE, branch, data_off
from z8patch.linker import link
from z8patch.contract import assert_no_cross_region_pointers
from z8prores.package import Package, require, require_official_input, sha
from z8prores.patcher import public_words
from gyrodiag.verify import verify_candidate
from gyrodiag.census import assert_no_stock_refs

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).with_name('firmware.c')
CODE_AT, CODE_END = 0x40B80000, 0x40B90000
DISPATCH_SITE, SAMPLE_SITE = 0x40EC06A4, 0x40EC06E0
INIT_SITE, MOVIE_SITE = 0x41150BA0, 0x40D17728
REQUEST_SITE = 0x40EC20D4
STATE_VA, STATE_SIZE = 0xA02816000, 0x2000
STATE_IMAGE = 0x4B21000
MAGIC_IMAGE = STATE_IMAGE + STATE_SIZE - 1
FLAGS = ('--target=aarch64-none-elf', '-O2', '-ffreestanding', '-fno-builtin',
         '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
         '-mgeneral-regs-only', '-mstrict-align', '-Wall', '-Wextra', '-Werror')


def compile_code(compiler):
    require('.org' not in SOURCE.read_text(), 'diagnostic unit cannot use .org')
    with tempfile.TemporaryDirectory(prefix='z8-gyrodiag-') as folder:
        obj = Path(folder) / 'firmware.o'
        command = [compiler, *FLAGS, '-c', str(SOURCE), '-o', str(obj)]
        result = subprocess.run(command, capture_output=True, text=True)
        require(result.returncode == 0, 'diagnostic compiler failed: ' + result.stderr[-4000:])
        code, sections, symbols, relocations = link(obj.read_bytes(), CODE_AT, CODE_END,
                                                    'gyro_dispatch_trampoline')
    resume = int(symbols['gyro_dispatch_resume']['va'], 16)
    resume_offset = resume - CODE_AT
    require(code[resume_offset:resume_offset + 4] == bytes.fromhex('1f2003d5'),
            'dispatcher resume marker changed')
    code = bytearray(code)
    code[resume_offset:resume_offset + 4] = branch(resume, 0x40EC06A8)
    code = bytes(code)
    entries = {name: int(symbols[name]['va'], 16)
               for name in ('gyro_sample_hook', 'gyro_init_hook', 'gyro_movie_hook',
                            'gyro_request_hook', 'gyro_dispatch_trampoline',
                            'gyro_dispatch_stage_hook', 'gyro_dispatch_resume')}
    require(all(CODE_AT <= entry < CODE_AT + len(code) for entry in entries.values()),
            'diagnostic entry escaped its unit')
    return code, entries, sections, relocations


def make_eg(stock, code, entries, version, tag):
    require(len(stock) == 81807711, 'wrong EG size')
    require(re.fullmatch(r'\d\d\.\d\d', version) and re.fullmatch(r'[a-z]\d', tag),
            'identity must be NN.NN and lowercase-letter/digit tag')
    require(data_off(STATE_VA) == STATE_IMAGE and
            not any(stock[STATE_IMAGE:STATE_IMAGE + STATE_SIZE]),
            'diagnostic data mirror window is not blank in stock')
    require(not any(stock[CODE_AT - BASE:CODE_END - BASE]),
            'diagnostic text window is not blank in stock')
    require(struct.unpack_from('<I', stock, 0x41150490 - BASE)[0] == 0x321F03E2,
            'stock Body VR task registration no longer uses event mask 2')
    assert_no_stock_refs(stock)
    img = Image(stock)
    img.put(DISPATCH_SITE, branch(DISPATCH_SITE, entries['gyro_dispatch_trampoline']),
            'Body VR response dispatcher: record state before original status/type checks',
            expect=bytes.fromhex('68324539'))
    img.put(SAMPLE_SITE, branch(SAMPLE_SITE, entries['gyro_sample_hook'], link=True),
            'successful Body VR type-3 response: copy before original history update',
            expect=bytes.fromhex('9bf2ff97'))
    img.put(REQUEST_SITE, branch(REQUEST_SITE, entries['gyro_request_hook'], link=True),
            'Body VR request submission: record first type-3 attempt and return',
            expect=bytes.fromhex('27f4ff97'))
    img.put(INIT_SITE, branch(INIT_SITE, entries['gyro_init_hook']),
            'Body VR service init: start an independent diagnostic writer task',
            expect=bytes.fromhex('32feff17'))
    img.put(MOVIE_SITE, branch(MOVIE_SITE, entries['gyro_movie_hook']) +
            struct.pack('<I', 0xD503201F),
            'recording file-open trampoline: log MAIN-side movie boundaries',
            expect=bytes.fromhex('08de80d28863a0f2'))
    img.put(CODE_AT, code, 'Body VR diagnostic code and read-only constants', expect_zero=True)
    img.put(MAGIC_IMAGE, bytes((0xA5,)), 'boot-copied diagnostic state witness',
            offset=True, expect=bytes(1))
    end = (CODE_AT + len(code) + 0xfff) & ~0xfff
    require(end <= CODE_END, 'diagnostic loader boundary exceeds reserved cave')
    boundary = struct.pack('<II', 0xD2800008 | ((end & 65535) << 5),
                           0xF2A00008 | ((end >> 16) << 5))
    img.put(0x41184D8C, boundary, 'diagnostic text loader copy boundary',
            expect=bytes.fromhex('081e9fd26811a8f2'))
    loader_info = {'end': hex(end)}
    identity = (version + '.' + tag).encode('ascii')
    for offset, raw, label in ((0xEB29FC, public_words(version), 'public version'),
                               (0x14EAA90, identity, 'runtime identity'),
                               (len(stock) - 11, identity, 'trailer identity')):
        img.put(offset, raw, label, offset=True)
    img.put(len(stock) - 2, binascii.crc_hqx(img.new[:-2], 0).to_bytes(2, 'big'),
            'EG CRC16', offset=True)
    assert_no_cross_region_pointers(
        img.edits, [('gyrodiag', CODE_AT, CODE_AT + len(code), entries)])
    require(binascii.crc_hqx(img.new, 0) == 0, 'diagnostic EG CRC invalid')
    return bytes(img.new), loader_info, [dict(offset=e['offset'], bytes=len(e['new']),
                                            purpose=e['purpose']) for e in img.edits]


def build(input_path, output, version, tag, compiler):
    require(not output.exists(), 'output directory already exists')
    source = input_path.read_bytes()
    require_official_input(source)
    package = Package(source)
    code, entries, sections, relocations = compile_code(compiler)
    eg, loader_info, edits = make_eg(package.eg, code, entries, version, tag)
    module = 'eg2070_' + version.replace('.', '') + tag + '.bi'
    candidate, checked = package.replace_eg(eg, module)
    report = verify_candidate(source, candidate, code, entries, version, tag)
    require(report['status'] == 'PASS', 'independent diagnostic verification failed')
    name = 'Z_8_' + version.replace('.', '') + '.bin'
    output.mkdir(parents=True, exist_ok=False)
    destination = output / name
    with destination.open('xb') as stream:
        stream.write(candidate)
        stream.flush()
        os.fsync(stream.fileno())
    require(sha(destination.read_bytes()) == sha(candidate), 'output readback mismatch')
    manifest = dict(status='BUILT_OFFLINE_VERIFIED', purpose='uncalibrated Body VR type-3 diagnostic only',
                    input_sha256=sha(source), output_sha256=sha(candidate),
                    stock_main_sha256='2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853',
                    output_filename=name, output_identity=version + '.' + tag,
                    code_source_sha256=sha(SOURCE.read_bytes()), code_sha256=sha(code),
                    code_bytes=len(code), cave=[hex(CODE_AT), hex(CODE_AT + len(code))],
                    state_window=[hex(STATE_VA), hex(STATE_VA + STATE_SIZE)],
                    entries={key: hex(value) for key, value in entries.items()},
                    sections=sections, relocations=relocations,
                    loader=loader_info, edits=edits, verification=report,
                    input_modules=package.modules, output_modules=checked.modules,
                    camera_sampling_validated=False, gyroflow_gcsv_produced=False)
    (output / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
    (output / 'SHA256SUMS.txt').write_text(sha(candidate) + '  ' + name + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('firmware', type=Path, help='official complete Z8 C3.11 update')
    parser.add_argument('--output', type=Path, required=True, help='new directory')
    parser.add_argument('--version', required=True, help='NN.NN; use 00.xx for offline tests')
    parser.add_argument('--tag', required=True, help='lowercase letter plus digit')
    parser.add_argument('--compiler', default='clang')
    args = parser.parse_args()
    result = build(args.firmware, args.output, args.version, args.tag, args.compiler)
    print(json.dumps({key: result[key] for key in ('status', 'output_filename',
                                                  'output_sha256', 'output_identity')}, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit('ERROR: ' + str(error))
