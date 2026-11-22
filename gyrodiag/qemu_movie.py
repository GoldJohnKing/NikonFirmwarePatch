#!/usr/bin/env python3
"""Run the user-approved fixed QEMU Movie contact sequence on a fresh card."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

from gyrodiag.verify import verify_candidate
from z8prores.package import Package

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x40160000
STATE = 0xA02816000


def verify_manifest_candidate(original, candidate, report, code, entries):
    from gyrodiag.verify import target

    package = Package(candidate)
    source_package = Package(original)
    if package.modules != report['output_modules'] or source_package.modules != report['input_modules']:
        raise ValueError('package modules differ from the recorded manifest')
    old, new = source_package.eg, package.eg
    if hashlib.sha256(old).hexdigest() != 'f85e0138e2f5e660ece8560de62e0d12cb795e0e14983e50f20b61dce906c46c':
        raise ValueError('candidate source EG differs from the recorded stock image')
    if report.get('verification', {}).get('status') != 'PASS':
        raise ValueError('manifest does not record a successful independent verification')

    spans = sorted((item['offset'], item['bytes']) for item in report['edits'])
    cursor = 0
    for start, size in spans:
        if start < cursor or start + size > len(old) or old[cursor:start] != new[cursor:start]:
            raise ValueError('candidate contains an overlapping or undeclared EG edit')
        cursor = start + size
    if old[cursor:] != new[cursor:]:
        raise ValueError('candidate contains an undeclared EG tail edit')

    base = 0x40160000
    code_at = 0x40B80000
    code_offset = code_at - base
    code_end = 0x40B90000 - base
    if old[code_offset:code_end] != bytes(code_end - code_offset):
        raise ValueError('diagnostic code window was not blank in the stock EG')
    if new[code_offset:code_offset + len(code)] != code or any(new[code_offset + len(code):code_end]):
        raise ValueError('candidate code differs from its manifest or occupies the reserved tail')

    hooks = ((0x40EC06E0, 'gyro_sample_hook', bytes.fromhex('9bf2ff97'), 0x25),
             (0x40EC20D4, 'gyro_request_hook', bytes.fromhex('27f4ff97'), 0x25),
             (0x41150BA0, 'gyro_init_hook', bytes.fromhex('32feff17'), 0x05),
             (0x40D17728, 'gyro_movie_hook', bytes.fromhex('08de80d28863a0f2'), 0x05))
    if old[0x40EC06A4-base:0x40EC06A8-base] != bytes.fromhex('68324539'):
        raise ValueError('stock response-dispatch instruction differs')
    for site, name, stock, branch_kind in hooks:
        if old[site-base:site-base+len(stock)] != stock:
            raise ValueError('stock hook instruction differs: ' + name)
        if target(site, new[site-base:site-base+4]) != entries[name]:
            raise ValueError('hook target differs from manifest: ' + name)
        if struct.unpack_from('<I', new, site-base)[0] >> 26 != branch_kind:
            raise ValueError('hook branch kind differs: ' + name)
    if new[0x40D1772C-base:0x40D17730-base] != struct.pack('<I', 0xD503201F):
        raise ValueError('movie trampoline NOP is missing')

    magic_offset = 0x4B22FFF
    if any(old[0x4B21000:0x4B23000]) or new[magic_offset] != 0xA5:
        raise ValueError('diagnostic state mirror differs from manifest')
    if hashlib.sha256(code).hexdigest() != report['code_sha256']:
        raise ValueError('candidate diagnostic code differs from manifest')
    identity = report['output_identity'].encode('ascii')
    if new[0x14EAA90:0x14EAA98] != identity or new[-11:-3] != identity:
        raise ValueError('candidate firmware identity differs from manifest')
    if binascii.crc_hqx(new, 0) != 0:
        raise ValueError('candidate EG CRC is invalid')

    copy_at = 0x41184D8C - base
    first, second = struct.unpack_from('<II', new, copy_at)
    loader_end = ((first >> 5) & 65535) | (((second >> 5) & 65535) << 16)
    if not code_at + len(code) <= loader_end <= 0x40C00000 or loader_end % 0x1000:
        raise ValueError('diagnostic loader boundary does not cover the code unit')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--card', type=Path, required=True, help='new virtual-card path')
    sys.path.insert(0, str(ROOT / 'z8-qemu' / 'tools'))
    import trace_plugin
    trace_plugin.arguments(parser)
    args = parser.parse_args()
    trace_profile = trace_plugin.validate(args)
    if args.output.exists() or args.card.exists():
        raise ValueError('QEMU output and virtual card must both be new paths')
    report = json.loads(args.manifest.read_text())
    candidate = args.candidate.read_bytes()
    if hashlib.sha256(candidate).hexdigest() != report['output_sha256']:
        raise ValueError('candidate package differs from diagnostic manifest')
    eg = Package(candidate).eg
    code = eg[0x40B80000-BASE:0x40B80000-BASE+report['code_bytes']]
    entries = {name: int(value, 16) for name, value in report['entries'].items()}
    if hashlib.sha256(code).hexdigest() != report['code_sha256']:
        raise ValueError('candidate diagnostic code differs from its manifest')
    version, tag = report['output_identity'][:5], report['output_identity'][6:]
    original = args.original.read_bytes()
    if 'gyro_dispatch_trampoline' in entries:
        verify_candidate(original, candidate, code, entries, version, tag)
    else:
        verify_manifest_candidate(original, candidate, report, code, entries)
    main_image = args.candidate.parent / (args.candidate.stem + '-MAIN.bi')
    if main_image.exists():
        if main_image.read_bytes() != eg[:-2]:
            raise ValueError('existing diagnostic MAIN differs from candidate')
    else:
        main_image.write_bytes(eg[:-2])
    main_sha = hashlib.sha256(eg[:-2]).hexdigest()
    blank_card = ROOT / 'z8-qemu/.local/blank-card.raw'
    if blank_card.stat().st_size != 8 * 1024 * 1024 * 1024:
        raise ValueError('unexpected blank card size')
    args.card.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['cp', '--sparse=always', str(blank_card), str(args.card)], check=True)
    qemu_tools = ROOT / 'z8-qemu' / 'tools'
    sys.path.insert(0, str(qemu_tools))
    from gyrodiag.qemu_card import snapshot, audit
    before_files = snapshot(args.card)
    import runtime
    import full_guest
    runtime.MAIN_SHA = main_sha
    full_guest.MAIN_SHA = main_sha
    stock_guest = full_guest.Guest

    class AuditGuest(stock_guest):
        def __init__(self, *guest_args):
            super().__init__(*guest_args)
            trace_plugin.attach(self, trace_profile)

        def __exit__(self, *exc):
            try:
                raw = self.read_bytes(STATE, 0x14c)
                tail = self.read_bytes(STATE + 0x1fff, 1)
                names = ('lock', 'head', 'tail', 'sequence', 'dropped', 'active',
                         'disabled', 'io_error', 'ready', 'next_file',
                         'close_pending', 'file_fd', 'request_probe', 'sample_probe',
                         'signal_returns', 'writer_calls', 'writer_last_events',
                         'writer_bad_mask', 'writer_not_ready')
                numbers = struct.unpack_from('<11Ii7I', raw, 0x100)
                self.data['gyrodiag_state'] = dict(zip(names, numbers))
                io_names = ('last_exists_a', 'last_exists_b',
                            'last_create_a', 'last_create_b', 'open_attempts',
                            'last_write_rc', 'last_written', 'last_write_size',
                            'last_close_rc')
                io_values = struct.unpack('<4iIiIIi', self.read_bytes(STATE + 0x14c, 0x24))
                self.data['gyrodiag_state'].update(zip(io_names, io_values))
                retry_names = ('probe_pending', 'probe_written', 'probe_failed',
                               'service_deferred', 'service_started', 'writer_entered',
                               'probe_attempts_boot', 'probe_attempts_request', 'probe_attempts_reply',
                               'ready_drives', 'card_deferred')
                retry_values = struct.unpack('<11I', self.read_bytes(STATE + 0x170, 44))
                self.data['gyrodiag_state'].update(zip(retry_names, retry_values))
                counter_names = ('movie_calls', 'movie_mode1_calls', 'movie_end_calls',
                                 'last_movie_mode', 'sample_count', 'status_count',
                                 'last_sample_active', 'request_count', 'dispatch_count',
                                 'callback_count', 'pointer_mismatch_count',
                                 'dispatch_record_attempts', 'callback_probe')
                counter_values = struct.unpack('<13I', self.read_bytes(STATE + 0x19c, 52))
                self.data['gyrodiag_state'].update(zip(counter_names, counter_values))
                self.data['gyrodiag_state']['last_dispatch_signature'] = hex(
                    struct.unpack('<Q', self.read_bytes(STATE + 0x1d0, 8))[0])
                self.data['gyrodiag_state']['boot_magic'] = tail[0]
            except Exception as error:
                self.data['gyrodiag_read_error'] = str(error)
            return super().__exit__(*exc)

    full_guest.Guest = AuditGuest
    sys.argv = ['run_movie.py', '--firmware', str(main_image),
                '--mcu', str(ROOT / 'z8-qemu/.local/firmware/EX.bi'),
                '--qemu', str(ROOT / 'z8-qemu/.local/build/qemu-system-aarch64'),
                '--raw', str(ROOT / 'z8-qemu/.local/liveview.raw'),
                '--output', str(args.output), '--card', str(args.card),
                '--contacts', str(ROOT / 'z8-qemu/tools/native-movie-recording-contacts.json')]
    runpy.run_path(str(ROOT / 'z8-qemu/.local/run_movie.py'), run_name='__main__')
    result = json.loads((args.output / 'result.json').read_text())
    state = result.get('gyrodiag_state', {})
    card_audit = audit(args.card, before_files, args.output, state)
    diagnostic_files = sorted(card_audit['after'])
    diagnostic_probe_passed = card_audit['passed']
    recording_passed = (all(item.get('passed') for item in result['checks']) and
              result.get('error') is None and len(result.get('delivered_contacts', [])) == 8 and
              state.get('ready') == 0x31445947 and state.get('boot_magic') == 0xA5 and
              state.get('disabled') == 0 and state.get('io_error') == 0)
    passed = recording_passed and diagnostic_probe_passed
    print(json.dumps({'passed':passed, 'recording_passed':recording_passed,
                      'diagnostic_probe_passed':diagnostic_probe_passed,
                      'diagnostic_files':diagnostic_files,
                      'diagnostic_card_audit':card_audit,
                      'checks':len(result['checks']),
                      'delivered_contacts':len(result.get('delivered_contacts', [])),
                      'serial5_pcm_feeds':len(result.get('serial5_pcm_feeds', [])),
                      'error':result.get('error'), 'gyrodiag_state':state,
                      'gyrodiag_read_error':result.get('gyrodiag_read_error')}, indent=2))
    if not passed:
        raise SystemExit('diagnostic QEMU Movie checks failed')


if __name__ == '__main__':
    main()
