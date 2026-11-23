#!/usr/bin/env python3
"""QEMU-only known-byte capture test; never produces a flashable package."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from gyrodiag import format as fmt
from gyrodiag.build import FLAGS, SOURCE
from gyrodiag.verify import verify_candidate
from z8patch.image import branch
from z8patch.linker import link
from z8prores.package import Package

ROOT = Path(__file__).resolve().parents[2]
STATE = 0xA02816000
CODE_AT, CODE_END = 0x40B80000, 0x40B90000
# Guest instruction fetch at or above this address translates to zeros at
# runtime (the h8 synthetic crash root cause), so the diagnostic code plus the
# QEMU-only fixture must end at or below it.
RUNTIME_CODE_CEILING = 0x40B82000
INIT_SITE = 0x41150BA0


def digest(data):
    return hashlib.sha256(data).hexdigest()


def expected_payload(index):
    data = bytearray((index * 17 + offset * 3 + 29) & 255 for offset in range(0x98))
    data[:8] = b'QEMUTEST'
    struct.pack_into('<I', data, 8, index)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--card', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.card.exists():
        raise ValueError('output and card paths must be new')
    manifest = json.loads(args.manifest.read_text())
    candidate = args.candidate.read_bytes()
    if (digest(SOURCE.read_bytes()) != manifest['code_source_sha256'] or
            digest(candidate) != manifest['output_sha256']):
        raise ValueError('diagnostic source or package differs from the manifest')
    folder = args.output.with_name(args.output.name + '-fixture')
    folder.mkdir(parents=True, exist_ok=False)
    obj = folder / 'diagnostic.o'
    subprocess.run(['clang', *FLAGS, '-c', str(SOURCE), '-o', str(obj)], check=True)
    code, _, symbols, _ = link(obj.read_bytes(), CODE_AT, CODE_END,
                                'gyro_dispatch_trampoline')
    resume = int(symbols['gyro_dispatch_resume']['va'], 16)
    resume_offset = resume - CODE_AT
    if code[resume_offset:resume_offset + 4] != bytes.fromhex('1f2003d5'):
        raise ValueError('dispatcher resume marker changed')
    code = bytearray(code)
    code[resume_offset:resume_offset + 4] = branch(resume, 0x40EC06A8)
    code = bytes(code)
    eg = Package(candidate).eg
    if code != eg[CODE_AT - 0x40160000:CODE_AT - 0x40160000 + len(code)]:
        raise ValueError('compiled bytes differ from candidate')
    entries = {name: int(value, 16) for name, value in manifest['entries'].items()}
    version, tag = manifest['output_identity'][:5], manifest['output_identity'][6:]
    verify_candidate(args.original.read_bytes(), candidate, code, entries, version, tag)
    # 256-byte alignment keeps the fixture on the page that still maps at
    # runtime; 4096-byte alignment jumped it to 0x40B82000, where guest fetch
    # reads zeros and the camera faults (h8 crash, task GyrTest).
    fixture_code_at = (CODE_AT + len(code) + 0xff) & ~0xff
    if fixture_code_at >= CODE_END:
        raise ValueError('no room remains for the QEMU-only fixture')
    fixture_source = Path(__file__).with_name('qemu_samples_fixture.c')
    fixture_obj = folder / 'fixture.o'
    definitions = [f'-DH6_INIT={symbols["gyro_init_hook"]["va"]}ul',
                   f'-DH6_CAPTURE={symbols["gyro_sample_hook"]["va"]}ul',
                   f'-DH6_DISPATCH={symbols["gyro_dispatch_stage_hook"]["va"]}ul',
                   f'-DH6_ENQUEUE={symbols["enqueue"]["va"]}ul']
    subprocess.run(['clang', *FLAGS, *definitions, '-c', str(fixture_source),
                    '-o', str(fixture_obj)], check=True)
    fixture, _, _, _ = link(fixture_obj.read_bytes(), fixture_code_at, CODE_END,
                            'qemu_samples_entry')
    assert fixture_code_at >= CODE_AT + len(code)
    if fixture_code_at + len(fixture) > RUNTIME_CODE_CEILING:
        raise ValueError('diagnostic code plus QEMU-only fixture would end past '
                         'the runtime code mapping ceiling 0x%x; guest fetches '
                         'above it read as zeros and fault'
                         % RUNTIME_CODE_CEILING)
    assert not any(eg[fixture_code_at - 0x40160000:
                      fixture_code_at - 0x40160000 + len(fixture)])
    fixture_path = folder / 'QEMU-ONLY-fixture.bin'
    fixture_path.write_bytes(fixture)
    shutil.copy2(fixture_source, folder / fixture_source.name)
    subprocess.run(['cp', '--sparse=always', str(ROOT / 'z8-qemu/.local/blank-card.raw'),
                    str(args.card)], check=True)
    sys.path.insert(0, str(ROOT / 'z8-qemu/tools'))
    import full_guest
    original_guest = full_guest.Guest
    replacement = branch(INIT_SITE, fixture_code_at)

    class FixtureGuest(original_guest):
        def __enter__(self):
            self.data['ram_patches'] += [
                {'address': hex(INIT_SITE), 'before': eg[INIT_SITE - 0x40160000:
                 INIT_SITE - 0x40160000 + 4].hex(), 'after': replacement.hex(),
                    'purpose': 'QEMU-only producer registration after unmodified diagnostic init'},
                {'address': hex(fixture_code_at), 'bytes': len(fixture),
                 'sha256': digest(fixture), 'purpose': 'QEMU-only producer code'}]
            self.data['synthetic_gyro_fixture'] = {
                'physical_sensor': False, 'samples_expected': 64,
                'dispatch_transitions_expected': '1-16 records, one per signature change',
                'packet_bytes': 0x98, 'source_sha256': digest(fixture_source.read_bytes()),
                'bypassed': ['Body VR request and transport',
                             'natural successful-response dispatch',
                             'natural movie-boundary dispatch'],
                'exercised': ['unmodified diagnostic dispatcher and sample hooks',
                              'queue copy before receive-buffer reuse',
                              'RTOS event scheduling and independent writer',
                              'stock file APIs and persistent virtual card']}
            result = super().__enter__()
            self.qmp.command('qom-set', path='/machine',
                             property='ramdmp-load-model', value=True)
            self.data['synthetic_gyro_fixture']['ramdmp_load_model'] = {
                'enabled': True,
                'scope': 'zero only for the stock RAMDMP register-copy load at 0x40c07c24'}
            # MAIN is loaded and all CPUs are still paused. Debugger writes
            # can install the fixture in this read-only ROM mapping; normal
            # qtest bus writes are ignored there.
            try:
                self.rsp('qSupported:multiprocess+', expect_ok=False)
                attached = self.rsp('vAttach;3', expect_ok=False, accept_stop=True)
                if not attached.startswith(('T', 'S')):
                    raise ValueError('could not attach the A53 debug process: ' + attached)
                self.rsp('Hgp3.1')
                self.rsp(f'M{fixture_code_at:x},{len(fixture):x}:{fixture.hex()}')
                self.rsp(f'M{INIT_SITE:x},4:{replacement.hex()}')
                if self.read_bytes(fixture_code_at, len(fixture)) != fixture or self.read_bytes(
                        INIT_SITE, 4) != replacement:
                    raise ValueError('QEMU-only runtime fixture did not install')
            except BaseException as error:
                self.__exit__(type(error), error, error.__traceback__)
                raise
            return result

        def __exit__(self, *exc):
            try:
                self.data['synthetic_gyro_fixture']['ramdmp_load_state'] = json.loads(
                    self.qmp.command('qom-get', path='/machine',
                                     property='ramdmp-load-state'))
                status, produced, failed = struct.unpack('<III', self.read_bytes(
                    STATE + 0x1ec0, 12))
                self.data['synthetic_gyro_fixture'].update(
                    status=status, produced=produced, failed=failed,
                    capture_code_unchanged=self.read_bytes(CODE_AT, len(code)) == code)
            except Exception as error:
                self.data.setdefault('synthetic_gyro_fixture', {})['read_error'] = str(error)
            return super().__exit__(*exc)

    full_guest.Guest = FixtureGuest
    from gyrodiag import qemu_boot
    sys.argv = ['qemu_boot', '--original', str(args.original),
                '--candidate', str(args.candidate), '--manifest', str(args.manifest),
                '--output', str(args.output), '--card', str(args.card), '--port', '0',
                '--virtual-seconds', '20', '--wall-seconds', '300']
    qemu_boot_passed = True
    try:
        qemu_boot.main()
    except SystemExit as error:
        qemu_boot_passed = error.code in (None, 0)
    audit_capture(args.output, manifest, qemu_boot_passed)


def audit_capture(output, manifest, qemu_boot_passed):
    result = json.loads((output / 'result.json').read_text())
    captures = [(path, fmt.read(path)) for path in sorted(output.glob('Z8GYR*.BIN'))]
    rows = [row for _, capture in captures for row in capture['records']]
    samples = [row for row in rows if row.kind == fmt.SAMPLE]
    probes = [row for row in rows if row.kind == fmt.PROBE]
    dispatches = [row for row in rows if row.kind == fmt.DISPATCH]
    streams = [(path, capture) for path, capture in captures
               if any(row.kind == fmt.SAMPLE for row in capture['records'])]
    fixture_state = result['synthetic_gyro_fixture']
    state = result['gyrodiag_state']
    checks = {
        'qemu_boot_passed': qemu_boot_passed,
        'fixture_finished': fixture_state.get('status') == 5 and
                            fixture_state.get('produced') == 64 and fixture_state.get('failed') == 0,
        'capture_code_unchanged': fixture_state.get('capture_code_unchanged') is True,
        'one_closed_sample_stream': len(streams) == 1 and state['file_fd'] == -1,
        'all_64_payloads_match': len(samples) == 64 and all(
            row.payload == expected_payload(index) for index, row in enumerate(samples)),
        'first_reply_probe_matches': len(probes) == 1 and probes[0].payload == expected_payload(0),
        # Natural boot dispatch traffic varies per run, so the v2 dispatch
        # records are checked semantically instead of against a fixed list:
        # the firmware (gyro_dispatch_stage_hook) enqueues one record only when
        # the signature (response pointer, status) changes, capped at
        # DISPATCH_RECORD_LIMIT = 16. Each record must be a distinct dispatch
        # event (strictly increasing trace_count) written in enqueue order
        # (strictly increasing global sequence).
        'dispatch_transitions_recorded_once': 1 <= len(dispatches) <= 16 and
            all(((a.trace_value << 32) | a.status) !=
                ((b.trace_value << 32) | b.status)
                for a, b in zip(dispatches, dispatches[1:])) and
            all(a.trace_count < b.trace_count
                for a, b in zip(dispatches, dispatches[1:])) and
            all(a.sequence < b.sequence
                for a, b in zip(dispatches, dispatches[1:])),
        'stream_without_movie_marker': sum(row.kind == fmt.MOVIE_OPEN for row in rows) == 0 and
                                       sum(row.kind == fmt.MOVIE_CLOSE for row in rows) == 1,
        'global_sequence_complete': sorted(row.sequence for row in rows) ==
                                    list(range(len(rows))),
        'sample_times_monotonic': all(a.request_time_div24 < b.request_time_div24
                                     for a, b in zip(samples, samples[1:])),
        'sample_metadata': all(row.status == 0x301 and row.cntfrq == 24000000 and
                               0 <= row.slot < 8 and row.completion_cntpct >=
                               row.request_time_div24 * 24 and
                               not (row.aux & 0x80000000) for row in samples),
        'periodic_status_records': len([row for row in rows if row.kind == fmt.STATUS]) == 2,
        'movie_hook_not_required': state.get('movie_calls') == 0 and
                                   state.get('sample_count') == 64 and
                                   state.get('status_count') == 2 and
                                   state.get('dispatch_count') >= 69 and
                                   state.get('callback_count') == 64 and
                                   1 <= state.get('dispatch_record_attempts', 0) <= 16,
        'queue_drained_no_errors': state['head'] == state['tail'] and all(
            state[key] == 0 for key in ('dropped', 'io_error', 'disabled', 'probe_pending', 'probe_failed')),
        'original_model_checks_passed': all(row['passed'] for row in result['checks']) and
                                        result['error'] is None,
    }
    report = {'status': 'SYNTHETIC_CAPTURE_PASS' if all(checks.values()) else 'FAILED',
              'package_identity': manifest['output_identity'],
              'package_sha256': manifest['output_sha256'], 'checks': checks,
              'qemu_boot_passed': qemu_boot_passed,
              'fixture': fixture_state, 'model_checks': len(result['checks']),
              'diagnostic_state': state,
              'files': [{'name': path.name, 'bytes': path.stat().st_size,
                         'sha256': digest(path.read_bytes()), 'records': len(capture['records']),
                         'samples': sum(row.kind == fmt.SAMPLE for row in capture['records'])}
                        for path, capture in captures],
              'real_sensor_data_validated': False,
              'natural_movie_boundaries_validated': False,
              'protocol_transport_validated': False,
              'scope': 'Known synthetic replies and dispatch states; transport and physical sensor are bypassed.'}
    (output / 'synthetic-capture-qualification.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    if not all(checks.values()):
        raise SystemExit('synthetic capture failed; inspect qualification report')


if __name__ == '__main__':
    main()
