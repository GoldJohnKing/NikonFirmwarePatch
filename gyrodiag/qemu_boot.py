#!/usr/bin/env python3
"""Boot a verified diagnostic MAIN in z8-qemu without issuing UI inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from gyrodiag.verify import verify_candidate
from gyrodiag.build import compile_code
from z8prores.package import Package

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x40160000
STATE = 0xA02816000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--port', type=int, default=8789,
                        help='set 0 for a headless run without a control socket')
    parser.add_argument('--virtual-seconds', type=float, default=20)
    parser.add_argument('--wall-seconds', type=int, default=240)
    parser.add_argument('--card', type=Path, help='fresh virtual card for manual review')
    parser.add_argument('--movie-ready', action='store_true',
                        help='enable the complete experimental Movie controls')
    parser.add_argument('--manual', action='store_true',
                        help='leave the review session to the user; final UI state may differ')
    args = parser.parse_args()
    report = json.loads(args.manifest.read_text())
    candidate = args.candidate.read_bytes()
    if hashlib.sha256(candidate).hexdigest() != report['output_sha256']:
        raise ValueError('candidate package differs from diagnostic manifest')
    eg = Package(candidate).eg
    size = report['code_bytes']
    code = eg[0x40B80000-BASE:0x40B80000-BASE+size]
    entries = {name: int(value, 16) for name, value in report['entries'].items()}
    compiled, compiled_entries, _, _ = compile_code('clang')
    if code != compiled or entries != compiled_entries:
        raise ValueError('candidate does not match diagnostic source build')
    version, tag = report['output_identity'][:5], report['output_identity'][6:]
    verify_candidate(args.original.read_bytes(), candidate, code, entries, version, tag)
    main_image = args.candidate.parent / (args.candidate.stem + '-MAIN.bi')
    if main_image.exists():
        if main_image.read_bytes() != eg[:-2]:
            raise ValueError('existing diagnostic MAIN differs from candidate')
    else:
        main_image.write_bytes(eg[:-2])
    main_sha = hashlib.sha256(eg[:-2]).hexdigest()
    qemu_tools = ROOT / 'z8-qemu' / 'tools'
    sys.path.insert(0, str(qemu_tools))
    from gyrodiag.qemu_card import snapshot, audit
    before_files = snapshot(args.card) if args.card else None
    import runtime
    import full_guest
    runtime.MAIN_SHA = main_sha
    full_guest.MAIN_SHA = main_sha
    stock_guest = full_guest.Guest

    class AuditGuest(stock_guest):
        def read_bytes(self, address, size):
            data = super().read_bytes(address, size)
            if address == 0xA03228FA4 and size == 32:
                raw = super().read_bytes(0xA02E81610, 0x58)
                signature = raw[:4] + raw[0x28:0x30] + raw[0x38:0x3c]
                if signature != getattr(self, '_file_service_signature', None):
                    self._file_service_signature = signature
                    clock = json.loads(self.qmp.command(
                        'qom-get', path='/machine', property='runtime-clock-state'))
                    self.data.setdefault('file_service_timeline', []).append({
                        'virtual_seconds': clock['virtual_ns'] / 1e9,
                        'task_id': struct.unpack_from('<i', raw)[0],
                        'thread_argument': hex(struct.unpack_from('<Q', raw, 0x28)[0]),
                        'event_handle': struct.unpack_from('<i', raw, 0x38)[0],
                        'callback': hex(struct.unpack_from('<Q', raw, 0x48)[0]),
                    })
            return data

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
                def task_view(address):
                    task = self.read_bytes(address, 0x58)
                    return dict(address=hex(address), raw=task.hex(),
                                task_id=struct.unpack_from('<I', task)[0],
                                event_handle=struct.unpack_from('<I', task, 0x38)[0],
                                callback=hex(struct.unpack_from('<Q', task, 0x48)[0]),
                                wait_mask=struct.unpack_from('<I', task, 0x50)[0])
                self.data['gyrodiag_task'] = task_view(STATE)
                self.data['stock_bodyvr_task'] = task_view(0xA0496EEE8)
                task_count = struct.unpack('<I', self.read_bytes(0xA02AAAAB8, 4))[0]
                task_table = 0xA0499E430
                self.data['rtos_task_count'] = task_count
                for key, task_key in (('gyrodiag_tcb', 'gyrodiag_task'),
                                      ('stock_bodyvr_tcb', 'stock_bodyvr_task')):
                    task_id = self.data[task_key]['task_id']
                    if not 1 <= task_id <= task_count:
                        self.data[key] = {'task_id': task_id, 'error': 'task ID outside task table'}
                        continue
                    slot = task_table + (task_id - 1) * 8
                    address = struct.unpack('<Q', self.read_bytes(slot, 8))[0]
                    snapshot = {'task_id': task_id, 'table_slot': hex(slot),
                                'object': hex(address)}
                    if 0xA00000000 <= address < 0xA10000000:
                        tcb = self.read_bytes(address, 0x100)
                        aux_address = struct.unpack_from('<Q', tcb, 0x10)[0]
                        snapshot.update(raw=tcb.hex(), status_byte=tcb[0x1b],
                                        aux_object=hex(aux_address))
                        if 0xA00000000 <= aux_address < 0xA10000000:
                            snapshot['aux_raw'] = self.read_bytes(aux_address, 0x58).hex()
                    else:
                        snapshot['error'] = 'task object pointer outside expected RAM'
                    self.data[key] = snapshot
                event_count = struct.unpack('<I', self.read_bytes(0xA02AAAAD4, 4))[0]
                event_table = 0xA049AE038
                self.data['rtos_event_count'] = event_count
                for key, task_key in (('gyrodiag_event', 'gyrodiag_task'),
                                      ('stock_bodyvr_event', 'stock_bodyvr_task')):
                    handle = self.data[task_key]['event_handle']
                    if not 1 <= handle <= event_count:
                        self.data[key] = {'handle': handle, 'error': 'handle outside event table'}
                        continue
                    slot = event_table + (handle - 1) * 8
                    address = struct.unpack('<Q', self.read_bytes(slot, 8))[0]
                    snapshot = {'handle': handle, 'table_slot': hex(slot),
                                'object': hex(address)}
                    if 0xA00000000 <= address < 0xA10000000:
                        event = self.read_bytes(address, 0x30)
                        bits = struct.unpack_from('<I', event, 0x18)[0]
                        snapshot.update(raw=event.hex(), bits=bits,
                                        bit_2_set=bool(bits & 2),
                                        wait_list_empty=struct.unpack_from('<Q', event)[0] == address)
                    else:
                        snapshot['error'] = 'event object pointer outside expected RAM'
                    self.data[key] = snapshot
                descriptor = self.read_bytes(STATE + 0x60, 0x1c)
                self.data['gyrodiag_descriptor'] = dict(raw=descriptor.hex(),
                                                        name=descriptor[0x0d:].split(bytes(1))[0].decode('ascii', 'replace'))
            except Exception as error:
                self.data['gyrodiag_read_error'] = str(error)
            return super().__exit__(*exc)

    full_guest.Guest = AuditGuest
    sys.argv = ['run_native.py', '--firmware', str(main_image),
                '--mcu', str(ROOT / 'z8-qemu/.local/firmware/EX.bi'),
                '--qemu', str(ROOT / 'z8-qemu/.local/build/qemu-system-aarch64'),
                '--raw', str(ROOT / 'z8-qemu/.local/liveview.raw'),
                '--output', str(args.output), '--seconds', str(args.wall_seconds),
                '--virtual-seconds', str(args.virtual_seconds)]
    if args.port:
        sys.argv += ['--port', str(args.port), '--native-controls']
    if args.card:
        sys.argv += ['--card', str(args.card)]
    if args.movie_ready:
        sys.argv += ['--experimental-shared221', '--experimental-boundary-inputs',
                     '--experimental-sensor-source-clock', '--experimental-yuv-channels',
                     '--experimental-movie-selector16', '--experimental-movie-selector10']
    import run_native  # noqa: F401; this runner executes at import time
    result = json.loads((args.output / 'result.json').read_text())
    state = result.get('gyrodiag_state', {})
    diagnostic_files = []
    card_audit = None
    if args.card:
        card_audit = audit(args.card, before_files, args.output, state)
        diagnostic_files = sorted(card_audit['after'])
    diagnostic_probe_passed = card_audit['passed'] if card_audit else None
    row = result['native_samples'][-1]
    ui = bytes.fromhex(row['ui_control_hex'])
    ready = (row['raw-pipeline-state']['frames'] >= 8 and
             row['engine1548-scanout-state']['frames'] >= 8 and
             row['native-mcu-switch-state']['frames'] > 0 and
             int.from_bytes(ui[4:8], 'little') in (1, 2, 6))
    passed = (all(item.get('passed') for item in result['checks']) and
              result.get('error') is None and ready and
              state.get('ready') == 0x31445947 and state.get('boot_magic') == 0xA5 and
              state.get('disabled') == 0 and state.get('io_error') == 0 and
              diagnostic_probe_passed)
    print(json.dumps({'firmware_sha256':main_sha,
                      'all_checks_passed':all(row.get('passed') for row in result['checks']),
                      'shooting_ready':ready, 'passed':passed,
                      'diagnostic_probe_passed':diagnostic_probe_passed,
                      'diagnostic_files':diagnostic_files,
                      'diagnostic_card_audit':card_audit,
                      'error':result.get('error'), 'gyrodiag_state':state,
                      'gyrodiag_task':result.get('gyrodiag_task'),
                      'stock_bodyvr_task':result.get('stock_bodyvr_task'),
                      'rtos_task_count':result.get('rtos_task_count'),
                      'gyrodiag_tcb':result.get('gyrodiag_tcb'),
                      'stock_bodyvr_tcb':result.get('stock_bodyvr_tcb'),
                      'rtos_event_count':result.get('rtos_event_count'),
                      'gyrodiag_event':result.get('gyrodiag_event'),
                      'stock_bodyvr_event':result.get('stock_bodyvr_event'),
                      'gyrodiag_descriptor':result.get('gyrodiag_descriptor'),
                      'file_service_timeline':result.get('file_service_timeline'),
                      'gyrodiag_read_error':result.get('gyrodiag_read_error')}, indent=2))
    if not passed and not args.manual:
        raise SystemExit('diagnostic QEMU boot checks failed')


if __name__ == '__main__':
    main()
