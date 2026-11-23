#!/usr/bin/env python3
"""Runtime validation of the stock VrDb gyro-recording chain via a SETADS poke.

Step 0 of the 2026-11-23 VrDb plan pinned the routing facts this script
relies on (reva-z8-gyro-b, /tmp/opencode/plan-verify-log.md):

- FUN_40d713d4(id) reads the SETADS table through bank 8 unless bit 6 of
  the bank flag word at 0xA03424E08 is set, and no stock boot path sets
  that bit, so the default route is the bank 8 flash base 0x45A40000 and
  the slot for id 0x413 is 0x45A40413.
- The QEMU movie machine runs with nor-model=on, so the image window is a
  ROM device: qtest writes there stop the machine, while gdbstub debug
  writes (rsp ``M`` after ``vAttach;3``/``Hgp3.1``, the channel
  tools/gyrodiag-h8-debug/run_exp.py proved) modify the backing storage.
- The RAM mirror slot 0xA03452803 and the flag word stay plain DRAM and
  accept direct qtest writes; both are recorded as routing evidence.

The recording itself reuses the user-approved 8-contact sequence through
the stock z8-qemu movie harness (.local/run_movie.py); no new keys or UI
actions are introduced.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

STOCK_MAIN_SHA256 = '2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853'

SETADS_TABLE = 0xA034523F0
SETADS_ID = 0x413
MIRROR_SLOT = SETADS_TABLE + SETADS_ID            # 0xA03452803
BANK8_BASE = 0x45A40000                            # FUN_40d6cc94(8) resolved
BANK8_SLOT = BANK8_BASE + SETADS_ID                # 0x45A40413
BANK_FLAG_WORD = 0xA03424B48 + 8 * 0x58            # flags[8]; bit 6 -> mirror
MODE_WORD = 0xA0496E438
ARMED_WORD = 0xA0496E43C
WRITE_INDEX = 0xA0496E480
RECORD_ARRAY = 0xA0496E4A0
SLOT_COUNT = 0xA0496E484
WRAP_FLAG = 0xA0496E4C0
PARTNER_TABLE = 0xA0496E2F8
ARM_THRESHOLD_1 = 0xA0496EED8
ARM_THRESHOLD_2 = 0xA0496EEDC
MOVIE_STATE = 0xA03B838C8

POKE_AT_SECONDS = 10.0
FIRST_CONTACT_SECONDS = 16.0
SAMPLE_INTERVAL = 5.0

ROOT = Path(__file__).resolve().parents[2]
Z8QEMU_TOOLS = ROOT / 'z8-qemu' / 'tools'


def _z8qemu_on_path():
    if not Z8QEMU_TOOLS.is_dir():
        raise FileNotFoundError('z8-qemu tools directory missing: ' + str(Z8QEMU_TOOLS))
    if str(Z8QEMU_TOOLS) not in sys.path:
        sys.path.insert(0, str(Z8QEMU_TOOLS))


def _evr_rows(catalog):
    for row in catalog['files']:
        if row['directory']:
            continue
        parts = row['path'].split('/')
        if len(parts) == 2 and parts[0].upper() == 'EVR' and parts[1]:
            yield parts[1], row


def _extract_evr_from_path(card_path):
    _z8qemu_on_path()
    from inspect_virtual_exfat import catalog
    from virtual_exfat_file import VirtualExfatFile
    files = {}
    for name, row in _evr_rows(catalog(card_path)):
        if row['bytes'] > 32 * 1024 * 1024:
            raise ValueError('EVR file exceeds audit read bound: ' + name)
        source = VirtualExfatFile(card_path, row['path'])
        try:
            files[name] = source.read_at(0, source.size)
        finally:
            source.close()
    return files


def extract_evr_files(card_raw):
    """Extract every file under A:\\EVR from a virtual-card image.

    `card_raw` is the raw image bytes (or a path to one). Returns a mapping
    of the file name inside EVR to its full contents. FAT parsing reuses
    the z8-qemu volume primitives; no filesystem logic lives here.
    """
    if isinstance(card_raw, (bytes, bytearray)):
        handle, temp = tempfile.mkstemp(prefix='vrdb-evr-card-')
        try:
            with os.fdopen(handle, 'wb') as stream:
                stream.write(card_raw)
            return _extract_evr_from_path(Path(temp))
        finally:
            os.unlink(temp)
    return _extract_evr_from_path(Path(card_raw))


def _virtual_seconds(guest):
    state = json.loads(guest.qmp.command('qom-get', path='/machine',
                                         property='runtime-clock-state'))
    return state['virtual_ns'] / 1e9


def _u32(guest, address):
    return struct.unpack('<I', guest.read_bytes(address, 4))[0]


def _monitor_row(guest, virtual):
    partner = struct.unpack('<4I', guest.read_bytes(PARTNER_TABLE, 16))
    return {
        'at_virtual_seconds': round(virtual, 3),
        'mode': _u32(guest, MODE_WORD),
        'armed': _u32(guest, ARMED_WORD),
        'write_index': _u32(guest, WRITE_INDEX),
        'records_array': hex(struct.unpack(
            '<Q', guest.read_bytes(RECORD_ARRAY, 8))[0]),
        'setads_flags_bank8': hex(_u32(guest, BANK_FLAG_WORD)),
        'setads_mirror_slot': guest.read_bytes(MIRROR_SLOT, 1)[0],
        'setads_bank8_slot': guest.read_bytes(BANK8_SLOT, 1)[0],
        'slot_count': _u32(guest, SLOT_COUNT),
        'wrap_flag': _u32(guest, WRAP_FLAG),
        'arm_thresholds': [_u32(guest, ARM_THRESHOLD_1),
                           _u32(guest, ARM_THRESHOLD_2)],
        'partner_table': [hex(value) for value in partner],
        'movie_state': _u32(guest, MOVIE_STATE),
    }


def _make_patched_guest(base_guest, poke_mode, sample_interval):
    """Wrap the stock movie-run Guest with the SETADS poke and monitors.

    The poke and the samples ride the run loop's per-iteration
    ``log_fault_window()`` call, so no new thread or timer is introduced.
    The stop/cont pair around the poke is atomic from the loop's point of
    view: it polls ``query-status`` only between iterations. The monitor
    itself lives in _VrdbMonitor, free of any Guest base, so its failure
    paths stay unit-testable.
    """

    class VrdbGuest(base_guest):
        def __init__(self, *args):
            super().__init__(*args)
            self.data['vrdb_poke'] = None
            self.data['vrdb_samples'] = []
            self._vrdb_monitor = _VrdbMonitor(poke_mode, sample_interval)

        def log_fault_window(self):
            try:
                self._vrdb_monitor.tick(self)
            except Exception as error:
                self.data['vrdb_hook_error'] = repr(error)
            return super().log_fault_window()

        def __exit__(self, kind, value, traceback):
            try:
                self.data['vrdb_final'] = _monitor_row(
                    self, _virtual_seconds(self))
            except Exception as error:
                self.data['vrdb_final_read_error'] = repr(error)
            return super().__exit__(kind, value, traceback)

    return VrdbGuest


class _VrdbMonitor:
    """Poke SETADS id 0x413 once and sample the monitor addresses.

    Kept independent of the Guest class so the failure paths can be driven
    by unit tests with a stub guest (qmp, rsp, read_bytes, data).
    """

    def __init__(self, poke_mode, sample_interval):
        if sample_interval <= 0:
            raise ValueError('sample_interval must be positive')
        self.poke_mode = poke_mode
        self.sample_interval = sample_interval
        self.poke_done = False
        self.next_sample = 0.0
        self.gdb_attached = False

    def tick(self, guest):
        virtual = _virtual_seconds(guest)
        if self.poke_mode is not None and not self.poke_done \
                and virtual >= POKE_AT_SECONDS:
            self.poke(guest, virtual)
        if virtual >= self.next_sample:
            guest.data['vrdb_samples'].append(_monitor_row(guest, virtual))
            self.next_sample += self.sample_interval

    def poke(self, guest, virtual):
        self.poke_done = True
        poke = {'at_virtual_seconds': round(virtual, 3),
                'mode': self.poke_mode, 'ran': True}
        # Store the record before any channel work: a mid-poke failure must
        # leave evidence that the poke ran, not look like it never started.
        guest.data['vrdb_poke'] = poke
        try:
            if virtual >= FIRST_CONTACT_SECONDS:
                poke['error'] = ('poke window missed: virtual time %.3f is '
                                 'not before the first movie contact at %.1f'
                                 % (virtual, FIRST_CONTACT_SECONDS))
                raise AssertionError(poke['error'])
            guest.qmp.command('stop')
            try:
                self._write_setads(guest, poke)
            finally:
                guest.qmp.command('cont')
        except Exception as error:
            poke.setdefault('error', 'poke failed: ' + repr(error))
            raise

    def _write_setads(self, guest, poke):
        if not self.gdb_attached:
            guest.rsp('qSupported:multiprocess+', expect_ok=False)
            reply = guest.rsp('vAttach;3', expect_ok=False, accept_stop=True)
            if not reply.startswith(('T', 'S')):
                raise ValueError('could not attach the A53 debug '
                                 'process: ' + reply)
            guest.rsp('Hgp3.1')
            self.gdb_attached = True
        flags = _u32(guest, BANK_FLAG_WORD)
        poke['flags_bank8_before'] = hex(flags)
        poke['routes_to_mirror'] = bool(flags & 0x40)
        target = MIRROR_SLOT if poke['routes_to_mirror'] else BANK8_SLOT
        poke['target'] = hex(target)
        poke['mirror_slot_before'] = guest.read_bytes(MIRROR_SLOT, 1)[0]
        poke['bank8_slot_before'] = guest.read_bytes(BANK8_SLOT, 1)[0]
        payload = bytes([self.poke_mode & 0xFF])
        guest.rsp('M%x,1:%s' % (target, payload.hex()))
        poke['readback'] = guest.read_bytes(target, 1)[0]
        poke['mirror_slot_after'] = guest.read_bytes(MIRROR_SLOT, 1)[0]
        poke['bank8_slot_after'] = guest.read_bytes(BANK8_SLOT, 1)[0]


@contextmanager
def _patched_run_environment(full_guest, runtime, main_sha, argv,
                             patched_guest):
    """Install the overrides run_movie.py needs and restore them after.

    run_movie.py (executed via runpy in this process) reads ``sys.argv``
    and resolves ``Guest``/``MAIN_SHA`` from the runtime and full_guest
    module dicts at call time. Everything restores in the finally block,
    so one failed run cannot leak modified globals into a caller that
    reuses the process (Task 4 invokes run_vrdb_validation repeatedly).
    """
    stock_guest = full_guest.Guest
    stock_sha_full_guest = full_guest.MAIN_SHA
    stock_sha_runtime = runtime.MAIN_SHA
    stock_argv = sys.argv
    try:
        full_guest.Guest = patched_guest
        full_guest.MAIN_SHA = main_sha
        runtime.MAIN_SHA = main_sha
        sys.argv = argv
        yield
    finally:
        full_guest.Guest = stock_guest
        full_guest.MAIN_SHA = stock_sha_full_guest
        runtime.MAIN_SHA = stock_sha_runtime
        sys.argv = stock_argv


RECORDING_FROM = 30.0
RECORDING_UNTIL = 50.0


def _judge(poke, samples, final, evr_directory, gyr_files):
    """Apply the Task 3 Step 6 acceptance rules; zero content is not failure."""
    in_recording = [row for row in samples
                    if RECORDING_FROM <= row['at_virtual_seconds'] <= RECORDING_UNTIL]
    indices = [row['write_index'] for row in in_recording]
    if final:
        indices.append(final['write_index'])
    gyr_names = sorted(gyr_files)
    judgment = {}
    if poke is None:
        judgment['poke_readback_equals_mode'] = {
            'passed': False, 'reason': 'poke never ran (no poke record)'}
    elif 'error' in poke:
        judgment['poke_readback_equals_mode'] = {
            'passed': False,
            'reason': 'poke ran but failed: ' + str(poke['error'])}
    else:
        judgment['poke_readback_equals_mode'] = {
            'passed': poke['readback'] == poke['mode'],
            'readback': poke.get('readback'), 'mode': poke.get('mode'),
            'target': poke.get('target')}
    judgment['mode_word_nonzero_during_recording'] = {
        'passed': any(row['mode'] != 0 for row in in_recording),
        'observed_modes': [row['mode'] for row in in_recording]}
    judgment['armed_bit_set_at_end'] = {
        'passed': bool(final) and (final['armed'] & 1) == 1,
        'armed_final': final.get('armed') if final else None}
    judgment['write_index_increasing_and_positive'] = {
        'passed': bool(indices) and indices[-1] > 0 and
                  any(b > a for a, b in zip(indices, indices[1:])),
        'observed_indices': indices}
    judgment['card_has_evr_directory'] = {'passed': evr_directory}
    judgment['gyr_file_count_matches_write_index'] = {
        'passed': bool(final) and len(gyr_names) == final['write_index'],
        'gyr_file_count': len(gyr_names),
        'write_index_final': final.get('write_index') if final else None}
    judgment['gyr_files_are_12_bytes'] = {
        'passed': bool(gyr_names) and
                  all(len(gyr_files[name]) == 12 for name in gyr_names),
        'sizes': {name: len(gyr_files[name]) for name in gyr_names}}
    return judgment


def run_vrdb_validation(firmware, *, poke_mode, out_dir,
                        sample_interval=SAMPLE_INTERVAL):
    """Poke SETADS id 0x413, run the fixed movie sequence, judge the chain.

    `firmware` is a Nikon firmware package (stock or diagnostic); its EG
    module minus the CRC trailer becomes the MAIN image. `poke_mode` is the
    byte to write (4 enables mode 4) or None to skip the poke. `out_dir`
    receives the QEMU run directory, the virtual card and the JSON report.
    `sample_interval` is the monitor sampling period in virtual seconds
    (5.0 by default; 1.0 gives the fine timeline used for break-point
    localization).
    """
    if sample_interval <= 0:
        raise ValueError('sample_interval must be positive')
    firmware = Path(firmware)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / 'run'
    card = out_dir / 'card.raw'
    report_path = out_dir / 'vrdb-report.json'
    if report_path.exists() or card.exists() or output.exists():
        raise ValueError('out_dir already holds a VrDb run: ' + str(out_dir))
    from z8prores.package import Package
    main_image = Package(firmware.read_bytes()).eg[:-2]
    main_sha = hashlib.sha256(main_image).hexdigest()
    main_path = out_dir / 'MAIN.bi'
    main_path.write_bytes(main_image)
    blank = ROOT / 'z8-qemu/.local/blank-card.raw'
    if blank.stat().st_size != 8 * 1024 * 1024 * 1024:
        raise ValueError('unexpected blank card size')
    subprocess.run(['cp', '--sparse=always', str(blank), str(card)], check=True)
    _z8qemu_on_path()
    import full_guest
    import runtime
    argv = ['run_movie.py', '--firmware', str(main_path),
            '--mcu', str(ROOT / 'z8-qemu/.local/firmware/EX.bi'),
            '--qemu', str(ROOT / 'z8-qemu/.local/build/qemu-system-aarch64'),
            '--raw', str(ROOT / 'z8-qemu/.local/liveview.raw'),
            '--output', str(output), '--card', str(card),
            '--contacts', str(Z8QEMU_TOOLS / 'native-movie-recording-contacts.json'),
            '--seconds', '2400']
    patched_guest = _make_patched_guest(full_guest.Guest, poke_mode,
                                        sample_interval)
    harness_error = None
    import runpy
    try:
        with _patched_run_environment(full_guest, runtime, main_sha, argv,
                                      patched_guest):
            runpy.run_path(str(ROOT / 'z8-qemu/.local/run_movie.py'),
                           run_name='__main__')
    except BaseException as error:  # keep every artifact for the report
        harness_error = repr(error)
    result = {}
    result_path = output / 'result.json'
    if result_path.exists():
        result = json.loads(result_path.read_text())
    poke = result.get('vrdb_poke')
    samples = result.get('vrdb_samples', [])
    final = result.get('vrdb_final')
    _z8qemu_on_path()
    from inspect_virtual_exfat import catalog
    rows = catalog(card)['files']
    evr_directory = any(row['directory'] and row['path'].upper() == 'EVR'
                        for row in rows)
    evr_files = _extract_evr_from_path(card)
    gyr_files = {name: data for name, data in evr_files.items()
                 if name.upper().startswith('GYR') and name.upper().endswith('.BIN')}
    judgment = _judge(poke, samples, final, evr_directory, gyr_files)
    passed = all(item['passed'] for item in judgment.values()) and harness_error is None
    report = {
        'passed': passed,
        'harness_error': harness_error,
        'hook_error': result.get('vrdb_hook_error'),
        'final_read_error': result.get('vrdb_final_read_error'),
        'firmware': str(firmware),
        'main_sha256': main_sha,
        'stock_main': main_sha == STOCK_MAIN_SHA256,
        'poke': poke,
        'mode_word_samples': samples,
        'final': final,
        'recording_window': [RECORDING_FROM, RECORDING_UNTIL],
        'sample_interval': sample_interval,
        'evr_directory_present': evr_directory,
        'evr_files': {name: len(data) for name in sorted(evr_files)},
        'gyr_files': {name: data.hex() for name, data in sorted(gyr_files.items())},
        'judgment': judgment,
        'checks_total': len(result.get('checks', [])),
        'delivered_contacts': len(result.get('delivered_contacts', [])),
        'card_path': str(card),
    }
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    return {'passed': passed,
            'poke': poke,
            'mode_word_samples': samples,
            'write_index_final': final.get('write_index') if final else None,
            'gyr_files': {name: data.hex() for name, data in sorted(gyr_files.items())},
            'report_path': str(report_path),
            'judgment': judgment,
            'harness_error': harness_error}
