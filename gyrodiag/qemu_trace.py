#!/usr/bin/env python3
"""Breakpoint tracing of the stock VrDb chain's second half (Task 3.5 Step 1).

Rides the Task 3 movie-run harness (gyrodiag.qemu_vrdb.run_vrdb_validation
machinery: SETADS poke at vt=10, approved 8-contact recording, sampling) and
adds gdb remote-serial breakpoints/watchpoints installed right after the
poke, while the VM is stopped inside the poke window:

- Z1 entries: FUN_4114CDC0 (arming), FUN_4114C070 (VrMx event-0x1006C
  handler), FUN_4103A228 / FUN_4103B288 (the two arming callers),
  FUN_40E9B85C (movie stop state machine).
- Z2 write watchpoints: 0xA03201524 (the [obj+0x1c] status word whose bit 14
  gates arming; FUN_40d27734() == 0xA03201508), 0xA03E1BEC0 (movie engine
  event group, bit 8), 0xA03B838C8 (movie_state), 0xA0496E43C (armed word),
  0xA03E1C04C (stream-state word gating both arming call sites).

Stop handling follows constraints from the QEMU 11.1 gdbstub sources:

- The '?' packet removes every breakpoint (handle_target_halt), so hits are
  never polled with '?'. Instead the tracer resumes through the gdb 'c'
  packet, which arms allow_stop_reply, and every later VM stop is delivered
  as one asynchronous stop packet that the tracer drains from the socket.
- A watchpoint stop packet carries ``watch:<addr>``; a breakpoint stop is a
  plain T05. A harness/qmp pause arrives as T02 (INT) and is left stopped.
- Hits are recorded (stop reason, per-A53-core PC/regs, watched-word
  snapshots) and immediately resumed; the VM never stays stopped.

Everything stays scripted: the contact sequence, keys and UI actions are the
stock movie harness's own, no new interaction is introduced.
"""
import json
import struct
import time
from pathlib import Path

from gyrodiag.qemu_vrdb import (
    _VrdbMonitor, _monitor_row, _patched_run_environment, _u32,
    _virtual_seconds, MODE_WORD, ARMED_WORD, WRITE_INDEX, MOVIE_STATE,
)

ROOT = Path(__file__).resolve().parents[2]

# [0xA03201508 + 0x1c]: the status word FUN_4114CDC0 reads through
# FUN_40d27734() + FUN_40d26710() whose bit 14 gates the arming branch.
STATUS_WORD_1C = 0xA03201524
EVENT_GROUP = 0xA03E1BEC0          # movie engine event group; bit 8 pending
STREAM_STATE = 0xA03E1C04C         # gate word: 1/2 in FUN_4103a228, 3/4 in b288
# Diagnostic sampling only: this fixed address assumes the partner object
# sits at the channel-table base.  The authoritative capability judgment is
# the runtime pointer chase in qemu_vrdb.py (partner slot -> +0x9E0 ->
# +0xD08), which makes no such assumption.
PARTNER_D08 = 0xA0496E2F8 + 0xD08  # capability word FUN_4103b81c requires == 1
ARMED_POKE_AT = 38.0               # after chain build (~36.5-37), before 2nd rec

BREAKPOINTS = {                    # Z1 entries, detail cap per site
    0x4114CDC0: 'FUN_4114CDC0_arm',
    0x4114C070: 'FUN_4114C070_vrmx_event_1006C',
    0x4102B6F4: 'FUN_4102B6F4_engine_dispatcher',
    0x4103A228: 'FUN_4103A228_stream_update',
    0x4103B288: 'FUN_4103B288_cache_mode_path',
    0x40E9B85C: 'FUN_40E9B85C_stop_state_machine',
    0x4114CE40: 'FUN_4114CE40_export',
}
WATCHPOINTS = {
    STATUS_WORD_1C: 'status_word_1c_bit14',
    MOVIE_STATE: 'movie_state',
    ARMED_WORD: 'armed_word',
    STREAM_STATE: 'stream_state_gate',
}
DETAIL_CAP = 400                     # default per Z1 site
SITE_DETAIL_CAPS = {0x4102B6F4: 3000}  # dispatcher: keep masks all run long
TRACE_WINDOW_END = 61.5             # stop hit handling after this virtual time


class _TraceMonitor(_VrdbMonitor):
    """The Task 3 poke/sampling monitor plus gdb breakpoint tracing."""

    def __init__(self, poke_mode, sample_interval):
        super().__init__(poke_mode, sample_interval)
        self.trace = {'hits': [], 'samples': [], 'installed': None,
                      'threads': None, 'removed': {}, 'errors': [],
                      'stop_packets': []}
        self.resumed_by_gdb = False
        self._next_trace_sample = 0.0
        self._last_watch_pc = {}
        self._watch_repeats = {}
        self._last_arm = 0.0

    # -- gdb raw helpers ---------------------------------------------------
    @staticmethod
    def _fire(guest, packet):
        """Send one rsp packet without waiting for its reply ('c' etc.)."""
        body = packet.encode()
        guest.gdb.sendall(b'$' + body + b'#' + f'{sum(body)&255:02x}'.encode())

    def _drain_stop_packets(self, guest, timeout=0.25):
        """Read pending asynchronous stop packets; acknowledge each."""
        packets = []
        guest.gdb.settimeout(timeout)
        try:
            while True:
                char = guest.gdb.recv(1)
                if not char:
                    break
                if char != b'$':
                    continue
                body = bytearray()
                while True:
                    char = guest.gdb.recv(1)
                    if char == b'#':
                        break
                    body += char
                guest.gdb.recv(2)  # checksum
                guest.gdb.sendall(b'+')
                packets.append(body.decode('ascii', 'replace'))
                if len(packets) >= 8:
                    break
        except BlockingIOError:
            pass
        except TimeoutError:
            pass
        finally:
            guest.gdb.settimeout(3)
        return packets

    # -- installation ------------------------------------------------------
    def _install(self, guest, poke):
        info = {}
        for address, name in BREAKPOINTS.items():
            reply = guest.rsp('Z1,%x,4' % address, expect_ok=False)
            info[hex(address)] = {'kind': 'Z1', 'name': name, 'reply': reply}
        for address, name in WATCHPOINTS.items():
            reply = guest.rsp('Z2,%x,4' % address, expect_ok=False)
            info[hex(address)] = {'kind': 'Z2', 'name': name, 'reply': reply}
        threads = []
        try:
            # Full RSP thread pagination: read m-pages until the final 'l',
            # so no reply packet is left in the socket to confuse the drain.
            page = guest.rsp('qfThreadInfo', expect_ok=False)
            while True:
                body = page.lstrip('m')
                if body.endswith('l'):
                    body = body[:-1]
                    threads.extend(body.split(',') if body else [])
                    break
                threads.extend(body.split(',') if body else [])
                page = guest.rsp('qsThreadInfo', expect_ok=False)
            info['threads'] = threads
            self.trace['threads'] = threads
        except Exception as error:
            self.trace['errors'].append('thread info: ' + repr(error))
        self.trace['installed'] = info
        # Resume through gdb *before* the poke's qmp 'cont': this arms
        # allow_stop_reply while the VM is still stopped, so the first
        # breakpoint hit after resume is reported as a stop packet instead
        # of staying silent (a silent hit would look like a foreign pause).
        self._fire(guest, 'c')
        self.resumed_by_gdb = True

    # -- poke hook ----------------------------------------------------------
    def _write_setads(self, guest, poke):
        super()._write_setads(guest, poke)
        self._install(guest, poke)

    def poke(self, guest, virtual):
        super().poke(guest, virtual)
        # _install already fired the arming 'c' before the base class's
        # qmp 'cont'; nothing more is needed here.

    # -- sampling -----------------------------------------------------------
    def tick(self, guest):
        super().tick(guest)
        virtual = _virtual_seconds(guest)
        if 37.5 <= virtual <= 55.0 and virtual - self._last_arm >= 0.5:
            mode = _u32(guest, MODE_WORD)
            armed = _u32(guest, ARMED_WORD)
            if mode == 4 and (armed & 1) == 0:
                # Re-arm probe (Task 3.5 (b)): the stock flow clears the
                # armed byte again around recording-state transitions
                # (observed ~41.5-42.5), so keep re-applying the poke
                # while mode==4 holds and watch whether the export path
                # (FUN_4114CE40) then completes.
                self._last_arm = virtual
                record = {'at_virtual_seconds': round(virtual, 3),
                          'target': hex(ARMED_WORD), 'value': 1,
                          'rearm': True}
                self.trace.setdefault('pokes', []).append(record)
                try:
                    guest.qmp.command('stop')
                    try:
                        guest.rsp('M%x,1:01' % ARMED_WORD)
                    finally:
                        guest.qmp.command('cont')
                    record['readback'] = _u32(guest, ARMED_WORD)
                except Exception as error:
                    record['error'] = repr(error)
        if virtual >= self._next_trace_sample:
            self._next_trace_sample += 0.5
            row = {
                'at_virtual_seconds': round(virtual, 3),
                'status_word_1c': hex(_u32(guest, STATUS_WORD_1C)),
                'event_group': hex(_u32(guest, EVENT_GROUP)),
                'stream_state': hex(_u32(guest, STREAM_STATE)),
                'movie_state': _u32(guest, MOVIE_STATE),
                'mode': _u32(guest, MODE_WORD),
                'write_index': _u32(guest, WRITE_INDEX),
                'armed': _u32(guest, ARMED_WORD),
                'partner_d08': hex(_u32(guest, PARTNER_D08)),
            }
            self.trace['samples'].append(row)

    # -- stop handling -------------------------------------------------------
    def _parse_thread(self, packet):
        # Stop packets embed the thread right after the signal:
        # "T05thread:p03.02;..." -- search, do not split by prefix.
        index = packet.find('thread:')
        if index < 0:
            return None
        return packet[index + 7:].split(';')[0] or None

    def _read_core(self, guest, thread):
        """Read one thread's integer register bank (pc, sp, x0-x7, x19-x21)."""
        guest.rsp('Hg' + thread)
        reply = guest.rsp('g', expect_ok=False)
        raw = bytes.fromhex(reply)
        if len(raw) < 268:
            raise ValueError('short g reply for %s: %d bytes' %
                             (thread, len(raw)))
        core = {'pc': struct.unpack_from('<Q', raw, 256)[0],
                'sp': struct.unpack_from('<Q', raw, 248)[0],
                'cpsr': hex(struct.unpack_from('<I', raw, 264)[0])}
        core.update({'x%d' % i: hex(struct.unpack_from('<Q', raw, i * 8)[0])
                     for i in tuple(range(8)) + (19, 20, 21, 30)})
        return core

    def _handle_one(self, guest, packets):
        """Record one traced stop, step past Z1 entries, resume with 'c'.

        Returns True when a hit was handled and a resume was sent.
        """
        ours = [p for p in packets if p.startswith('T05')]
        if not ours:
            return False
        # Intentional truncation: a multi-T05 drain details only the last
        # stop; all raw packets stay in hit['packets'].
        reason = ours[-1]
        hit = {'at_virtual_seconds': round(_virtual_seconds(guest), 3),
               'packets': packets}
        if 'watch:' in reason:
            address = int(reason.split('watch:')[1].split(';')[0], 16)
            hit['watch'] = hex(address)
        thread = self._parse_thread(reason) or 'p03.01'
        core = None
        try:
            core = self._read_core(guest, thread)
            hit['cores'] = {thread: core}
        except Exception as error:
            self.trace['errors'].append('regs %s: %s' % (thread, repr(error)))
        hit['words'] = {name: hex(_u32(guest, address))
                        for address, name in WATCHPOINTS.items()}
        site = None
        if core and core['pc'] in BREAKPOINTS:
            site = BREAKPOINTS[core['pc']]
            hit['breakpoint'] = site
        name = WATCHPOINTS.get(int(hit.get('watch', '0x0'), 16))
        if not site and name:
            hit['watchpoint'] = name
        counts = self.trace.setdefault('hit_counts', {})
        if site:
            counts[site] = counts.get(site, 0) + 1
            cap = SITE_DETAIL_CAPS.get(core['pc'], DETAIL_CAP)
            if counts[site] >= cap and hex(core['pc']) \
                    not in self.trace['removed']:
                self._fire(guest, 'z1,%x,4' % core['pc'])
                self.trace['removed'][hex(core['pc'])] = site
            if counts[site] > cap:
                self._resume(guest)     # saturated: no details kept
                return True
        elif name:
            counts[name] = counts.get(name, 0) + 1
            pc = core['pc'] if core else None
            if self._last_watch_pc.get(name) == pc:
                self._watch_repeats[name] = self._watch_repeats.get(name, 0) + 1
                if self._watch_repeats[name] >= 3:
                    self._fire(guest, 'z2,%x,4' % int(hit['watch'], 16))
                    self.trace['removed'][hit['watch']] = name + ' (repeat)'
            else:
                self._watch_repeats[name] = 0
            self._last_watch_pc[name] = pc
        if site and thread:
            # TCG re-triggers BP_GDB on a plain 'c' from the breakpoint
            # address: single-step the hitting core past the entry (single
            # stepping skips breakpoint checks), then continue.
            self._fire(guest, 's')
            step_packets = self._drain_stop_packets(guest, timeout=0.2)
            self.trace['stop_packets'].extend(step_packets)
            hit['step_packets'] = step_packets
        self._resume(guest)
        if len(self.trace['hits']) < 4000:
            self.trace['hits'].append(hit)
        return True

    def handle_paused(self, guest, is_running):
        """Drain and resume traced hits until the VM runs or is foreign.

        Returns True when the VM was resumed by the tracer. Hot breakpoint
        chains can re-stop within the same poll window, so every handled
        hit polls the run state again before giving control back.
        """
        if not self.resumed_by_gdb:
            return False
        diag = self.trace.setdefault('diag', [])

        def note(**entry):
            if len(diag) < 400:
                diag.append(entry)

        handled_any = False
        for round_index in range(200):
            if guest.log():
                # The board's one-shot strict stop (Z8_UNKNOWN) belongs to
                # the harness's fatal path, never to the tracer.
                note(round=round_index, phase='fault')
                return handled_any
            packets = self._drain_stop_packets(guest, timeout=0.05)
            if packets:
                self.trace['stop_packets'].extend(packets)
            if not self._handle_one(guest, packets):
                if handled_any or _virtual_seconds(guest) >= TRACE_WINDOW_END:
                    note(round=round_index, phase='done',
                         handled_any=handled_any, running=is_running())
                    return handled_any
                # No packet yet: give a racing stop reply time to land
                # before deciding anything else.
                late = self._drain_stop_packets(guest, timeout=0.15)
                if late:
                    self.trace['stop_packets'].extend(late)
                    if self._handle_one(guest, late):
                        handled_any = True
                        for _ in range(5):
                            if is_running():
                                note(round=round_index, phase='late-resumed')
                                return True
                            time.sleep(0.01)
                        note(round=round_index, phase='late-still-paused')
                        continue
                # Inside the trace window the only remaining pauser would
                # be a silent traced hit; verify by PC before resuming so
                # foreign stops stay stopped.
                for thread in self._a53_threads():
                    try:
                        if self._read_core(guest, thread)['pc'] in BREAKPOINTS:
                            self._fire(guest, 's')
                            self._drain_stop_packets(guest, timeout=0.2)
                            self._resume(guest)
                            note(round=round_index, phase='silent-bp',
                                 thread=thread, running=is_running())
                            return True
                    except Exception:
                        continue
                note(round=round_index, phase='foreign',
                     running=is_running())
                return False
            handled_any = True
            for _ in range(5):
                if is_running():
                    note(round=round_index, phase='resumed', packets=packets)
                    return True
                time.sleep(0.01)
            note(round=round_index, phase='still-paused', packets=packets)
        return handled_any

    def _a53_threads(self):
        import re
        return [t for t in (self.trace['threads'] or [])
                if re.fullmatch(r'p\d+\.\d+', t)] or ['p03.01']

    def _resume(self, guest):
        self._fire(guest, 'c')


def _make_trace_guest(base_guest, poke_mode, sample_interval):
    class TraceGuest(base_guest):
        def __init__(self, *args):
            super().__init__(*args)
            self.data['vrdb_poke'] = None
            self.data['vrdb_samples'] = []
            self.data['vrdb_trace'] = None
            self._trace_monitor = _TraceMonitor(poke_mode, sample_interval)
            self._qmp_wrapped = False

        def log_fault_window(self):
            if not self._qmp_wrapped and self.qmp is not None:
                self._wrap_qmp()
                self._qmp_wrapped = True
            try:
                self._trace_monitor.tick(self)
            except Exception as error:
                self.data['vrdb_hook_error'] = repr(error)
            return super().log_fault_window()

        def _wrap_qmp(self):
            monitor = self._trace_monitor
            stock = self.qmp.command

            def command(name, *args, **kwargs):
                result = stock(name, *args, **kwargs)
                if name == 'query-status' and not result.get('running'):
                    # Hot breakpoints can re-stop another core the instant
                    # the tracer resumes one: keep handling whole bursts
                    # until the re-query really says running again (or a
                    # foreign stop is left alone).
                    for attempt in range(300):
                        try:
                            if not monitor.handle_paused(self, lambda:
                                                         stock('query-status')
                                                         .get('running')):
                                break
                        except Exception as error:
                            self.data.setdefault('vrdb_hook_error',
                                                 repr(error))
                            break
                        result = stock('query-status')
                        if result.get('running'):
                            break
                        monitor.trace.setdefault('diag', []).append(
                            {'phase': 'wrapper-retry', 'attempt': attempt})
                return result

            self.qmp.command = command

        def __exit__(self, kind, value, traceback):
            try:
                self.data['vrdb_final'] = _monitor_row(
                    self, _virtual_seconds(self))
            except Exception as error:
                self.data['vrdb_final_read_error'] = repr(error)
            try:
                self.data['vrdb_trace'] = self._trace_monitor.trace
            except Exception as error:
                self.data['vrdb_trace_write_error'] = repr(error)
            return super().__exit__(kind, value, traceback)

    return TraceGuest


def run_trace(firmware, *, poke_mode, out_dir, sample_interval=0.5):
    """Run the Task 3 movie sequence with breakpoints on the chain's tail."""
    import runpy
    from gyrodiag import qemu_vrdb
    firmware = Path(firmware)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / 'run'
    card = out_dir / 'card.raw'
    report_path = out_dir / 'trace-report.json'
    if report_path.exists() or card.exists() or output.exists():
        raise ValueError('out_dir already holds a trace run: ' + str(out_dir))
    from z8prores.package import Package
    import hashlib
    main_image = Package(firmware.read_bytes()).eg[:-2]
    main_sha = hashlib.sha256(main_image).hexdigest()
    main_path = out_dir / 'MAIN.bi'
    main_path.write_bytes(main_image)
    import subprocess
    blank = ROOT / 'z8-qemu/.local/blank-card.raw'
    subprocess.run(['cp', '--sparse=always', str(blank), str(card)], check=True)
    qemu_vrdb._z8qemu_on_path()
    import full_guest
    import runtime
    argv = ['run_movie.py', '--firmware', str(main_path),
            '--mcu', str(ROOT / 'z8-qemu/.local/firmware/EX.bi'),
            '--qemu', str(ROOT / 'z8-qemu/.local/build/qemu-system-aarch64'),
            '--raw', str(ROOT / 'z8-qemu/.local/liveview.raw'),
            '--output', str(output), '--card', str(card),
            '--contacts', str(qemu_vrdb.Z8QEMU_TOOLS /
                              'native-movie-recording-contacts.json'),
            '--seconds', '2400']
    patched = _make_trace_guest(full_guest.Guest, poke_mode, sample_interval)
    harness_error = None
    try:
        with _patched_run_environment(full_guest, runtime, main_sha, argv,
                                      patched):
            runpy.run_path(str(ROOT / 'z8-qemu/.local/run_movie.py'),
                           run_name='__main__')
    except BaseException as error:
        harness_error = repr(error)
    result = {}
    result_path = output / 'result.json'
    if result_path.exists():
        result = json.loads(result_path.read_text())
    report = {
        'firmware': str(firmware),
        'poke_mode': poke_mode,
        'sample_interval': sample_interval,
        'harness_error': harness_error,
        'hook_error': result.get('vrdb_hook_error'),
        'poke': result.get('vrdb_poke'),
        'trace': result.get('vrdb_trace'),
        'monitor_samples': result.get('vrdb_samples'),
        'final': result.get('vrdb_final'),
        'unexpected_native_stop': result.get('unexpected_native_stop'),
        'checks_total': len(result.get('checks', [])),
        'delivered_contacts': len(result.get('delivered_contacts', [])),
    }
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    return report
