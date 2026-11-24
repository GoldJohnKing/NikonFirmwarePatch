#!/usr/bin/env python3
"""Runtime validation of the stock VrDb gyro-recording chain via pokes.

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

Task 4 (Task 3.5 conclusions in
tools/gyrodiag-vrdb-debug/breakpoint/conclusions.md) adds the chain
completion half.  Three same-source "VR capability" gates stay closed in
QEMU; the channel-1 registration gate FUN_4103b81c reads
``*(u32*)(*(u64*)(partner + 0x9E0) + 0xD08)`` and only registers channel
1 (the 0x4102d89c chunk of FUN_4102d484 -> FUN_4114c338, which then posts
mask 2 to the VrMx queue) when the word equals 1, so ``enable_channel1``
pokes that word through the class-0x20 partner slot (0xA03E1E1C8, the
table FUN_4103c52c(0x20) resolves through) and keeps the armed byte reset
from 37.5 s, all through the same gdb ``M`` channel.  The predecessor's
property-cache target 0xA03D7D4F4 and plan-B target 0xA0496E2F4 were both
rejected by re-verification (zero code references; registered-byte is
cleared per delivery and enables nothing); plan B instead sets bit 1 in
the pending-bits word of the kernel event group behind the VrMx queue's
wait handle (handle at 0xA0496E1C8 + 0x38, object via the table at
0xA049AE038, bits at object + 0x18) and copies the channel-0
object/callback/context into the channel-1 slots so the bit-1 dispatch
path does not dereference null.  ``ring_pattern`` injects
12-byte frames into the three gyro snapshot ring slots every 500 ms so
exported GYR files carry the pattern.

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
from collections import namedtuple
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
VRMX_CHANNEL_TABLE = 0xA0496E2F8    # FUN_4114c338 stores channel objects
                                    # here at +idx*8 (idx 0 and 1)
ARM_THRESHOLD_1 = 0xA0496EED8
ARM_THRESHOLD_2 = 0xA0496EEDC
MOVIE_STATE = 0xA03B838C8

# Task 4: channel-1 registration gate (Task 3.5 + Step 0 static evidence,
# re-verified in reva-z8-gyro-b plus disassembly; see plan-verify-log.md).
# FUN_4103c52c(0x20) resolves the class-0x20 partner through slot index
# 5 (0x1f - clz(0x20)) of the pointer table at 0xA03E1E1A0; the
# registration chunk at 0x4102d89c then gates on FUN_4103b81c, which reads
# *(u64*)(partner + 0x9E0) and requires *(u32*)(that + 0xD08) == 1 (plus
# cap+0x14 == 0, cap+4 != 1, partner+0x40 == 0).  The decompiler shows
# "param_1 + 0x278" for the chase because param_1 is typed int*: the
# element index 0x278 is byte offset 0x9E0.
PARTNER_SLOT_TABLE = 0xA03E1E1A0
PARTNER_CLASS20_SLOT = PARTNER_SLOT_TABLE + 5 * 8   # 0xA03E1E1C8
CAPABILITY_LINK_OFFSET = 0x9E0
CAPABILITY_WORD_OFFSET = 0xD08
VRMX_SERVICE_OBJECT = 0xA0496E1C8                   # VrMx event queue
VRMX_QUEUE_HANDLE = VRMX_SERVICE_OBJECT + 0x38      # kernel event-group
                                                    # handle (u32)
KERNEL_HANDLE_TABLE = 0xA049AE038                   # handle -> object ptr
EVENT_GROUP_BITS_OFFSET = 0x18                      # pending bits u32
VRMX_CHANNEL_FLAGS = 0xA0496E2F4                    # per-channel registered
                                                    # byte; cleared per
                                                    # delivery, enables
                                                    # nothing by itself
VRMX_CHANNEL_CTX = 0xA0496E230                      # +idx*0x60 capture
                                                    # context (FUN_4114c594)

# Task 4 Part B: gyro snapshot ring (descriptor table 0xA02A1D4CC maps
# field ids 5/15/25 and 10/20/30 to these six s16 offsets inside each
# 0xC0-byte slot; resolvers compute 0xA03B915C4 + (counter % 3) * 0xC0).
RING_BASE = 0xA03B915C4
RING_SLOT_STRIDE = 0xC0
RING_SLOT_COUNT = 3
RING_VALUE_OFFSETS = (0x1A, 0x32, 0x4A, 0x0C, 0x24, 0x3C)

POKE_AT_SECONDS = 10.0
FIRST_CONTACT_SECONDS = 16.0
SAMPLE_INTERVAL = 5.0

#: Ruling 11 (Task 5 fix round): besides 0x413, ids routed through the
#: flags[8] bit-6 mirror route that every monitor row samples from BOTH
#: the RAM mirror and the bank-8 flash base. After the h9 bank8->mirror
#: copy the two bytes must agree, proving the other consumers keep
#: reading their persisted values. In QEMU bank 8 boots zero, so the
#: equality is 0==0 there; the non-zero variant applies on hardware.
SETADS_COPY_SAMPLE_IDS = (0x10, 0x111, 0x290, 0x41C, 0x4D5)

GATE_POKE_FROM = 19.0               # before stream creation (~36.5 s build)
GATE_POKE_UNTIL = 55.0              # partner appears at an unknown instant
GATE_POKE_INTERVAL = 0.5
ARMED_RESET_FROM = 37.5             # after the ~36.5 s chain build clears it
ARMED_RESET_UNTIL = 55.0
ARMED_RESET_INTERVAL = 0.5
INJECT_FROM = 37.0
INJECT_UNTIL = 55.0
INJECT_INTERVAL = 0.5

#: One scheduled gdb ``M`` write: (virtual seconds, address, byte value).
Poke = namedtuple('Poke', 'at address value')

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


def gate_poke_times():
    """The chase schedule: every GATE_POKE_INTERVAL from GATE_POKE_FROM.

    The class-0x20 partner appears at an unknown instant (its registration
    command rides a DRAM jump table), so the chase keeps retrying across
    the whole stream-creation window instead of stopping at 36.5 s.
    """
    times = []
    at = GATE_POKE_FROM
    while at <= GATE_POKE_UNTIL + 1e-9:
        times.append(round(at, 3))
        at += GATE_POKE_INTERVAL
    return times


def dispatch_poke_times():
    """Plan B schedule: bits pokes ride the armed-reset window.

    Earlier pokes are pointless (mode is 0 before ~37 s, so the bit-1
    capture appender FUN_4114ffe8 would skip anyway) and each delivery
    consumes the bits word, so the poke repeats at the same cadence.
    """
    times = []
    at = ARMED_RESET_FROM
    while at <= ARMED_RESET_UNTIL + 1e-9:
        times.append(round(at, 3))
        at += ARMED_RESET_INTERVAL
    return times


def channel1_poke_plan():
    """The Task 4 Part A recipe as static poke entries.

    The armed half is a static poke plan; the capability-gate half needs a
    runtime pointer chase (partner slot -> +0x9E0 -> +0xD08), so it rides
    the same bursts through `gate_poke_times` inside the monitor.
    """
    plan = []
    at = ARMED_RESET_FROM
    while at <= ARMED_RESET_UNTIL + 1e-9:
        plan.append(Poke(round(at, 3), ARMED_WORD, 1))
        at += ARMED_RESET_INTERVAL
    return plan


def ring_pattern_frames(ring_pattern):
    """Split `ring_pattern` into 12-byte frames; validate the length."""
    if not isinstance(ring_pattern, (bytes, bytearray, memoryview)):
        raise ValueError('ring_pattern must be bytes-like')
    ring_pattern = bytes(ring_pattern)
    if len(ring_pattern) == 0 or len(ring_pattern) % 12 != 0:
        raise ValueError('ring_pattern length must be a positive multiple '
                         'of 12, got %d' % len(ring_pattern))
    return [ring_pattern[start:start + 12]
            for start in range(0, len(ring_pattern), 12)]


def ring_write_list(ring_base, frame):
    """Expand one 12-byte frame into (address, payload) write pairs.

    Frame pair k (bytes 2k..2k+2) lands at offset RING_VALUE_OFFSETS[k]
    of every snapshot ring slot; the slot sequence numbers are untouched.
    """
    if len(frame) != 12:
        raise ValueError('frame must be 12 bytes, got %d' % len(frame))
    writes = []
    for slot in range(RING_SLOT_COUNT):
        base = ring_base + slot * RING_SLOT_STRIDE
        for pair, offset in enumerate(RING_VALUE_OFFSETS):
            writes.append((base + offset, frame[pair * 2:pair * 2 + 2]))
    return writes


def _u32(guest, address):
    return struct.unpack('<I', guest.read_bytes(address, 4))[0]


def _monitor_row(guest, virtual):
    channels = struct.unpack('<2Q', guest.read_bytes(VRMX_CHANNEL_TABLE, 16))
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
        'setads_copy_samples': {hex(sample_id): [
            guest.read_bytes(SETADS_TABLE + sample_id, 1)[0],
            guest.read_bytes(BANK8_BASE + sample_id, 1)[0]]
            for sample_id in SETADS_COPY_SAMPLE_IDS},
        'slot_count': _u32(guest, SLOT_COUNT),
        'wrap_flag': _u32(guest, WRAP_FLAG),
        'arm_thresholds': [_u32(guest, ARM_THRESHOLD_1),
                           _u32(guest, ARM_THRESHOLD_2)],
        'channel_table': [hex(value) for value in channels],
        'vrmx_registered': list(guest.read_bytes(VRMX_CHANNEL_FLAGS, 2)),
        'vrmx_handle': _u32(guest, VRMX_QUEUE_HANDLE),
        'movie_state': _u32(guest, MOVIE_STATE),
    }


def _make_patched_guest(base_guest, poke_mode, sample_interval, poke_plan=(),
                        enable_channel1=False, ring_pattern=None,
                        enable_vrmx_dispatch=False, ramdmp_load_model=False):
    """Wrap the stock movie-run Guest with the pokes and monitors.

    The pokes and the samples ride the run loop's per-iteration
    ``log_fault_window()`` call, so no new thread or timer is introduced.
    The stop/cont pair around each write burst is atomic from the loop's
    point of view: it polls ``query-status`` only between iterations. The
    monitor itself lives in _VrdbMonitor, free of any Guest base, so its
    failure paths stay unit-testable.
    """

    class VrdbGuest(base_guest):
        def __init__(self, *args):
            super().__init__(*args)
            self.data['vrdb_poke'] = None
            self.data['vrdb_samples'] = []
            self.data['vrdb_pokes'] = []
            self.data['vrdb_chases'] = []
            self.data['vrdb_dispatches'] = []
            self.data['vrdb_injections'] = []
            self._vrdb_monitor = _VrdbMonitor(
                poke_mode, sample_interval, poke_plan=poke_plan,
                enable_channel1=enable_channel1,
                ring_pattern=ring_pattern,
                enable_vrmx_dispatch=enable_vrmx_dispatch)

        def log_fault_window(self):
            try:
                self._vrdb_monitor.tick(self)
            except Exception as error:
                self.data['vrdb_hook_error'] = repr(error)
            return super().log_fault_window()

        def __enter__(self):
            # The harness edits self.command until the `with` statement, so
            # the machine property can only be appended at launch time.
            if ramdmp_load_model:
                index = self.command.index('-M') + 1
                self.command[index] += ',ramdmp-load-model=on'
                self.data['vrdb_ramdmp_load_model'] = True
            return super().__enter__()

        def __exit__(self, kind, value, traceback):
            try:
                self.data['vrdb_final'] = _monitor_row(
                    self, _virtual_seconds(self))
            except Exception as error:
                self.data['vrdb_final_read_error'] = repr(error)
            return super().__exit__(kind, value, traceback)

    return VrdbGuest


class _VrdbMonitor:
    """Apply the SETADS poke, the poke plan and the ring injection.

    Kept independent of the Guest class so the failure paths can be driven
    by unit tests with a stub guest (qmp, rsp, read_bytes, data).
    """

    def __init__(self, poke_mode, sample_interval, poke_plan=(),
                enable_channel1=False, ring_pattern=None,
                enable_vrmx_dispatch=False):
        if sample_interval <= 0:
            raise ValueError('sample_interval must be positive')
        self.poke_mode = poke_mode
        self.sample_interval = sample_interval
        plan = [entry if isinstance(entry, Poke) else Poke(*entry)
                for entry in (poke_plan or ())]
        for entry in plan:
            if entry.at < 0:
                raise ValueError('poke plan time must be >= 0: %r' % (entry,))
            if not 0 <= entry.value <= 0xFF:
                raise ValueError('poke plan value must be a byte: %r'
                                 % (entry,))
        self.poke_plan = sorted(plan, key=lambda entry: entry.at)
        self.enable_channel1 = enable_channel1
        self.enable_vrmx_dispatch = enable_vrmx_dispatch
        self.chase_times = gate_poke_times() if enable_channel1 else []
        self.dispatch_times = dispatch_poke_times() \
            if enable_vrmx_dispatch else []
        self.frames = ring_pattern_frames(ring_pattern) \
            if ring_pattern is not None else None
        self.poke_done = False
        self.plan_index = 0
        self.chase_index = 0
        self.dispatch_index = 0
        self.next_sample = 0.0
        self.gdb_attached = False
        self._next_inject = None
        self._frame_index = 0

    def tick(self, guest):
        virtual = _virtual_seconds(guest)
        if self.poke_mode is not None and not self.poke_done \
                and virtual >= POKE_AT_SECONDS:
            self.poke(guest, virtual)
        self._apply_due_burst(guest, virtual)
        if self.frames is not None:
            self._inject_ring_frame(guest, virtual)
        if virtual >= self.next_sample:
            guest.data['vrdb_samples'].append(_monitor_row(guest, virtual))
            self.next_sample += self.sample_interval

    # -- scheduled plan pokes ---------------------------------------------
    def _apply_due_burst(self, guest, virtual):
        """Run every due plan entry and channel poke in one stop window."""
        due = []
        while self.plan_index < len(self.poke_plan) \
                and self.poke_plan[self.plan_index].at <= virtual:
            due.append(self.poke_plan[self.plan_index])
            self.plan_index += 1
        chase = self.chase_index < len(self.chase_times) \
            and self.chase_times[self.chase_index] <= virtual
        dispatch = self.dispatch_index < len(self.dispatch_times) \
            and self.dispatch_times[self.dispatch_index] <= virtual
        if not due and not chase and not dispatch:
            return
        if chase:
            self.chase_index += 1
        if dispatch:
            self.dispatch_index += 1
        records = [{'at_virtual_seconds': round(virtual, 3),
                    'address': hex(entry.address), 'value': entry.value,
                    'planned_at': entry.at}
                   for entry in due]
        # Store the records before any channel work: a mid-burst failure
        # must leave evidence that the poke was attempted.
        guest.data['vrdb_pokes'].extend(records)
        try:
            guest.qmp.command('stop')
            try:
                self._ensure_gdb_attached(guest)
                for record, entry in zip(records, due):
                    if entry.address == ARMED_WORD:
                        record['kind'] = 'armed_reset'
                        record['word_before'] = _u32(guest, ARMED_WORD)
                    payload = bytes([entry.value])
                    guest.rsp('M%x,1:%s' % (entry.address, payload.hex()))
                    record['readback'] = guest.read_bytes(
                        entry.address, 1)[0]
                if chase:
                    self._chase_partner_capability(
                        guest, virtual, self.chase_times[self.chase_index - 1])
                if dispatch:
                    self._poke_vrmx_dispatch(
                        guest, virtual,
                        self.dispatch_times[self.dispatch_index - 1])
            finally:
                guest.qmp.command('cont')
        except Exception as error:
            for record in records:
                record.setdefault('error', 'poke failed: ' + repr(error))
            raise

    def _chase_partner_capability(self, guest, virtual, planned_at):
        """Poke *(u32*)(*(u64*)(partner+0x9E0)+0xD08) = 1 (gate A word).

        The partner is resolved through the class-0x20 slot
        (0xA03E1E1C8) exactly like FUN_4103c52c(0x20) does; the record
        keeps every pointer and the three preconditions FUN_4103b81c
        checks, so a null chase or a failing precondition is visible in
        the report.
        """
        record = {'at_virtual_seconds': round(virtual, 3),
                  'kind': 'capability_chase',
                  'planned_at': planned_at,
                  'partner_slot': hex(PARTNER_CLASS20_SLOT)}
        guest.data['vrdb_chases'].append(record)
        try:
            partner = struct.unpack(
                '<Q', guest.read_bytes(PARTNER_CLASS20_SLOT, 8))[0]
            record['partner'] = hex(partner)
            if not partner:
                return
            link = struct.unpack(
                '<Q', guest.read_bytes(partner + CAPABILITY_LINK_OFFSET, 8))[0]
            record['capability_object'] = hex(link)
            if not link:
                return
            record['preconditions'] = {
                'cap_0x14': guest.read_bytes(link + 0x14, 1)[0],
                'cap_0x4': _u32(guest, link + 4),
                'partner_0x40': _u32(guest, partner + 0x40),
            }
            target = link + CAPABILITY_WORD_OFFSET
            record['target'] = hex(target)
            record['word_before'] = _u32(guest, target)
            guest.rsp('M%x,4:%s' % (target, struct.pack('<I', 1).hex()))
            record['word_after'] = _u32(guest, target)
        except Exception as error:
            record['error'] = repr(error)

    def _poke_vrmx_dispatch(self, guest, virtual, planned_at):
        """Plan B: force the VrMx dispatch mask bit into the event group.

        The dispatch mask only exists as the queue message the consumer
        thread passes to FUN_4114C070.  Its memory form is the pending
        bits word of the kernel event group behind the queue's wait
        handle: handle = *(u32*)(queue+0x38), object =
        *(u64*)(0xA049AE038 + (handle-1)*8), bits = *(u32*)(object+0x18)
        (FUN_4017b5dc does ``bits |= mask`` there, then wakes matching
        waiters; the consumer waits on pattern 3, so a poked bit 1 rides
        along with the next heartbeat post).  The bit-1 path also
        dereferences the channel-1 slots and capture context, so empty
        slots are filled from channel 0 (both channels register
        FUN_4102d484 as their callback and share the partner layout).
        """
        record = {'at_virtual_seconds': round(virtual, 3),
                  'kind': 'vrmx_dispatch',
                  'planned_at': planned_at,
                  'handle_word': hex(VRMX_QUEUE_HANDLE)}
        guest.data['vrdb_dispatches'].append(record)
        try:
            handle = _u32(guest, VRMX_QUEUE_HANDLE)
            record['handle'] = handle
            if not handle:
                return
            table_entry = KERNEL_HANDLE_TABLE + (handle - 1) * 8
            group = struct.unpack(
                '<Q', guest.read_bytes(table_entry, 8))[0]
            record['event_group'] = hex(group)
            if not group:
                return
            bits = _u32(guest, group + EVENT_GROUP_BITS_OFFSET)
            record['bits_before'] = hex(bits)
            guest.rsp('M%x,4:%s' % (group + EVENT_GROUP_BITS_OFFSET,
                                    struct.pack('<I', bits | 2).hex()))
            record['bits_after'] = hex(
                _u32(guest, group + EVENT_GROUP_BITS_OFFSET))
            channels = struct.unpack(
                '<2Q', guest.read_bytes(VRMX_CHANNEL_TABLE, 16))
            callbacks = struct.unpack(
                '<2Q', guest.read_bytes(VRMX_CHANNEL_TABLE + 0x10, 16))
            record['channels_before'] = [hex(value) for value in channels]
            record['callbacks_before'] = [hex(value) for value in callbacks]
            # Refresh (not fill once): the channel-0 heartbeat re-registers
            # and rotates its object, so a ch1 slot filled earlier goes
            # stale and the next ch1 dispatch dereferences freed memory
            # (run5b crashed through the diagnostic-dump error path this
            # way after the second burst).
            for base, values, name in ((VRMX_CHANNEL_TABLE, channels,
                                        'object'),
                                       (VRMX_CHANNEL_TABLE + 0x10, callbacks,
                                        'callback')):
                if values[0]:
                    guest.rsp('M%x,8:%s' % (base + 8,
                                            struct.pack('<Q', values[0]).hex()))
                    record['refreshed_ch1_%s' % name] = hex(values[0])
            context = guest.read_bytes(VRMX_CHANNEL_CTX, 0x60)
            if channels[0] and any(context):
                guest.rsp('M%x,%x:%s' % (
                    VRMX_CHANNEL_CTX + 0x60, 0x60, context.hex()))
                record['refreshed_ch1_context'] = True
        except Exception as error:
            record['error'] = repr(error)

    # -- Part B ring injection ---------------------------------------------
    def _inject_ring_frame(self, guest, virtual):
        if not (INJECT_FROM <= virtual <= INJECT_UNTIL):
            return
        if self._next_inject is None:
            self._next_inject = virtual
        if virtual < self._next_inject:
            return
        self._next_inject += INJECT_INTERVAL
        frame = self.frames[self._frame_index % len(self.frames)]
        self._frame_index += 1
        record = {'at_virtual_seconds': round(virtual, 3),
                  'frame_index': (self._frame_index - 1) % len(self.frames),
                  'frame': frame.hex()}
        guest.data['vrdb_injections'].append(record)
        writes = ring_write_list(RING_BASE, frame)
        try:
            guest.qmp.command('stop')
            try:
                self._ensure_gdb_attached(guest)
                for address, payload in writes:
                    guest.rsp('M%x,%x:%s' % (address, len(payload),
                                             payload.hex()))
                record['wrote'] = len(writes)
            finally:
                guest.qmp.command('cont')
        except Exception as error:
            record['error'] = repr(error)
            raise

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

    def _ensure_gdb_attached(self, guest):
        if self.gdb_attached:
            return
        guest.rsp('qSupported:multiprocess+', expect_ok=False)
        reply = guest.rsp('vAttach;3', expect_ok=False, accept_stop=True)
        if not reply.startswith(('T', 'S')):
            raise ValueError('could not attach the A53 debug '
                             'process: ' + reply)
        guest.rsp('Hgp3.1')
        self.gdb_attached = True

    def _write_setads(self, guest, poke):
        if not self.gdb_attached:
            self._ensure_gdb_attached(guest)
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


def judge_setads_copy(samples):
    """Ruling 11 addition to the h9 acceptance rules.

    Every sampled row whose flags word has bit 6 set (the h9 flip) must
    read the RAM mirror equal to the bank-8 flash base for the sampled
    ids besides 0x413, proving the h9 copy refreshed the mirror from the
    persisted bank before the flip. Rows before the flip are ignored;
    with no flipped row at all the judgment fails.

    ``nonzero_bank8_pairs`` counts the sampled pairs whose bank-8 byte
    was non-zero; ``weak_form`` is True when that count is zero. QEMU
    boots bank 8 zero, so an all-zero run proves nothing beyond 0==0 and
    must stay distinguishable from the strong form: hardware persisted
    values (or a pre-seeded bank 8) give non-zero pairs, and only then
    does equality prove the copy.
    """
    flipped = [row for row in samples
               if int(row.get('setads_flags_bank8', '0x0'), 16) & 0x40]
    pairs = {}
    for row in flipped:
        for key, pair in row.get('setads_copy_samples', {}).items():
            pairs.setdefault(key, []).append(tuple(pair))
    mismatched = {key: [list(pair) for pair in values
                        if pair[0] != pair[1]]
                  for key, values in pairs.items()
                  if any(mirror != bank8 for mirror, bank8 in values)}
    nonzero = sum(1 for values in pairs.values()
                  for mirror, bank8 in values if bank8 != 0)
    return {'passed': bool(pairs) and not mismatched,
            'flipped_rows': len(flipped),
            'sampled_ids': sorted(pairs),
            'mismatched': {key: [list(pair) for pair in values]
                           for key, values in mismatched.items()},
            'nonzero_bank8_pairs': nonzero,
            'weak_form': nonzero == 0,
            'reason': 'every flipped sample row must read the mirror '
                      'equal to bank 8 for the sampled ids (Ruling 11); '
                      'weak_form=True means every sampled bank-8 byte was '
                      'zero, so equality cannot distinguish a real copy '
                      'from no copy'}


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


def _map_gyr_files_to_frames(gyr_files, frames, injection_count=None):
    """Map each GYR file onto the ring-pattern frame it carries.

    Returns a per-file dict with the matched frame index under one
    consistent interpretation: either every file matches a raw frame or
    every file matches a pair-byte-swapped frame (the two orderings a
    straight s16 copy can produce).  Files are processed in name order,
    which is the export order.  Because the pattern cycles while exports
    only advance, the indices are unwrapped onto a monotone cycle
    position (greedy, steps < cycle length) and the total advance is
    bounded by the number of injected frames when known.
    """
    def swap(frame):
        return b''.join(frame[k:k + 2][::-1] for k in range(0, len(frame), 2))

    variants = (('raw', frames), ('pair-swapped', [swap(f) for f in frames]))
    names = sorted(gyr_files)
    for label, sequence in variants:
        if not all(data in sequence for data in gyr_files.values()):
            continue
        mapping = {name: sequence.index(data) for name, data
                   in sorted(gyr_files.items())}
        indices = [mapping[name] for name in names]
        period = len(sequence)
        # Greedy cyclic unwrap: the export cursor never moves backward
        # and never skips a full cycle between two files.
        positions = [indices[0]]
        for previous, current in zip(indices, indices[1:]):
            step = (current - previous) % period
            positions.append(positions[-1] + step)
        advance_ok = True
        if injection_count is not None:
            advance_ok = positions[-1] < injection_count \
                and positions[0] < injection_count
        return {'variant': label, 'frame_index': mapping,
                'indices': indices, 'positions': positions,
                'advance_within_injections': advance_ok,
                'injection_count': injection_count,
                'all_matched': True}
    return {'variant': None, 'frame_index': {}, 'indices': [],
            'positions': [], 'advance_within_injections': None,
            'injection_count': injection_count, 'all_matched': False}


def _judge(poke, samples, final, evr_directory, gyr_files, *,
           pokes=None, frames=None, chases=None, dispatches=None,
           injections=None):
    """Apply the Task 3 Step 6 and Task 4 acceptance rules.

    Zero content is not failure by itself: the Task 3 rules stay as they
    were, and the Task 4 rules only pass on positive evidence.
    """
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
    # -- Task 4 Part A -----------------------------------------------------
    reset_gap = [row for row in samples
                 if ARMED_RESET_FROM <= row['at_virtual_seconds']
                 <= ARMED_RESET_UNTIL]
    judgment['armed_bit_seen_set_between_resets'] = {
        'passed': any(row['armed'] & 1 for row in reset_gap),
        'observed_armed': [row['armed'] for row in reset_gap]}
    mode4_seen = any(row['mode'] == 4 for row in in_recording)
    armed_seen = any(row['armed'] & 1 for row in reset_gap)
    judgment['export_entered_with_mode4'] = {
        'passed': (bool(gyr_names) or (mode4_seen and armed_seen)),
        'reason': 'GYR files prove export completed; otherwise mode=4 plus '
                  'an observed armed=1 window is the all-green entry '
                  'condition Task 3.5 trace-run4 proved sufficient for '
                  'FUN_4114CE40 entry',
        'gyr_file_count': len(gyr_names),
        'mode4_seen': mode4_seen, 'armed_seen': armed_seen,
        'modes_seen': sorted({row['mode'] for row in in_recording})}
    if pokes is not None:
        failed = [record for record in pokes if 'error' in record
                  or record.get('readback') != record.get('value')]
        judgment['poke_plan_all_applied'] = {
            'passed': bool(pokes) and not failed,
            'planned': len(pokes), 'failed': len(failed)}
    if chases is not None:
        resolved = [record for record in chases
                    if record.get('word_after') == 1]
        errored = [record for record in chases if 'error' in record]
        judgment['channel1_gate_word_poked'] = {
            'passed': bool(resolved) and not errored,
            'chases': len(chases), 'resolved': len(resolved),
            'errored': len(errored)}
    if dispatches is not None:
        applied = [record for record in dispatches
                   if 'bits_after' in record and
                   int(record['bits_after'], 16) & 2]
        errored = [record for record in dispatches if 'error' in record]
        judgment['vrmx_dispatch_bits_poked'] = {
            'passed': bool(applied) and not errored,
            'pokes': len(dispatches), 'applied': len(applied),
            'errored': len(errored)}
    # -- Task 4 Part B -----------------------------------------------------
    if frames is not None:
        adjacent_equal = [
            (a, b) for a, b in zip(gyr_names, gyr_names[1:])
            if gyr_files[a] == gyr_files[b]]
        judgment['gyr_contents_vary'] = {
            'passed': bool(gyr_names) and not adjacent_equal,
            'adjacent_equal_pairs': [list(pair) for pair in adjacent_equal]}
        mapping = _map_gyr_files_to_frames(
            gyr_files, frames, injection_count=len(injections or [])) \
            if gyr_names else {'variant': None, 'all_matched': False,
                               'advance_within_injections': None,
                               'indices': [], 'injection_count':
                               len(injections or [])}
        sampled = {name: gyr_files[name].hex()
                   for name in gyr_names[:3]}
        judgment['gyr_contents_follow_ring_pattern'] = {
            'passed': bool(gyr_names) and mapping['all_matched'] and
                      mapping['advance_within_injections'],
            'mapping': mapping, 'sampled_three_files': sampled}
    return judgment


def run_vrdb_validation(firmware, *, poke_mode, out_dir,
                        sample_interval=SAMPLE_INTERVAL, poke_plan=None,
                        enable_channel1=False, ring_pattern=None,
                        enable_vrmx_dispatch=False, ramdmp_load_model=False):
    """Poke SETADS id 0x413, run the fixed movie sequence, judge the chain.

    `firmware` is a Nikon firmware package (stock or diagnostic); its EG
    module minus the CRC trailer becomes the MAIN image. `poke_mode` is the
    byte to write (4 enables mode 4) or None to skip the poke. `out_dir`
    receives the QEMU run directory, the virtual card and the JSON report.
    `sample_interval` is the monitor sampling period in virtual seconds
    (5.0 by default; 1.0 gives the fine timeline used for break-point
    localization). `poke_plan` adds scheduled gdb ``M`` writes as
    ``(virtual_seconds, address, value)`` triples. `enable_channel1`
    applies the Task 4 Part A plan A recipe (capability-gate chase pokes
    across the stream-creation window plus armed resets from 37.5 s).
    `enable_vrmx_dispatch` applies plan B instead (VrMx queue bits-word
    pokes plus channel-1 pointer fills; also adds the armed resets).
    `ring_pattern` (bytes, multiple of 12) injects one 12-byte frame per
    500 ms into the three gyro snapshot ring slots (Task 4 Part B).
    `ramdmp_load_model` appends the z8-qemu machine property
    ``ramdmp-load-model=on`` (DECLARED: the one diagnostic-dump load at
    0x40c07c24 reads 0 instead of stopping on unmodelled device words).
    """
    if sample_interval <= 0:
        raise ValueError('sample_interval must be positive')
    requested_poke_plan = poke_plan     # caller's argument, for the report
    channel_plan = channel1_poke_plan()
    if enable_channel1 or enable_vrmx_dispatch:
        poke_plan = list(poke_plan or ()) + channel_plan
    frames = ring_pattern_frames(ring_pattern) \
        if ring_pattern is not None else None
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
                                        sample_interval, poke_plan,
                                        enable_channel1, ring_pattern,
                                        enable_vrmx_dispatch,
                                        ramdmp_load_model)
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
    pokes = result.get('vrdb_pokes', [])
    chases = result.get('vrdb_chases', [])
    dispatches = result.get('vrdb_dispatches', [])
    injections = result.get('vrdb_injections', [])
    _z8qemu_on_path()
    from inspect_virtual_exfat import catalog
    rows = catalog(card)['files']
    evr_directory = any(row['directory'] and row['path'].upper() == 'EVR'
                        for row in rows)
    evr_files = _extract_evr_from_path(card)
    gyr_files = {name: data for name, data in evr_files.items()
                 if name.upper().startswith('GYR') and name.upper().endswith('.BIN')}
    judgment = _judge(poke, samples, final, evr_directory, gyr_files,
                      pokes=pokes if poke_plan else None, frames=frames,
                      chases=chases if enable_channel1 else None,
                      dispatches=dispatches if enable_vrmx_dispatch else None,
                      injections=injections)
    passed = all(item['passed'] for item in judgment.values()) and harness_error is None
    report = {
        'passed': passed,
        'harness_error': harness_error,
        'hook_error': result.get('vrdb_hook_error'),
        'final_read_error': result.get('vrdb_final_read_error'),
        'ramdmp_load_model': bool(ramdmp_load_model),
        'firmware': str(firmware),
        'main_sha256': main_sha,
        'stock_main': main_sha == STOCK_MAIN_SHA256,
        'poke': poke,
        'poke_plan': [list(entry) for entry in (requested_poke_plan or ())],
        'pokes': pokes,
        'capability_chases': chases,
        'vrmx_dispatches': dispatches,
        'ring_pattern': ring_pattern.hex()
                        if isinstance(ring_pattern, (bytes, bytearray)) else
                        (bytes(ring_pattern).hex()
                         if ring_pattern is not None else None),
        'ring_injections': injections,
        'mode_word_samples': samples,
        'final': final,
        'recording_window': [RECORDING_FROM, RECORDING_UNTIL],
        'sample_interval': sample_interval,
        'evr_directory_present': evr_directory,
        'evr_files': {name: len(data) for name in sorted(evr_files)},
        'gyr_files': {name: data.hex() for name, data in sorted(gyr_files.items())},
        'judgment': judgment,
        'setads_copy_judgment': judge_setads_copy(samples),
        'checks_total': len(result.get('checks', [])),
        'delivered_contacts': len(result.get('delivered_contacts', [])),
        'card_path': str(card),
    }
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    return {'passed': passed,
            'poke': poke,
            'pokes': pokes,
            'capability_chases': chases,
            'vrmx_dispatches': dispatches,
            'ring_injections': injections,
            'mode_word_samples': samples,
            'write_index_final': final.get('write_index') if final else None,
            'gyr_files': {name: data.hex() for name, data in sorted(gyr_files.items())},
            'report_path': str(report_path),
            'judgment': judgment,
            'setads_copy_judgment': report['setads_copy_judgment'],
            'harness_error': harness_error}
