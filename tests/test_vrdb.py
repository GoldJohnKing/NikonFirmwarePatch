"""Parser tests for the VrDb runtime validation script (gyrodiag.qemu_vrdb).

The fixture is a minimal hand-built exFAT volume (no MBR, one FAT, one
cluster heap) holding an EVR directory with two 12-byte Gyr payloads.
Building it here keeps the unit test offline; gyrodiag.qemu_card.py has no
card-construction primitives of its own (it only snapshots and audits).
"""
import re
import struct
import sys
import types
import unittest

from gyrodiag.qemu_vrdb import extract_evr_files

CLUSTER = 512
FAT_SECTOR = 24
HEAP_SECTOR = 25
FAT_BYTE = FAT_SECTOR * 512
HEAP_BYTE = HEAP_SECTOR * 512


def _entry_set_checksum(blob):
    """exFAT entry-set checksum; bytes 2 and 3 of the set are skipped."""
    checksum = 0
    for index, value in enumerate(blob):
        if index in (2, 3):
            continue
        checksum = (((checksum >> 1) | ((checksum & 1) << 15)) + value) & 0xFFFF
    return checksum


def _file_entry_set(name, *, directory=False, first_cluster, data_length):
    """One 0x85/0xC0/0xC1 file entry set for a no-FAT-chain cluster run."""
    name_utf16 = name.encode('utf-16-le')
    if len(name_utf16) > 30:
        raise ValueError('fixture name too long')
    entry = bytearray(96)
    entry[0] = 0x85
    entry[1] = 2  # stream + name secondaries
    struct.pack_into('<H', entry, 4, 0x10 if directory else 0)
    entry[32] = 0xC0
    entry[33] = 0x03  # allocation possible, no FAT chain
    entry[35] = len(name)
    struct.pack_into('<Q', entry, 40, data_length)  # valid bytes
    struct.pack_into('<I', entry, 52, first_cluster)
    struct.pack_into('<Q', entry, 56, data_length)
    entry[64] = 0xC1
    entry[65] = 0x01
    entry[66:66 + len(name_utf16)] = name_utf16
    struct.pack_into('<H', entry, 2, _entry_set_checksum(entry))
    return bytes(entry)


def build_evr_card(files):
    """Build a minimal exFAT volume image with A:\\EVR holding `files`."""
    payloads = list(files.items())
    cluster_count = 2 + len(payloads)  # root directory, EVR directory, data
    image = bytearray(HEAP_BYTE + cluster_count * CLUSTER)
    image[0:3] = b'\xeb\x76\x90'
    image[3:11] = b'EXFAT   '
    image[108] = 9  # bytes per sector shift: 512
    image[109] = 0  # sectors per cluster shift: 1
    struct.pack_into('<IIIII', image, 80, FAT_SECTOR, 1, HEAP_SECTOR,
                     cluster_count, 2)
    image[510:512] = b'\x55\xaa'
    for cluster in range(2, 2 + cluster_count):
        struct.pack_into('<I', image, FAT_BYTE + cluster * 4, 0xFFFFFFFF)

    def cluster_span(cluster):
        start = HEAP_BYTE + (cluster - 2) * CLUSTER
        return start, start + CLUSTER

    evr_directory = bytearray(CLUSTER)
    offset = 0
    data_cluster = 4
    for name, payload in payloads:
        entry = _file_entry_set(name, first_cluster=data_cluster,
                                data_length=len(payload))
        evr_directory[offset:offset + len(entry)] = entry
        offset += len(entry)
        start, _ = cluster_span(data_cluster)
        image[start:start + len(payload)] = payload
        data_cluster += 1
    root_entry = _file_entry_set('EVR', directory=True, first_cluster=3,
                                 data_length=CLUSTER)
    start, end = cluster_span(2)
    image[start:end] = root_entry + bytes(CLUSTER - len(root_entry))
    start, end = cluster_span(3)
    image[start:end] = evr_directory
    return bytes(image)


class ExtractEvrFiles(unittest.TestCase):
    def test_extracts_both_gyr_files_with_exact_payloads(self):
        first = bytes.fromhex('000102030405060708090a0b')
        second = bytes(range(11, -1, -1))
        card = build_evr_card({'GYR00000.BIN': first,
                               'GYR00001.BIN': second})
        self.assertEqual(extract_evr_files(card),
                         {'GYR00000.BIN': first, 'GYR00001.BIN': second})

    def test_returns_empty_mapping_when_card_has_no_evr_directory(self):
        card = build_evr_card({})
        root_entry = _file_entry_set('OTHER', directory=True, first_cluster=3,
                                     data_length=CLUSTER)
        start = HEAP_BYTE
        card = bytearray(card)
        card[start:start + len(root_entry)] = root_entry
        self.assertEqual(extract_evr_files(bytes(card)), {})


class PatchedRunEnvironment(unittest.TestCase):
    """The runpy harness reuses process globals; they must restore on exit."""

    def test_overrides_apply_and_restore_even_after_exception(self):
        from gyrodiag.qemu_vrdb import _patched_run_environment
        full_guest = types.SimpleNamespace(Guest='stock-guest',
                                           MAIN_SHA='stock-sha-full')
        runtime = types.SimpleNamespace(MAIN_SHA='stock-sha-runtime')
        argv_before = list(sys.argv)
        with self.assertRaises(RuntimeError):
            with _patched_run_environment(full_guest, runtime, 'new-sha',
                                          ['run_movie.py'], 'patched-guest'):
                self.assertEqual(full_guest.Guest, 'patched-guest')
                self.assertEqual(full_guest.MAIN_SHA, 'new-sha')
                self.assertEqual(runtime.MAIN_SHA, 'new-sha')
                self.assertEqual(sys.argv, ['run_movie.py'])
                raise RuntimeError('harness failed')
        self.assertEqual(full_guest.Guest, 'stock-guest')
        self.assertEqual(full_guest.MAIN_SHA, 'stock-sha-full')
        self.assertEqual(runtime.MAIN_SHA, 'stock-sha-runtime')
        self.assertEqual(sys.argv, argv_before)


class _FakeQmp:
    def __init__(self, virtual_ns=0):
        self.virtual_ns = virtual_ns
        self.commands = []

    def command(self, name, *args, **kwargs):
        self.commands.append(name)
        if name == 'qom-get':
            return '{"virtual_ns": %d}' % self.virtual_ns
        return None


class _FailingPokeGuest:
    """Stops and samples fine, but the gdb write channel is gone."""

    def __init__(self):
        self.data = {'vrdb_poke': None, 'vrdb_samples': [],
                     'vrdb_pokes': [], 'vrdb_chases': [],
                     'vrdb_dispatches': [], 'vrdb_injections': []}
        self.qmp = _FakeQmp()

    def rsp(self, command, **kwargs):
        raise RuntimeError('gdb gone')

    def read_bytes(self, address, size):
        return bytes(size)


class _ScriptedGuest:
    """Dict-backed guest whose rsp channel applies gdb ``M`` writes."""

    def __init__(self):
        self.data = {'vrdb_poke': None, 'vrdb_samples': [], 'vrdb_pokes': [],
                     'vrdb_chases': [], 'vrdb_dispatches': [],
                     'vrdb_injections': []}
        self.qmp = _FakeQmp()
        self.memory = {}
        self.rsp_log = []

    def read_bytes(self, address, size):
        chunk = self.memory.get(address)
        if chunk is None:
            return bytes(size)
        return chunk[:size].ljust(size, b'\0')

    def rsp(self, command, **kwargs):
        self.rsp_log.append(command)
        if command.startswith('vAttach'):
            return 'T05thread:p03.02;'
        if command.startswith('M'):
            head, payload = command.split(':', 1)
            length = int(head.split(',')[1], 16)
            self.memory[int(head[1:].split(',')[0], 16)] = \
                bytes.fromhex(payload)[:length]
            return 'OK'
        return 'OK'


class Channel1Recipe(unittest.TestCase):
    """The Part A/B schedules built from the Task 3.5 constants."""

    def test_channel1_plan_is_armed_resets_only(self):
        from gyrodiag.qemu_vrdb import channel1_poke_plan, ARMED_WORD
        plan = channel1_poke_plan()
        self.assertEqual([entry.at for entry in plan][0], 37.5)
        self.assertEqual([entry.at for entry in plan][-1], 55.0)
        self.assertEqual(len(plan), 36)
        self.assertTrue(all(entry.address == ARMED_WORD and entry.value == 1
                            for entry in plan))

    def test_gate_times_cover_the_whole_stream_creation_window(self):
        from gyrodiag.qemu_vrdb import gate_poke_times
        times = gate_poke_times()
        self.assertEqual((times[0], times[-1]), (19.0, 55.0))
        self.assertEqual(len(times), 73)
        self.assertEqual(times[1] - times[0], 0.5)

    def test_dispatch_times_match_the_armed_window(self):
        from gyrodiag.qemu_vrdb import dispatch_poke_times
        times = dispatch_poke_times()
        self.assertEqual((times[0], times[-1]), (37.5, 55.0))
        self.assertEqual(len(times), 36)


class RingHelpers(unittest.TestCase):

    def test_frames_split_and_validation(self):
        from gyrodiag.qemu_vrdb import ring_pattern_frames
        pattern = bytes(range(24))
        self.assertEqual(ring_pattern_frames(pattern),
                         [bytes(range(12)), bytes(range(12, 24))])
        with self.assertRaises(ValueError):
            ring_pattern_frames(b'')
        with self.assertRaises(ValueError):
            ring_pattern_frames(bytes(13))
        with self.assertRaises(ValueError):
            ring_pattern_frames('not-bytes')

    def test_write_list_covers_three_slots_six_offsets(self):
        from gyrodiag.qemu_vrdb import (ring_write_list, RING_BASE,
                                        RING_SLOT_STRIDE, RING_VALUE_OFFSETS)
        frame = bytes.fromhex('000102030405060708090a0b')
        writes = dict(ring_write_list(RING_BASE, frame))
        self.assertEqual(len(writes), 18)
        for slot in range(3):
            for pair, offset in enumerate(RING_VALUE_OFFSETS):
                address = RING_BASE + slot * RING_SLOT_STRIDE + offset
                self.assertEqual(
                    writes[address], frame[pair * 2:pair * 2 + 2])


class MonitorBursts(unittest.TestCase):

    def test_plan_entries_are_invalidated(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor, Poke
        with self.assertRaises(ValueError):
            _VrdbMonitor(4, 5.0, poke_plan=[Poke(-1, 0xA0496E43C, 1)])
        with self.assertRaises(ValueError):
            _VrdbMonitor(4, 5.0, poke_plan=[Poke(1, 0xA0496E43C, 0x100)])

    def test_due_pokes_apply_in_one_stop_window(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor, Poke, ARMED_WORD
        guest = _ScriptedGuest()
        monitor = _VrdbMonitor(4, 5.0,
                               poke_plan=[Poke(20.0, ARMED_WORD, 1),
                                          Poke(20.5, ARMED_WORD, 1)])
        guest.qmp.virtual_ns = int(21.0e9)
        monitor._apply_due_burst(guest, 21.0)
        self.assertEqual([r['readback'] for r in guest.data['vrdb_pokes']],
                         [1, 1])
        self.assertEqual(guest.qmp.commands.count('stop'), 1)
        self.assertEqual(guest.qmp.commands.count('cont'), 1)

    def test_chase_writes_the_gate_word_through_the_pointer_chain(self):
        from gyrodiag.qemu_vrdb import (_VrdbMonitor, PARTNER_CLASS20_SLOT,
                                        CAPABILITY_LINK_OFFSET,
                                        CAPABILITY_WORD_OFFSET)
        import struct
        guest = _ScriptedGuest()
        partner, capability = 0x10d00000, 0x10d10000
        guest.memory[PARTNER_CLASS20_SLOT] = struct.pack('<Q', partner)
        guest.memory[partner + CAPABILITY_LINK_OFFSET] = \
            struct.pack('<Q', capability)
        monitor = _VrdbMonitor(4, 5.0, enable_channel1=True)
        guest.qmp.virtual_ns = int(19.5e9)
        monitor._apply_due_burst(guest, 19.5)
        chases = guest.data['vrdb_chases']
        self.assertEqual(len(chases), 1)
        record = chases[0]
        self.assertEqual(record['partner'], hex(partner))
        self.assertEqual(record['target'],
                         hex(capability + CAPABILITY_WORD_OFFSET))
        self.assertEqual(record['word_before'], 0)
        self.assertEqual(record['word_after'], 1)
        # The chase runs on its own schedule, not only alongside pokes.
        guest.qmp.virtual_ns = int(20.0e9)
        monitor._apply_due_burst(guest, 20.0)
        self.assertEqual(len(guest.data['vrdb_chases']), 2)

    def test_null_partner_chase_records_and_retries(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor
        guest = _ScriptedGuest()
        monitor = _VrdbMonitor(4, 5.0, enable_channel1=True)
        monitor._apply_due_burst(guest, 19.0)
        record = guest.data['vrdb_chases'][0]
        self.assertEqual(record['partner'], '0x0')
        self.assertNotIn('word_after', record)

    def test_dispatch_poke_sets_bit1_and_refreshes_channel1(self):
        from gyrodiag.qemu_vrdb import (_VrdbMonitor, VRMX_QUEUE_HANDLE,
                                        KERNEL_HANDLE_TABLE,
                                        EVENT_GROUP_BITS_OFFSET,
                                        VRMX_CHANNEL_TABLE, VRMX_CHANNEL_CTX)
        import struct
        guest = _ScriptedGuest()
        group = 0xA1000000
        guest.memory[VRMX_QUEUE_HANDLE] = struct.pack('<I', 0x11E)
        guest.memory[KERNEL_HANDLE_TABLE + (0x11E - 1) * 8] = \
            struct.pack('<Q', group)
        guest.memory[group + EVENT_GROUP_BITS_OFFSET] = struct.pack('<I', 1)
        guest.memory[VRMX_CHANNEL_TABLE] = struct.pack(
            '<2Q', 0x10d00000, 0xdead0000)
        guest.memory[VRMX_CHANNEL_TABLE + 0x10] = struct.pack(
            '<2Q', 0x4102d484, 0xdead0004)
        guest.memory[VRMX_CHANNEL_CTX] = bytes(range(1, 0x61))
        monitor = _VrdbMonitor(4, 5.0, enable_vrmx_dispatch=True)
        monitor._apply_due_burst(guest, 37.5)
        record = guest.data['vrdb_dispatches'][0]
        self.assertEqual(record['handle'], 0x11E)
        self.assertEqual(record['event_group'], hex(group))
        self.assertEqual(record['bits_before'], '0x1')
        self.assertEqual(record['bits_after'], '0x3')
        # A stale ch1 slot is overwritten with the live ch0 values.
        self.assertEqual(record['refreshed_ch1_object'], '0x10d00000')
        self.assertEqual(record['refreshed_ch1_callback'], '0x4102d484')
        self.assertTrue(record['refreshed_ch1_context'])
        self.assertEqual(
            guest.memory[VRMX_CHANNEL_CTX + 0x60], bytes(range(1, 0x61)))
        self.assertEqual(
            guest.memory[VRMX_CHANNEL_TABLE + 8], struct.pack('<Q', 0x10d00000))

    def test_failed_burst_raises_but_keeps_records(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor, Poke, ARMED_WORD
        guest = _FailingPokeGuest()
        monitor = _VrdbMonitor(4, 5.0, poke_plan=[Poke(20.0, ARMED_WORD, 1)])
        with self.assertRaises(RuntimeError):
            monitor._apply_due_burst(guest, 20.5)
        record = guest.data['vrdb_pokes'][0]
        self.assertIn('poke failed', record['error'])

    def test_tick_injects_one_frame_per_interval(self):
        from gyrodiag.qemu_vrdb import (_VrdbMonitor, RING_BASE,
                                        RING_VALUE_OFFSETS)
        guest = _ScriptedGuest()
        monitor = _VrdbMonitor(None, 5.0, ring_pattern=bytes(range(24)))
        guest.qmp.virtual_ns = int(37.2e9)
        monitor.tick(guest)
        self.assertEqual(len(guest.data['vrdb_injections']), 1)
        frame = bytes(range(12))
        for address, payload in [(RING_BASE + offset,
                                  frame[pair * 2:pair * 2 + 2])
                                 for pair, offset
                                 in enumerate(RING_VALUE_OFFSETS)]:
            self.assertEqual(guest.memory[address], payload)
        guest.qmp.virtual_ns = int(37.8e9)
        monitor.tick(guest)
        self.assertEqual(len(guest.data['vrdb_injections']), 2)
        guest.qmp.virtual_ns = int(56.0e9)
        monitor.tick(guest)
        self.assertEqual(len(guest.data['vrdb_injections']), 2)


class MapGyrFilesToFrames(unittest.TestCase):

    FRAMES = [bytes([0x10 * index + pair for pair in range(12)])
              for index in range(3)]

    def test_raw_and_swapped_variants(self):
        from gyrodiag.qemu_vrdb import _map_gyr_files_to_frames
        raw = _map_gyr_files_to_frames(
            {'GYR00000.BIN': self.FRAMES[1]}, self.FRAMES, 10)
        self.assertEqual((raw['variant'], raw['all_matched']),
                         ('raw', True))
        swapped_file = b''.join(
            self.FRAMES[2][k:k + 2][::-1] for k in range(0, 12, 2))
        swapped = _map_gyr_files_to_frames(
            {'GYR00000.BIN': swapped_file}, self.FRAMES, 10)
        self.assertEqual((swapped['variant'], swapped['all_matched']),
                         ('pair-swapped', True))
        missing = _map_gyr_files_to_frames(
            {'GYR00000.BIN': bytes(12)}, self.FRAMES, 10)
        self.assertFalse(missing['all_matched'])

    def test_repeating_cycle_wraps_more_than_once(self):
        from gyrodiag.qemu_vrdb import _map_gyr_files_to_frames
        names = ['GYR%05d.BIN' % index for index in range(6)]
        files = {name: self.FRAMES[index % 3]
                 for index, name in enumerate(names)}
        mapping = _map_gyr_files_to_frames(files, self.FRAMES, 100)
        self.assertTrue(mapping['all_matched'])
        self.assertTrue(mapping['advance_within_injections'])
        self.assertEqual(mapping['positions'],
                         [0, 1, 2, 3, 4, 5])

    def test_advance_beyond_injection_count_fails(self):
        from gyrodiag.qemu_vrdb import _map_gyr_files_to_frames
        files = {'GYR00000.BIN': self.FRAMES[0],
                 'GYR00001.BIN': self.FRAMES[2]}
        mapping = _map_gyr_files_to_frames(files, self.FRAMES, 2)
        self.assertTrue(mapping['all_matched'])
        self.assertFalse(mapping['advance_within_injections'])


class Task4Judgments(unittest.TestCase):

    def _row(self, at, mode=0, armed=0, write_index=0):
        return {'at_virtual_seconds': at, 'mode': mode, 'armed': armed,
                'write_index': write_index}

    def test_export_criterion_falls_back_to_mode4_and_armed(self):
        from gyrodiag.qemu_vrdb import _judge
        samples = [self._row(40.0, mode=4, armed=1)]
        judgment = _judge(None, samples, {'write_index': 0, 'armed': 1},
                          False, {})
        entry = judgment['export_entered_with_mode4']
        self.assertTrue(entry['passed'])
        self.assertFalse(entry['gyr_file_count'])

    def test_channel1_and_dispatch_judgments(self):
        from gyrodiag.qemu_vrdb import _judge
        judgment = _judge(None, [], None, False, {},
                          chases=[{'word_after': 1}],
                          dispatches=[{'bits_after': '0x3'}])
        self.assertTrue(judgment['channel1_gate_word_poked']['passed'])
        self.assertTrue(judgment['vrmx_dispatch_bits_poked']['passed'])
        failed = _judge(None, [], None, False, {},
                        chases=[{'partner': '0x0'}],
                        dispatches=[{'bits_after': '0x1'}])
        self.assertFalse(failed['channel1_gate_word_poked']['passed'])
        self.assertFalse(failed['vrmx_dispatch_bits_poked']['passed'])

    def test_ring_judgment_uses_injection_bound(self):
        from gyrodiag.qemu_vrdb import _judge
        frames = [bytes([index] * 12) for index in range(2)]
        files = {'GYR00000.BIN': frames[0], 'GYR00001.BIN': frames[1]}
        judgment = _judge(None, [], None, True, files, frames=frames,
                          injections=[{}] * 10)
        self.assertTrue(judgment['gyr_contents_vary']['passed'])
        self.assertTrue(
            judgment['gyr_contents_follow_ring_pattern']['passed'])
        tight = _judge(None, [], None, True, files, frames=frames,
                       injections=[{}])
        self.assertFalse(
            tight['gyr_contents_follow_ring_pattern']['passed'])


class _StubBase:
    """Minimal Guest stand-in: command list plus context-manager."""

    def __init__(self):
        self.data = {}
        self.command = ['qemu', '-M', 'nikon-z8-full-lab,zr-sd-empty-fixture=on']

    def log_fault_window(self):
        return '', False

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        return False


class RamdmpLoadModelProperty(unittest.TestCase):

    def test_property_appended_at_enter_after_harness_edits(self):
        from gyrodiag.qemu_vrdb import _make_patched_guest
        cls = _make_patched_guest(_StubBase, None, 5.0,
                                  ramdmp_load_model=True)
        guest = cls()
        guest.command[2] += ',mcu-image=/firmware/EX.bi'  # late harness edit
        with guest:
            self.assertTrue(guest.command[2].endswith(',ramdmp-load-model=on'))
            self.assertTrue(guest.data['vrdb_ramdmp_load_model'])
        cls_off = _make_patched_guest(_StubBase, None, 5.0)
        with cls_off() as plain:
            self.assertNotIn('ramdmp-load-model', plain.command[2])
            self.assertNotIn('vrdb_ramdmp_load_model', plain.data)


class VrdbMonitorPoke(unittest.TestCase):
    """A poke that fails midway must still leave a labelled record."""

    def test_failed_write_leaves_ran_and_error_fields(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor
        guest = _FailingPokeGuest()
        monitor = _VrdbMonitor(4, 5.0)
        with self.assertRaises(RuntimeError):
            monitor.poke(guest, 10.0)
        poke = guest.data['vrdb_poke']
        self.assertIsNotNone(poke)
        self.assertTrue(poke['ran'])
        self.assertEqual(poke['mode'], 4)
        self.assertIn('poke failed', poke['error'])
        self.assertIn('gdb gone', poke['error'])
        # A failed poke must not retry on later ticks.
        monitor.tick(guest)
        self.assertIs(guest.data['vrdb_poke'], poke)

    def test_missed_window_records_error_without_write(self):
        from gyrodiag.qemu_vrdb import _VrdbMonitor
        guest = _FailingPokeGuest()
        monitor = _VrdbMonitor(4, 5.0)
        with self.assertRaises(AssertionError):
            monitor.poke(guest, 16.5)
        poke = guest.data['vrdb_poke']
        self.assertTrue(poke['ran'])
        self.assertIn('poke window missed', poke['error'])


class H9SetadsEnable(unittest.TestCase):
    """Static assertions on the built diagnostic unit's machine code (h9).

    gyrodiag.build.compile_code produces the exact byte blob that make_eg
    places at the code cave, so disassembling those bytes is disassembling
    the shipped unit. The assertions pin the Task 5 Step 3 contract: the
    init hook must set bit 6 of the SETADS bank-8 flag word (getter routes
    to the RAM mirror), must store mode 4 into the mirror slot for id
    0x413, and must never call the stock write-back notifier
    FUN_40d6d048 (flash persistence). Every direct or resolved indirect
    call target must stay inside the unit or the known stock entry
    whitelist.
    """

    CODE_BASE = 0x40B80000
    STATE_VA = 0xA02816000
    TASK_OBJECT_OFFSET = 0x30          # offsetof(State, task)
    TASK_CLEAN = 0x40D2B8B8            # *(task + 0x48)
    TASK_SIGNAL = 0x40C002A0           # *(task + 0x50)
    VRDB_FLAG_WORD = 0xA03424E08       # flags[8] = 0xA03424B48 + 8*0x58
    VRDB_MIRROR_SLOT = 0xA03452803     # 0xA034523F0 + 0x413
    VRDB_BANK8_BASE = 0x45A40000       # FUN_40d6cc94(8) resolved bank base
    VRDB_MIRROR_BASE = 0xA034523F0     # RAM mirror table base
    VRDB_COPY_BYTES = 0x1FFFC          # FUN_40d714f0 / FUN_40d6f204 length
    VRDB_MODE = 4
    VRDB_WRITEBACK_SUBMIT = 0x40D6D048
    VRDB_STOCK_CALLS = frozenset((
        0x40EBD14C,   # ORIGINAL_T3
        0x41150468,   # ORIGINAL_INIT
        0x40EBF170,   # ORIGINAL_REQUEST
        0x40CA1A4C,   # ORIGINAL_MOVIE_OPEN
        0x40C011FC,   # FILE_TASK_DESC
        0x40C0020C,   # CREATE_TASK
        0x40C00298,   # RUN_TASK
        0x40C002A0,   # SIGNAL_TASK
        0x40D2BDAC,   # WAIT_EVENT
        0x402DB1AC,   # EXISTS
        0x402DAD04,   # CREATE
        0x402DABB8,   # WRITE
        0x402DAAAC,   # CLOSE
        0x40D2B8B8,   # CLEAN
    ))
    # Instructions that write their first operand register. cmp/cmn only
    # set NZCV and must not invalidate the operand's tracked value.
    _WRITES_DEST = frozenset((
        'mov', 'movk', 'mvn', 'neg', 'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh',
        'ldrsw', 'ldur', 'ldurb', 'adr', 'adrp', 'add', 'sub', 'subs',
        'adds', 'orr', 'and', 'ands', 'eor', 'bic', 'lsl', 'lsr', 'asr',
        'sxtw', 'sxtb', 'sxth', 'uxtw', 'uxtb', 'cset', 'cinc', 'mul',
        'madd', 'mrs', 'csel', 'csinc'))

    def _scan_unit(self, code):
        """One linear pass tracking register constants and memory tags.

        Task-object function pointers are tracked specially: the stock
        task objects store CLEAN at +0x48 and SIGNAL_TASK at +0x50 (the
        h8 writer already relies on both facts), so a load through the
        known state pointer resolves those two calls. The pass also
        records event addresses for the Ruling 11 ordering assertions:
        the bank8->mirror copy loop, the 0x413 slot store and the flag
        bit-6 write, plus every constant materialized into a register.
        """
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        regs = {}
        tags = {}
        calls = []
        found = {'flag_bit6_set': False, 'mirror_mode_store': False,
                 'copy_load_addr': None, 'copy_store_addr': None,
                 'slot_store_addr': None, 'flag_flip_addr': None,
                 'values_seen': set()}
        byte_loads = []
        byte_stores = []
        backward_branches = []

        def canon(name):
            if name and name[0] in 'wx' and name[1:].isdigit():
                return 'x' + name[1:]
            return None

        def kill(name):
            base = canon(name)
            if base:
                regs.pop(base, None)
                tags.pop(base, None)

        def parse_imm(text):
            match = re.search(r'#(-?0x[0-9a-fA-F]+|-?\d+)', text)
            return int(match.group(1), 0) if match else None

        def parse_shift(text):
            match = re.search(r'lsl #(\d+)', text)
            return int(match.group(1)) if match else 0

        for ins in md.disasm(code, self.CODE_BASE):
            mnemonic, ops = ins.mnemonic, ins.op_str
            parts = [part.strip() for part in ops.split(',')]
            dest = parts[0] if parts else ''
            dest_base = canon(dest)
            imm = parse_imm(ops)
            if imm is not None and dest_base:
                found['values_seen'].add(imm & 0xFFFFFFFFFFFFFFFF)
            if mnemonic.startswith('b') or mnemonic in ('cbz', 'cbnz'):
                match = re.search(r'#(0x[0-9a-fA-F]+)', ops)
                if match and int(match.group(1), 16) < ins.address:
                    backward_branches.append((int(match.group(1), 16),
                                              ins.address))
            if mnemonic == 'mov':
                kill(dest)
                if imm is not None and dest_base:
                    regs[dest_base] = imm & 0xFFFFFFFFFFFFFFFF
                elif len(parts) >= 2 and canon(parts[1]) and \
                        canon(parts[1]) in regs:
                    regs[dest_base] = regs[canon(parts[1])]
            elif mnemonic == 'movk':
                if dest_base in regs and imm is not None:
                    shift = parse_shift(ops)
                    mask = 0xFFFF << shift
                    regs[dest_base] = (regs[dest_base] & ~mask) | \
                                      ((imm & 0xFFFF) << shift)
                    regs[dest_base] &= 0xFFFFFFFFFFFFFFFF
                else:
                    kill(dest)
            elif mnemonic in ('ldr', 'ldur', 'ldrb', 'ldurb', 'ldrsw'):
                kill(dest)
                rest = ops.split(',', 1)[1].strip() if ',' in ops else ''
                if rest.startswith('#') and dest_base:
                    # pc-relative literal-pool load; capstone shows the
                    # target address as the immediate.
                    at = int(rest[1:], 0) - self.CODE_BASE
                    size = 4 if dest.startswith('w') else 8
                    if 0 <= at <= len(code) - size:
                        regs[dest_base] = int.from_bytes(
                            code[at:at + size], 'little')
                else:
                    match = re.match(
                        r'\[(x\d+)(?:, #(-?0x[0-9a-fA-F]+))?\]?(?:, #.+)?',
                        rest)
                    if match and match.group(1) in regs:
                        base = regs[match.group(1)] + \
                            (int(match.group(2), 0)
                             if match.group(2) else 0)
                        if base == self.VRDB_FLAG_WORD and \
                                'b' not in mnemonic:
                            tags[dest_base] = 'flags_word'
                        if 'b' in mnemonic:
                            byte_loads.append((ins.address, dest_base, base))
                        # Task-object slots: the state pointer plus the
                        # fixed task offsets resolves CLEAN and
                        # SIGNAL_TASK for indirect blr whitelisting.
                        if base == self.STATE_VA + self.TASK_OBJECT_OFFSET \
                                + 0x48:
                            regs[dest_base] = self.TASK_CLEAN
                        if base == self.STATE_VA + self.TASK_OBJECT_OFFSET \
                                + 0x50:
                            regs[dest_base] = self.TASK_SIGNAL
            elif mnemonic == 'adrp' and dest_base:
                match = re.search(r'#(0x[0-9a-fA-F]+)', ops)
                kill(dest)
                if match:
                    regs[dest_base] = int(match.group(1), 16)
            elif mnemonic in ('add', 'sub') and dest_base:
                kill(dest)
                if len(parts) >= 3 and canon(parts[1]) in regs and \
                        imm is not None and '[' not in ops:
                    delta = imm if mnemonic == 'add' else -imm
                    regs[dest_base] = (regs[canon(parts[1])] + delta) & \
                        0xFFFFFFFFFFFFFFFF
            elif mnemonic == 'orr':
                if dest_base:
                    source = canon(parts[1]) if len(parts) > 1 else None
                    if source in tags and source not in regs and \
                            imm is not None and imm & 0x40:
                        kill(dest)
                        tags[dest_base] = 'flags_or_bit6'
                    elif source in regs and imm is not None:
                        kill(dest)
                        regs[dest_base] = (regs[source] | imm) & \
                                          0xFFFFFFFFFFFFFFFF
                    else:
                        kill(dest)
            elif mnemonic in ('str', 'stur', 'strb', 'sturb'):
                rest = ops.split(',', 1)[1].strip() if ',' in ops else ''
                match = re.match(
                    r'\[(x\d+)(?:, #(-?0x[0-9a-fA-F]+))?\]?(?:, #.+)?',
                    rest)
                if not match or match.group(1) not in regs:
                    continue
                base = regs[match.group(1)] + \
                    (int(match.group(2), 0) if match.group(2) else 0)
                source = canon(dest)
                if base == self.VRDB_FLAG_WORD and mnemonic in ('str', 'stur') \
                        and tags.get(source) == 'flags_or_bit6':
                    found['flag_bit6_set'] = True
                    found['flag_flip_addr'] = ins.address
                if base == self.VRDB_MIRROR_SLOT and \
                        mnemonic in ('strb', 'sturb') and \
                        regs.get(source) == self.VRDB_MODE:
                    found['mirror_mode_store'] = True
                    found['slot_store_addr'] = ins.address
                if mnemonic in ('strb', 'sturb'):
                    byte_stores.append((ins.address, source, base))
            elif mnemonic == 'bl':
                match = re.search(r'#(0x[0-9a-fA-F]+)', ops)
                calls.append(int(match.group(1), 16) if match else None)
            elif mnemonic == 'blr':
                calls.append(regs.get(canon(dest)))
            elif mnemonic in self._WRITES_DEST:
                kill(dest)
            if dest_base and dest_base in regs:
                found['values_seen'].add(regs[dest_base])
        # Pair the copy loop: a bank8-based byte load and a mirror-based
        # byte store of the SAME register at the SAME table offset, both
        # inside one backward-branch span (the loop body). Linear tracking
        # evaluates the emitted loop body with its initial register state,
        # so the first-pass addresses are the region bases plus offset 0.
        for load_addr, source, load_eff in byte_loads:
            offset = load_eff - self.VRDB_BANK8_BASE
            if not 0 <= offset < self.VRDB_COPY_BYTES:
                continue
            for store_addr, store_source, store_eff in byte_stores:
                store_offset = store_eff - self.VRDB_MIRROR_BASE
                if not 0 <= store_offset < self.VRDB_COPY_BYTES:
                    continue
                if store_source != source or store_offset != offset:
                    continue
                if not store_addr > load_addr:
                    continue
                if any(head <= load_addr and store_addr < tail
                       for head, tail in backward_branches):
                    found['copy_load_addr'] = load_addr
                    found['copy_store_addr'] = store_addr
                    break
            if found['copy_load_addr'] is not None:
                break
        return found, calls

    def test_h9_enables_setads_via_mirror_route_without_flash_persist(self):
        from gyrodiag.build import compile_code
        code, entries, _, _ = compile_code('clang')
        found, calls = self._scan_unit(code)
        self.assertIn('gyro_init_hook', entries)
        self.assertTrue(found['flag_bit6_set'],
                        'no read-modify-write sets bit 6 of the SETADS '
                        'flag word 0x%x in the unit' % self.VRDB_FLAG_WORD)
        self.assertTrue(found['mirror_mode_store'],
                        'no byte store of mode %d to the mirror slot 0x%x '
                        'in the unit' % (self.VRDB_MODE, self.VRDB_MIRROR_SLOT))
        # -- Ruling 11: copy bank 8 into the mirror before the flip -------
        self.assertIsNotNone(found['copy_load_addr'],
                             'no byte-copy loop reads the bank-8 base '
                             '0x%x inside a loop' % self.VRDB_BANK8_BASE)
        self.assertIsNotNone(found['slot_store_addr'],
                             'no byte store of mode %d to the mirror slot '
                             'was located' % self.VRDB_MODE)
        self.assertIsNotNone(found['flag_flip_addr'],
                             'no store of the OR-ed flag word was located')
        self.assertLess(found['copy_load_addr'], found['slot_store_addr'],
                        'the bank8->mirror copy must precede the 0x413 '
                        'slot write')
        self.assertLess(found['slot_store_addr'], found['flag_flip_addr'],
                        'the 0x413 slot write must precede the bit-6 flip')
        bounds = {self.VRDB_COPY_BYTES,
                  self.VRDB_BANK8_BASE + self.VRDB_COPY_BYTES,
                  self.VRDB_MIRROR_BASE + self.VRDB_COPY_BYTES}
        self.assertTrue(bounds & found['values_seen'],
                        'no materialized loop bound for the copy length '
                        '0x%x (expected one of %s)'
                        % (self.VRDB_COPY_BYTES,
                           [hex(value) for value in sorted(bounds)]))
        # -- call-target whitelist ----------------------------------------
        unresolved = [index for index, target in enumerate(calls)
                      if target is None]
        self.assertEqual(unresolved, [],
                         'indirect call with an unresolvable target at '
                         'call index %r' % unresolved)
        unit_end = self.CODE_BASE + len(code)
        outside = [hex(target) for target in calls
                   if not self.CODE_BASE <= target < unit_end and
                   target not in self.VRDB_STOCK_CALLS]
        self.assertEqual(outside, [],
                         'call targets outside the unit and the stock '
                         'entry whitelist: %s' % outside)
        self.assertNotIn(self.VRDB_WRITEBACK_SUBMIT, calls,
                         'the unit must not call the stock write-back '
                         'notifier FUN_40d6d048 (flash persistence)')


class H9MirrorCopySampling(unittest.TestCase):
    """Ruling 11: ids routed through flags[8] must sample equal on both
    regions after the flip, proving the h9 bank8->mirror copy."""

    def test_monitor_row_samples_both_regions_per_id(self):
        from gyrodiag.qemu_vrdb import (_monitor_row, SETADS_COPY_SAMPLE_IDS,
                                        SETADS_TABLE, BANK8_BASE)
        guest = _ScriptedGuest()
        for sample_id in SETADS_COPY_SAMPLE_IDS:
            guest.memory[SETADS_TABLE + sample_id] = bytes([0x5A])
            guest.memory[BANK8_BASE + sample_id] = bytes([0x5A])
        row = _monitor_row(guest, 10.0)
        self.assertEqual(row['setads_copy_samples'],
                         {hex(sample_id): [0x5A, 0x5A]
                          for sample_id in SETADS_COPY_SAMPLE_IDS})
        guest.memory[SETADS_TABLE + SETADS_COPY_SAMPLE_IDS[0]] = b'\x00'
        row = _monitor_row(guest, 15.0)
        first = hex(SETADS_COPY_SAMPLE_IDS[0])
        self.assertEqual(row['setads_copy_samples'][first], [0x00, 0x5A])
        self.assertNotIn(hex(0x413), row['setads_copy_samples'])

    def test_judge_setads_copy_requires_flipped_rows_to_match(self):
        from gyrodiag.qemu_vrdb import judge_setads_copy
        matching = {'0x10': [3, 3], '0x111': [0, 0]}
        good = [{'setads_flags_bank8': '0x40',
                 'setads_copy_samples': dict(matching)},
                {'setads_flags_bank8': '0x40',
                 'setads_copy_samples': dict(matching)}]
        self.assertTrue(judge_setads_copy(good)['passed'])
        bad = [good[0], {'setads_flags_bank8': '0x40',
                         'setads_copy_samples': {'0x10': [3, 4],
                                                 '0x111': [0, 0]}}]
        judgment = judge_setads_copy(bad)
        self.assertFalse(judgment['passed'])
        self.assertEqual(judgment['mismatched'], {'0x10': [[3, 4]]})
        before_flip = [{'setads_flags_bank8': '0x0',
                        'setads_copy_samples': {'0x10': [9, 3]}}]
        self.assertFalse(judge_setads_copy(before_flip)['passed'])
        self.assertEqual(judge_setads_copy(before_flip)['flipped_rows'], 0)

    def test_judge_setads_copy_marks_the_weak_form_explicitly(self):
        from gyrodiag.qemu_vrdb import judge_setads_copy
        zero = [{'setads_flags_bank8': '0x40',
                 'setads_copy_samples': {'0x10': [0, 0], '0x111': [0, 0]}}]
        weak = judge_setads_copy(zero)
        self.assertTrue(weak['passed'])
        self.assertTrue(weak['weak_form'])
        self.assertEqual(weak['nonzero_bank8_pairs'], 0)
        strong_ok = [{'setads_flags_bank8': '0x40',
                      'setads_copy_samples': {'0x10': [7, 7],
                                              '0x111': [0, 0]}}]
        strong = judge_setads_copy(strong_ok)
        self.assertTrue(strong['passed'])
        self.assertFalse(strong['weak_form'])
        self.assertEqual(strong['nonzero_bank8_pairs'], 1)
        strong_bad = [{'setads_flags_bank8': '0x40',
                       'setads_copy_samples': {'0x10': [7, 9]}}]
        failed = judge_setads_copy(strong_bad)
        self.assertFalse(failed['passed'])
        self.assertFalse(failed['weak_form'])
        self.assertEqual(failed['nonzero_bank8_pairs'], 1)
        self.assertEqual(failed['mismatched'], {'0x10': [[7, 9]]})


if __name__ == '__main__':
    unittest.main()
