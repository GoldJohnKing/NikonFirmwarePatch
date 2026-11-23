"""Parser tests for the VrDb runtime validation script (gyrodiag.qemu_vrdb).

The fixture is a minimal hand-built exFAT volume (no MBR, one FAT, one
cluster heap) holding an EVR directory with two 12-byte Gyr payloads.
Building it here keeps the unit test offline; gyrodiag.qemu_card.py has no
card-construction primitives of its own (it only snapshots and audits).
"""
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
    def command(self, name, *args, **kwargs):
        if name == 'qom-get':
            return '{"virtual_ns": 0}'
        return None


class _FailingPokeGuest:
    """Stops and samples fine, but the gdb write channel is gone."""

    def __init__(self):
        self.data = {'vrdb_poke': None, 'vrdb_samples': []}
        self.qmp = _FakeQmp()

    def rsp(self, command, **kwargs):
        raise RuntimeError('gdb gone')

    def read_bytes(self, address, size):
        return bytes(size)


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


if __name__ == '__main__':
    unittest.main()
