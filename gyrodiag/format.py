"""Versioned, fixed-size binary records for the Z8 Body VR experiment."""

from dataclasses import dataclass
from pathlib import Path
import struct

HEADER = struct.Struct('<8sHHI32s16s')
RECORD_V1 = struct.Struct('<4sHHIIIIQQQII8s')
RECORD_V2 = struct.Struct('<4sHHIIIIQQQIIII')
RECORD = RECORD_V2
HEADER_BYTES = 0x40
RECORD_BYTES = 0xE0
PAYLOAD_BYTES = 0x98
MAGIC = b'Z8GYDIAG'
RECORD_MAGIC = b'Z8GR'
VERSION = 2
SUPPORTED_VERSIONS = (1, VERSION)
SAMPLE, MOVIE_OPEN, MOVIE_CLOSE, WRITE_ERROR = 1, 2, 3, 4
BOOT, REQUEST, PROBE, STATUS = 5, 6, 7, 8
CALLBACK, REQUEST_TRACE, DISPATCH = 9, 10, 11


@dataclass(frozen=True)
class Sample:
    kind: int
    sequence: int
    slot: int
    status: int
    dropped: int
    request_time_div24: int
    completion_cntpct: int
    cntfrq: int
    payload: bytes
    aux: int
    trace_count: int = 0
    trace_value: int = 0


def read(path: Path):
    raw = Path(path).read_bytes()
    if len(raw) < HEADER_BYTES:
        raise ValueError('short diagnostic file')
    magic, version, header_bytes, record_bytes, stock_sha, label = HEADER.unpack_from(raw)
    if (magic != MAGIC or version not in SUPPORTED_VERSIONS or
            header_bytes != HEADER_BYTES or record_bytes != RECORD_BYTES):
        raise ValueError('unknown diagnostic format')
    body = raw[HEADER_BYTES:]
    if len(body) % RECORD_BYTES:
        raise ValueError('truncated diagnostic record')
    records = []
    for offset in range(0, len(body), RECORD_BYTES):
        item = body[offset:offset + RECORD_BYTES]
        record_struct = RECORD_V1 if version == 1 else RECORD_V2
        values = record_struct.unpack_from(item)
        (record_magic, record_version, kind, sequence, slot, status, dropped,
         request_time, completion, freq, payload_len, aux) = values[:12]
        if version == 1:
            trace_count = trace_value = 0
            reserved = values[12]
        else:
            trace_count, trace_value = values[12:14]
            reserved = bytes(8)
        if record_magic != RECORD_MAGIC or record_version != version or reserved != bytes(8):
            raise ValueError('invalid diagnostic record at offset %#x' % (HEADER_BYTES + offset))
        valid_kinds = ((SAMPLE, MOVIE_OPEN, MOVIE_CLOSE, WRITE_ERROR,
                        BOOT, REQUEST, PROBE, STATUS) if version == 1 else
                       (SAMPLE, MOVIE_OPEN, MOVIE_CLOSE, WRITE_ERROR,
                        BOOT, REQUEST, PROBE, STATUS, CALLBACK, REQUEST_TRACE, DISPATCH))
        if kind not in valid_kinds:
            raise ValueError('invalid record type at offset %#x' % (HEADER_BYTES + offset))
        if payload_len > PAYLOAD_BYTES or (kind == SAMPLE and payload_len != PAYLOAD_BYTES):
            raise ValueError('invalid payload length at offset %#x' % (HEADER_BYTES + offset))
        if (kind == PROBE and payload_len not in (0, PAYLOAD_BYTES)) or (
                kind not in (SAMPLE, PROBE) and payload_len != 0):
            raise ValueError('invalid diagnostic payload length at offset %#x' %
                             (HEADER_BYTES + offset))
        if any(item[HEADER_BYTES + payload_len:]):
            raise ValueError('nonzero diagnostic record padding at offset %#x' %
                             (HEADER_BYTES + offset))
        records.append(Sample(kind, sequence, slot, status, dropped,
                              request_time, completion, freq,
                              item[HEADER_BYTES:HEADER_BYTES + payload_len], aux,
                              trace_count, trace_value))
    return {'stock_main_sha256': stock_sha.hex(),
            'label': label.rstrip(bytes(1)).decode('ascii'),
            'format_version': version, 'records': records}
