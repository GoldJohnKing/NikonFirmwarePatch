#!/usr/bin/env python3
"""Summarize uncalibrated Body VR captures without assigning axes or units."""
import argparse
import json
from pathlib import Path
import statistics
import struct

from gyrodiag import format as fmt


def summarize(path):
    capture = fmt.read(path)
    records = capture['records']
    samples = [item for item in records if item.kind == fmt.SAMPLE]
    probes = [item for item in records if item.kind == fmt.PROBE]
    dispatches = [item for item in records if item.kind == fmt.DISPATCH]
    callbacks = [item for item in records if item.kind == fmt.CALLBACK]
    request_traces = [item for item in records
                      if item.kind in (fmt.REQUEST, fmt.REQUEST_TRACE)]
    raw = samples + [item for item in probes if len(item.payload) == fmt.PAYLOAD_BYTES]
    gaps = sum((b.sequence - a.sequence - 1) & 0xffffffff
               for a, b in zip(records, records[1:]))
    history_intervals = [((b.request_time_div24 - a.request_time_div24) * 24000 / b.cntfrq)
                 for a, b in zip(samples, samples[1:])
                 if b.cntfrq and b.request_time_div24 >= a.request_time_div24]
    callback_intervals = [((b.completion_cntpct - a.completion_cntpct) * 1000 /
                           b.cntfrq)
                          for a, b in zip(samples, samples[1:])
                          if b.cntfrq and b.completion_cntpct >= a.completion_cntpct]
    request_intervals = [((b.completion_cntpct - a.completion_cntpct) * 1000 /
                          (b.cntfrq * (b.trace_count - a.trace_count)))
                         for a, b in zip(request_traces, request_traces[1:])
                         if b.cntfrq and b.completion_cntpct >= a.completion_cntpct and
                         b.trace_count > a.trace_count]
    channels = []
    for offset in (0x14, 0x2c, 0x44):
        values = [number for sample in raw
                  for number in struct.unpack_from('<5h', sample.payload, offset)]
        channels.append(dict(min=min(values), max=max(values), distinct=len(set(values)))
                        if values else None)
    samples_with_state = samples
    return dict(file=str(path), stock_main_sha256=capture['stock_main_sha256'],
                label=capture['label'], format_version=capture['format_version'],
                records=len(records), samples=len(samples),
                boot_probes=sum(item.kind == fmt.BOOT for item in records),
                request_probes=[item.aux for item in records if item.kind == fmt.REQUEST],
                request_trace_counts=[item.trace_count for item in request_traces],
                reply_probes=len(probes),
                reply_probe_payloads=sum(len(item.payload) == fmt.PAYLOAD_BYTES for item in probes),
                reply_probe_pointer_low32=[item.aux for item in probes],
                dispatch_records=[dict(count=item.trace_count, status=item.status,
                                       pointer_low32=item.trace_value)
                                  for item in dispatches],
                callback_records=[dict(count=item.trace_count, status=item.status,
                                       pointer_low32=item.trace_value)
                                  for item in callbacks],
                latest_dispatch_count=max((item.trace_count for item in dispatches),
                                          default=0),
                latest_success_callback_count=max(
                    [item.trace_count for item in samples] +
                    [item.trace_value for item in records if item.kind == fmt.STATUS],
                    default=0),
                movie_open=sum(item.kind == fmt.MOVIE_OPEN for item in records),
                movie_close=sum(item.kind == fmt.MOVIE_CLOSE for item in records),
                status_records=sum(item.kind == fmt.STATUS for item in records),
                sample_active_flags=[bool(item.aux & 0x80000000)
                                     for item in samples_with_state],
                sample_movie_hook_calls=[item.aux & 0x7fffffff
                                         for item in samples_with_state],
                status_markers=[dict(status=item.status, movie_hook_calls=item.aux)
                                for item in records if item.kind == fmt.STATUS],
                sequence_gaps=gaps, cumulative_drops=records[-1].dropped if records else 0,
                cntfrq_values=sorted(set(item.cntfrq for item in raw)),
                stock_history_interval_ms_median=(statistics.median(history_intervals)
                                                  if history_intervals else None),
                callback_interval_ms_median=(statistics.median(callback_intervals)
                                             if callback_intervals else None),
                request_interval_ms_median=(statistics.median(request_intervals)
                                           if request_intervals else None),
                uncalibrated_channel_ranges=channels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps([summarize(path) for path in args.files], ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
