"""Audit real diagnostic bytes on a stopped QEMU card, including old files."""
import hashlib
import json
from pathlib import Path
import re

from gyrodiag import format as fmt
from gyrodiag.inspect import summarize


def snapshot(card):
    from inspect_virtual_exfat import catalog
    from virtual_exfat_file import VirtualExfatFile
    files = {}
    for item in catalog(card)['files']:
        name = item['path']
        if item['directory'] or not re.fullmatch(r'Z8GYR[0-9]{2}\.BIN', name):
            continue
        if not 0 < item['bytes'] <= 32 * 1024 * 1024:
            raise ValueError('diagnostic file exceeds audit read bound: ' + name)
        source = VirtualExfatFile(card, name)
        try:
            data = source.read_at(0, source.size)
        finally:
            source.close()
        files[name] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    return files


def audit(card, before, output, state):
    from virtual_exfat_file import VirtualExfatFile
    after = snapshot(card)
    preserved = all(after.get(name) == item for name, item in before.items())
    parsed = []
    errors = []
    for name in sorted(after.keys() - before.keys()):
        source = VirtualExfatFile(card, name)
        try:
            data = source.read_at(0, source.size)
        finally:
            source.close()
        path = Path(output) / name
        with path.open('xb') as stream:
            stream.write(data)
        try:
            details = summarize(path)
            capture = fmt.read(path)
            valid = (details['stock_main_sha256'] ==
                     '2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853'
                     and all(row.cntfrq == 24000000 for row in capture['records']))
            if not valid:
                errors.append(name + ': unexpected firmware or counter frequency')
            parsed.append({'name': name, **after[name], 'summary': details})
        except ValueError as error:
            errors.append(name + ': ' + str(error))
    passed = (preserved and not errors and
              any(item['summary']['boot_probes'] == 1 for item in parsed) and
              state.get('probe_written', 0) & 1 and
              state.get('probe_pending') == state.get('probe_failed') == 0 and
              state.get('head') == state.get('tail') and state.get('sequence', 0) > 0 and
              state.get('dropped') == state.get('io_error') == state.get('disabled') == 0)
    result = {'passed': bool(passed), 'existing_files_preserved': preserved,
              'before': before, 'after': after, 'new_files': parsed, 'errors': errors}
    (Path(output) / 'diagnostic-card-audit.json').write_text(
        json.dumps(result, indent=2) + chr(10))
    return result
