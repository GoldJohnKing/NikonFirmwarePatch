"""Independent container and edit-boundary check for the diagnostic build."""
import binascii
import hashlib
import re
import struct

from verify import decode

BASE = 0x40160000
STOCK_SHA = 'f85e0138e2f5e660ece8560de62e0d12cb795e0e14983e50f20b61dce906c46c'


def check(value, message):
    if not value:
        raise ValueError('gyro diagnostic verify: ' + message)


def target(site, raw):
    word = struct.unpack('<I', raw)[0]
    check(word >> 26 in (0x05, 0x25), 'hook is not an AArch64 B or BL')
    delta = word & 0x03ffffff
    if delta & 0x02000000:
        delta -= 0x04000000
    return site + delta * 4


def verify_candidate(original, candidate, code, entries, version, tag):
    check(len(original) == len(candidate) == 99051117, 'wrong update size')
    a, b = decode(original), decode(candidate)
    check(a[:112] == b[:112] and a[128:581844] == b[128:581844] and
          a[82389555:-16] == b[82389555:-16], 'non-EG module changed')
    old, new = a[581844:82389555], b[581844:82389555]
    check(hashlib.sha256(old).hexdigest() == STOCK_SHA, 'wrong stock EG')
    check(re.fullmatch(r'\d\d\.\d\d', version) and re.fullmatch(r'[a-z]\d', tag),
          'bad identity')
    identity = (version + '.' + tag).encode('ascii')
    check(new[0x14EAA90:0x14EAA98] == new[-11:-3] == identity,
          'EG identity mismatch')
    check(b[112:128] == ('eg2070_' + version.replace('.', '') + tag + '.bi').encode().ljust(16, bytes(1)),
          'module directory identity mismatch')
    check(binascii.crc_hqx(new, 0) == 0, 'EG CRC mismatch')
    check(old[0x40EC06A4-BASE:0x40EC06A8-BASE] == bytes.fromhex('68324539'),
          'stock response-dispatch status load differs')
    check(old[0x40EC06E0-BASE:0x40EC06E4-BASE] == bytes.fromhex('9bf2ff97'),
          'stock sample call differs')
    check(old[0x40EC20D4-BASE:0x40EC20D8-BASE] == bytes.fromhex('27f4ff97'),
          'stock request call differs')
    check(old[0x41150BA0-BASE:0x41150BA4-BASE] == bytes.fromhex('32feff17'),
          'stock service init branch differs')
    check(old[0x40D17728-BASE:0x40D17730-BASE] == bytes.fromhex('08de80d28863a0f2'),
          'stock movie trampoline differs')
    check(new[0x40D1772C-BASE:0x40D17730-BASE] == struct.pack('<I', 0xD503201F),
          'movie trampoline trailing NOP missing')
    for site, name in ((0x40EC06A4, 'gyro_dispatch_trampoline'),
                       (0x40EC06E0, 'gyro_sample_hook'),
                       (0x40EC20D4, 'gyro_request_hook'),
                       (0x41150BA0, 'gyro_init_hook'),
                       (0x40D17728, 'gyro_movie_hook')):
        raw = new[site-BASE:site-BASE+4]
        check(target(site, raw) == entries[name], 'hook target mismatch: ' + name)
    check(struct.unpack_from('<I', new, 0x40EC06E0-BASE)[0] >> 26 == 0x25,
          'sample hook must link')
    dispatch_word = struct.unpack_from('<I', new, 0x40EC06A4-BASE)[0]
    check(dispatch_word >> 26 == 0x05, 'dispatcher trampoline must tail-branch')
    check(struct.unpack_from('<I', new, 0x40EC20D4-BASE)[0] >> 26 == 0x25,
          'request hook must link')
    trampoline_at = entries['gyro_dispatch_trampoline'] - BASE
    resume_at = entries['gyro_dispatch_resume'] - BASE
    check(target(entries['gyro_dispatch_trampoline'] + 14 * 4,
                 new[trampoline_at + 14 * 4:trampoline_at + 15 * 4]) ==
          entries['gyro_dispatch_stage_hook'], 'dispatcher helper call target mismatch')
    check(new[resume_at - 4:resume_at] == bytes.fromhex('68324539'),
          'dispatcher trampoline does not replay the displaced status load')
    resume_target = target(entries['gyro_dispatch_resume'], new[resume_at:resume_at + 4])
    check(resume_target == 0x40EC06A8,
          'dispatcher trampoline does not resume at the stock status branch')
    lo = 0x40B80000-BASE
    check(not any(old[lo:0x40B90000-BASE]), 'stock diagnostic code window not blank')
    check(new[lo:lo+len(code)] == code and
          not any(new[lo+len(code):0x40B90000-BASE]), 'code or reserved cave tail changed')
    check(not any(old[0x4B21000:0x4B23000]) and
          new[0x4B22FFF] == 0xA5, 'state mirror window mismatch')
    copy_at = 0x41184D8C-BASE
    check(old[copy_at:copy_at+8] == bytes.fromhex('081e9fd26811a8f2'),
          'stock loader boundary differs')
    first, second = struct.unpack_from('<II', new, copy_at)
    end = ((first >> 5) & 65535) | (((second >> 5) & 65535) << 16)
    check(0x40B80000 + len(code) <= end <= 0x40C00000 and end % 0x1000 == 0,
          'text loader does not cover diagnostic unit')
    public_words = struct.unpack_from('<3I', new, 0xEB29FC)
    check((public_words[0] & ~0x1fffe0,
           public_words[1] & ~0x1fffe0,
           public_words[2] & ~0x1fffe0) ==
          (0x52800008, 0x72A00008, 0x52800009), 'public version opcode shape')
    public = struct.pack('<I', ((public_words[0] >> 5) & 65535) |
                         (((public_words[1] >> 5) & 65535) << 16))
    public += struct.pack('<H', (public_words[2] >> 5) & 65535)
    check(public == version.encode() + bytes(1), 'public version mismatch')
    spans = [(0x40EC06A4-BASE,4),(0x40EC06E0-BASE,4),(0x40EC20D4-BASE,4),
             (0x41150BA0-BASE,4),(0x40D17728-BASE,8),
             (lo,len(code)),(0x4B22FFF,1),(copy_at,8),
             (0xEB29FC,12),(0x14EAA90,8),(len(old)-11,8),(len(old)-2,2)]
    cursor = 0
    for start, size in sorted(spans):
        check(cursor <= start and old[cursor:start] == new[cursor:start],
              'overlap or undeclared EG byte edit')
        cursor = start + size
    check(old[cursor:] == new[cursor:], 'undeclared EG tail edit')
    return {'status':'PASS', 'other_modules_preserved':True,
            'all_non_patch_eg_bytes_preserved':True, 'loader_end':hex(end),
            'record_format':'Z8GYDIAG v2', 'uncalibrated':True}
