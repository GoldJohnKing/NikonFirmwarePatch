"""Reject obvious stock references to the proposed boot-copied state window."""
from array import array
import struct
import sys

STATE_LO, STATE_HI = 0xA02816000, 0xA02818000
TEXT_BYTES = 0x41280000 - 0x40160000


def direct_qwords(raw):
    found = []
    for shift in (0, 4):
        words = array('Q')
        chunk = raw[shift:]
        words.frombytes(chunk[:len(chunk) // 8 * 8])
        if sys.byteorder != 'little':
            words.byteswap()
        found.extend((shift + index * 8, value) for index, value in enumerate(words)
                     if STATE_LO <= value < STATE_HI)
    return found


def move_wide(word):
    opcode = word & 0xff800000
    if opcode not in (0xd2800000, 0xf2800000):
        return None
    return opcode, word & 31, (word >> 21) & 3, (word >> 5) & 65535


def nearby_move_chains(raw):
    text = raw[:min(len(raw), TEXT_BYTES)]
    words = [word[0] for word in struct.iter_unpack('<I', text[:len(text) // 4 * 4])]
    found = []
    low_first = STATE_LO & 65535
    low_last = STATE_HI & 65535
    middle = (STATE_LO >> 16) & 65535
    high = (STATE_LO >> 32) & 65535
    if (STATE_LO >> 16) != ((STATE_HI - 1) >> 16):
        raise ValueError('diagnostic state spans two move-wide middle words')
    for index, word in enumerate(words):
        decoded = move_wide(word)
        if decoded is None or decoded[0] != 0xf2800000 or decoded[2:] != (1, middle):
            continue
        reg = decoded[1]
        prior = next((move_wide(words[j]) for j in range(index - 1,
                     max(-1, index - 13), -1) if move_wide(words[j]) is not None and
                     move_wide(words[j])[1] == reg), None)
        if (prior is None or prior[0] != 0xd2800000 or prior[2] != 0 or
                not low_first <= prior[3] < low_last):
            continue
        later = next((move_wide(words[j]) for j in range(index + 1,
                     min(len(words), index + 13)) if move_wide(words[j]) is not None and
                     move_wide(words[j])[1] == reg), None)
        if later is not None and later[0] == 0xf2800000 and later[2:] == (2, high):
            found.append((index * 4, reg, prior[3]))
    return found


def assert_no_stock_refs(raw):
    qwords = direct_qwords(raw)
    chains = nearby_move_chains(raw)
    if qwords or chains:
        raise ValueError('stock references candidate gyro diagnostic state: '
                         'qwords=%s mov-chains=%s' % (qwords[:8], chains[:8]))
