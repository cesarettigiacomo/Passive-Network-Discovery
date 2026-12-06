#!/usr/bin/env python3
"""Merge classic Ethernet PCAPs without double-counting lab-originated frames."""
import struct
from pathlib import Path

MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
         b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}


def read_pcap(path):
    with Path(path).open('rb') as f:
        header = f.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError(f'{path}: expected classic PCAP')
        order, scale = MAGIC[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack(order + 'HHIIII', header[4:])
        if (major, minor) != (2, 4) or link != 1 or not 14 <= snaplen <= 16 * 1024 * 1024:
            raise ValueError(f'{path}: expected Ethernet PCAP 2.4')
        while True:
            rec = f.read(16)
            if not rec:
                break
            if len(rec) != 16:
                raise ValueError(f'{path}: truncated record header')
            sec, frac, caplen, wirelen = struct.unpack(order + 'IIII', rec)
            if frac >= scale or not 14 <= caplen <= snaplen or caplen != wirelen:
                raise ValueError(f'{path}: invalid/truncated Ethernet frame')
            frame = f.read(caplen)
            if len(frame) != caplen:
                raise ValueError(f'{path}: truncated frame')
            yield sec * 1000000000 + frac * (1000000000 // scale), frame


def write_pcap(path, records):
    # Nanosecond classic PCAP; Ethernet. Keep original bytes and timestamps.
    with Path(path).open('xb') as f:
        f.write(b'\x4d\x3c\xb2\xa1' + struct.pack('<HHIIII', 2, 4, 0, 0, 262144, 1))
        for stamp, frame in records:
            sec, frac = divmod(stamp, 1000000000)
            if len(frame) > 262144:
                raise ValueError('Frame exceeds output snaplen')
            f.write(struct.pack('<IIII', sec, frac, len(frame), len(frame)))
            f.write(frame)


def merge(inputs, macs, output):
    """One source-side copy for lab MACs; preserve all external observations.

    All original bidirectional traces remain intact. No IP/port filter.
    Repeated source-side frames (including retransmissions) are NOT collapsed.
    """
    if set(inputs) != set(macs) or len(set(macs.values())) != len(macs):
        raise ValueError('Capture/MAC mapping is incomplete or ambiguous')
    owners = {bytes.fromhex(mac.replace(':', '')): name for name, mac in macs.items()}
    if any(len(mac) != 6 for mac in owners):
        raise ValueError('Invalid MAC')
    records, counts = [], {}
    for name, path in inputs.items():
        counts[name] = {'raw': 0, 'kept': 0, 'other_lab_source': 0, 'external_source': 0}
        c = counts[name]
        for stamp, frame in read_pcap(path):
            c['raw'] += 1
            owner = owners.get(frame[6:12])
            if owner is not None and owner != name:
                c['other_lab_source'] += 1
                continue
            if owner is None:
                c['external_source'] += 1
            c['kept'] += 1
            records.append((stamp, frame))
    records.sort(key=lambda item: item[0])
    write_pcap(output, records)
    return counts
