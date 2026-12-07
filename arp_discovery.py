"""Offline Ethernet/IPv4 ARP sender evidence. Never sends packets or reads inventory."""
from decimal import Decimal, ROUND_CEILING
import ipaddress
import struct

from pcap_merge import read_pcap


def epoch_ns(value):
    return int((Decimal(str(value))*10**9).to_integral_value(rounding=ROUND_CEILING))


def mac_text(raw):
    return ':'.join(f'{b:02x}' for b in raw)


def parse_arp(frame):
    """Return sender evidence for well-formed Ethernet/IPv4 ARP requests/replies.

    Target IP alone is not proof of an existing asset. Ignore probes with
    sender IP 0.0.0.0 and inconsistent Ethernet/ARP sender MACs.
    Only untagged Ethernet is in scope for this Docker lab.
    """
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    htype, ptype, hlen, plen, op, sha, spa, tha, tpa = struct.unpack_from('!HHBBH6s4s6s4s', frame, 14)
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4) or op not in (1, 2):
        return None
    if sha != frame[6:12] or sha[0] & 1 or sha == bytes(6):
        return None
    sender = ipaddress.IPv4Address(spa)
    if sender.is_unspecified or sender.is_multicast or sender.is_loopback or int(sender) == 0xffffffff:
        return None
    return {'sender_ip': str(sender), 'sender_mac': mac_text(sha),
            'target_ip': str(ipaddress.IPv4Address(tpa)),
            'operation': 'request' if op == 1 else 'reply',
            'announcement': op == 1 and spa == tpa and frame[:6] == b'\xff'*6 and tha == bytes(6)}


def extract_arp(pcap, start_ns, end_ns):
    """Use exactly the same half-open time window as the Zeek analysis."""
    evidence = []
    for stamp, frame in read_pcap(pcap):
        if not start_ns <= stamp < end_ns:
            continue
        record = parse_arp(frame)
        if record is not None:
            evidence.append({'timestamp_ns': stamp, 't_relative_s': (stamp-start_ns)/1e9, **record})
    return evidence
