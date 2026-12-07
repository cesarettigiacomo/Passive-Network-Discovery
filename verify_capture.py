#!/usr/bin/env python3
"""Check the two expected TCP transactions in a tcpdump PCAP; no graph analysis."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys

from verify_lab import ROOT, require
from arp_discovery import extract_arp, mac_text, epoch_ns
from pcap_merge import read_pcap

TCP_LINE = re.compile(
    r'^(\d+(?:\.\d+)?)\s+IP\s+([\d.]+)\.(\d+)\s+>\s+'
    r'([\d.]+)\.(\d+):\s+Flags\s+\[([^\]]+)\].*?\blength\s+(\d+)(?::[^\r\n]*)?\s*$'
)


def decode_tcp(pcap, bpf):
    proc = subprocess.run(['tcpdump', '-nn', '-tt', '-r', str(pcap), bpf],
                          check=True, text=True, capture_output=True)
    if any(word in proc.stderr.lower() for word in ('truncated', 'corrupt')):
        raise RuntimeError(proc.stderr)
    return proc.stdout.splitlines()


def validate(lines, run, inventory, tolerance=2.0):
    require(run.get('status') == 'ok' and run.get('duration_s') == 40,
            'Run metadata missing or failed')
    require(run['before'] == run['after'] and set(run['before']) == {n['name'] for n in inventory['nodes']},
            'Container identity changed or missing')
    require([(e['scheduled_s'], e['service'], e['action']) for e in run['events']]
            == [(5, 'client', 'request-web'), (20, 'web', 'trigger-db'),
                (30, 'idle', 'announce-arp')], 'Wrong schedule')
    require(run['events'][0]['response'] == {'service': 'web', 'status': 'ok'} and
            run['events'][1]['response'] == {'service': 'database-simulator', 'result': 42},
            'Unexpected application responses in run metadata')
    ip = {n['name']: n['ip'] for n in inventory['nodes']}
    require(run['events'][2]['response'] == {'protocol': 'arp', 'kind': 'announcement', 'ip': ip['idle']},
            'Unexpected ARP generator response')
    expected = [(ip['client'], ip['web'], 8080, 5),
                (ip['web'], ip['database'], 8081, 20)]
    flows = defaultdict(list)
    t0 = run['t0_epoch']
    for line in lines:
        match = TCP_LINE.match(line)
        require(match is not None, f'Unrecognized or incomplete TCP packet: {line}')
        timestamp, src, sport, dst, dport, flags, length = match.groups()
        sport, dport, length = int(sport), int(dport), int(length)
        elapsed = float(timestamp) - t0
        require(-0.001 <= elapsed <= 40.001, f'TCP outside experiment: {line}')
        require(ip['idle'] not in (src, dst), f'Idle node involved in TCP: {line}')
        require(ip['silent'] not in (src, dst), f'Silent node involved in TCP: {line}')
        candidates = []
        for a, b, port, target in expected:
            if (src, dst, dport) == (a, b, port):
                candidates.append(((a, sport, b, port), True))
            elif (dst, src, sport) == (a, b, port):
                candidates.append(((a, dport, b, port), False))
        require(len(candidates) == 1, f'Unexpected TCP traffic: {line}')
        key, forward = candidates[0]
        flows[key].append((elapsed, forward, flags, length))
    require(len(flows) == 2, f'Expected two TCP connections, found {len(flows)}')
    result = []
    for a, b, port, target in expected:
        matching = [(key, packets) for key, packets in flows.items()
                    if (key[0], key[2], key[3]) == (a, b, port)]
        require(len(matching) == 1, f'Missing or duplicate connection {a} -> {b}:{port}')
        _, packets = matching[0]
        packets.sort(key=lambda item: item[0])
        first, forward, flags, _ = packets[0]
        require(forward and 'S' in flags and '.' not in flags, 'First packet must be initial SYN')
        require(target - 0.25 <= first <= target + tolerance,
                f'{a} -> {b}: first SYN at {first:.3f}s, expected {target}s')
        require(any(not f and 'S' in fl and '.' in fl for _, f, fl, _ in packets),
                'Missing SYN-ACK')
        require(any(f and length > 0 for _, f, _, length in packets) and
                any(not f and length > 0 for _, f, _, length in packets),
                'Missing application payload in at least one direction')
        require(not any('R' in fl for _, _, fl, _ in packets), 'Unexpected TCP reset')
        require(any(f and 'F' in fl for _, f, fl, _ in packets) and
                any(not f and 'F' in fl for _, f, fl, _ in packets), 'Incomplete TCP close')
        result.append((a, b, port, first, len(packets)))
    require(result[0][3] < result[1][3], 'Wrong chronological order')
    return result


def validate_system(pcap, raw_paths, run, inventory, macs):
    """Post-capture ground-truth checks, separate from the discovery algorithm."""
    nodes = {n['name']: n['ip'] for n in inventory['nodes']}
    require(set(macs) == set(nodes), 'Missing MAC identities for system verification')
    start = epoch_ns(run['t0_epoch'])
    end = start + 40 * 10**9
    idle_mac, silent_mac = (macs[n].lower() for n in ('idle', 'silent'))
    evidence = extract_arp(pcap, start, end)
    idle = [r for r in evidence if r['sender_ip'] == nodes['idle']]
    require(idle and all(r['sender_mac'] == idle_mac for r in idle), 'Idle ARP sender not verified')
    require(all(r['t_relative_s'] >= 25 for r in idle), 'Idle ARP unexpectedly visible before 25s')
    announced = [r for r in idle if r['announcement'] and 29.75 <= r['t_relative_s'] <= 32]
    require(announced, 'Missing scheduled Idle Node ARP announcement at 30s')
    require(not any(r['sender_ip'] == nodes['silent'] for r in evidence), 'Silent IP seen as ARP sender')
    # Check all raw observations as well as merged output; received broadcast
    # frames are allowed. Silence refers to frames sourced by the silent MAC.
    for path in [pcap, *raw_paths]:
        require(not any(start <= stamp < end and mac_text(frame[6:12]) == silent_mac
                        for stamp, frame in read_pcap(path)),
                f'Silent Node originated an Ethernet frame in {path}')
    first = announced[0]['t_relative_s']
    print(f'PASS T={first:.3f}s: Idle Node ARP announcement; no Silent Node source frames', flush=True)
    return {'idle_arp_announcement_s': first, 'silent_source_frames': 0}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('pcap', type=Path)
    p.add_argument('run_file', type=Path)
    p.add_argument('--tolerance', type=float, default=2.0, help='Max late SYN delay (s)')
    args = p.parse_args()
    try:
        require(0 <= args.tolerance <= 4, 'Tolerance must be between 0 and 4 seconds')
        inventory = json.loads((ROOT / 'inventory.json').read_text())
        run = json.loads(args.run_file.read_text())
        # Do NOT filter on known pairs: unexpected TCP/UDP must stay detectable.
        tcp = decode_tcp(args.pcap, 'ip and tcp')
        other = decode_tcp(args.pcap, '(ip and udp) or (ip6 and (tcp or udp))')
        require(not other, f'Unexpected UDP or IPv6 TCP/UDP traffic ({len(other)} packets)')
        # Count separately, including any incidental ARP or IPv6 control traffic.
        arp = decode_tcp(args.pcap, 'arp')
        non_transport = decode_tcp(args.pcap, 'not (arp or (ip and (tcp or udp)) or (ip6 and (tcp or udp)))')
        print(f'System traffic: {len(arp)} ARP, {len(non_transport)} other non-TCP/UDP packets (not transport flows)')
        for src, dst, port, first, count in validate(tcp, run, inventory, args.tolerance):
            print(f'PASS T={first:.3f}s {src} -> {dst}:{port} ({count} TCP packets)')
        print('PASS: 2 expected TCP connections, correct sequence, no idle/silent TCP/UDP, five unchanged containers.')
        manifest_path = args.pcap.parent / 'capture.json'
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text())
            validate_system(args.pcap, list((args.pcap.parent/'raw').glob('*.pcap')),
                            run, inventory, manifest['macs'])
        return 0
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        if isinstance(exc, subprocess.CalledProcessError):
            print(exc.stderr, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
