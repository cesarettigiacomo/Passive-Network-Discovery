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
    require(run['before'] == run['after'] and len(run['before']) == 4,
            'Container identity changed or missing')
    require([(e['scheduled_s'], e['service'], e['action']) for e in run['events']]
            == [(5, 'client', 'request-web'), (20, 'web', 'trigger-db')], 'Wrong schedule')
    require(run['events'][0]['response'] == {'service': 'web', 'status': 'ok'} and
            run['events'][1]['response'] == {'service': 'database-simulator', 'result': 42},
            'Unexpected application responses in run metadata')
    ip = {n['name']: n['ip'] for n in inventory['nodes']}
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
        print(f'Background: {len(arp)} ARP, {len(non_transport)} other non-TCP/UDP packets (not asset flows)')
        for src, dst, port, first, count in validate(tcp, run, inventory, args.tolerance):
            print(f'PASS T={first:.3f}s {src} -> {dst}:{port} ({count} TCP packets)')
        print('PASS: 2 expected TCP connections, correct sequence, no idle TCP/UDP, four unchanged containers.')
        return 0
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        if isinstance(exc, subprocess.CalledProcessError):
            print(exc.stderr, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
