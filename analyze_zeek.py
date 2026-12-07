#!/usr/bin/env python3
"""Offline Zeek analysis of independently truncated experiment PCAPs."""
import argparse
import csv
from decimal import Decimal
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import subprocess
import sys

from pcap_merge import read_pcap, write_pcap
from arp_discovery import epoch_ns, extract_arp

ROOT = Path(__file__).resolve().parent
IMAGE = 'zeek/zeek:8.0.11'
ZEEK = '/usr/local/zeek/bin/zeek'
WINDOWS = (10, 25, 40)
FIELDS = ('uid', 'ts_epoch', 't_relative_s', 'src_ip', 'src_port', 'dst_ip',
          'dst_port', 'protocol', 'service', 'duration_s', 'conn_state',
          'orig_pkts', 'resp_pkts', 'orig_bytes', 'resp_bytes', 'missed_bytes')


def dump_json(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False)+'\n', encoding='utf-8')


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()


def split_windows(pcap, t0, out, windows=WINDOWS):
    """Keep ALL frames in [T0,T0+W), with unchanged timestamps/bytes."""
    start = epoch_ns(t0)
    records = list(read_pcap(pcap))
    if any(a[0] > b[0] for a, b in zip(records, records[1:])):
        raise ValueError('PCAP not chronological; inspect phase 2 output')
    result = {}
    for window in windows:
        folder = out/f'{window}s'
        folder.mkdir(parents=True, exist_ok=False)
        end = epoch_ns(Decimal(str(t0))+window)
        selected = [(stamp, frame) for stamp, frame in records if start <= stamp < end]
        write_pcap(folder/'traffic.pcap', selected)
        result[window] = len(selected)
    return result


def parse_conn(path, t0, window):
    """Normalize JSON-lines conn.log without filtering hosts against inventory."""
    rows, other, seen = [], [], set()
    if not path.exists():
        return rows, other
    with path.open(encoding='utf-8') as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError('expected JSON object')
                proto = obj.get('proto')
                if proto not in ('tcp', 'udp'):
                    other.append(obj)
                    continue
                uid = obj['uid']
                if not isinstance(uid, str) or not uid or uid in seen:
                    raise ValueError('invalid/duplicate UID')
                seen.add(uid)
                ts = float(obj['ts'])
                relative = float(Decimal(str(obj['ts']))-Decimal(str(t0)))
                # Zeek JSON timestamps may round at the sub-microsecond level.
                if not math.isfinite(ts) or not -1e-6 <= relative < window+1e-6:
                    raise ValueError(f'connection timestamp outside window: {relative}')
                src, dst = (str(ipaddress.ip_address(obj[k])) for k in ('id.orig_h','id.resp_h'))
                sport, dport = (obj[k] for k in ('id.orig_p','id.resp_p'))
                if any(type(p) is not int or not 0 <= p <= 65535 for p in (sport,dport)):
                    raise ValueError('invalid transport port')
                row = dict(zip(FIELDS[:8], (uid,ts,relative,src,sport,dst,dport,proto)))
                for dst_key, src_key in [('service','service'),('duration_s','duration'),
                        ('conn_state','conn_state'),('orig_pkts','orig_pkts'),('resp_pkts','resp_pkts'),
                        ('orig_bytes','orig_bytes'),('resp_bytes','resp_bytes'),('missed_bytes','missed_bytes')]:
                    row[dst_key] = obj.get(src_key)
                rows.append(row)
            except (KeyError, TypeError, ValueError, ArithmeticError) as exc:
                raise ValueError(f'{path}:{number}: {exc}') from exc
    return sorted(rows, key=lambda r:(r['ts_epoch'],r['uid'])), other


def export_connections(folder, rows, other):
    dump_json(folder/'connections.json', rows)
    dump_json(folder/'other_connections.json', other)
    with (folder/'connections.csv').open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def summarize(window, frames, rows, other):
    ips = sorted({r[k] for r in rows for k in ('src_ip','dst_ip')},
                 key=lambda ip:(ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip))))
    return {'window_s':window, 'frames':frames, 'transport_connections':len(rows),
            'observed_ips':ips, 'observed_ip_count':len(ips),
            'other_connections':len(other)}


def check_lab(by_window, inventory):
    """Post-analysis assertion only. Never feeds discovery or filters records."""
    ips = {n['name']:n['ip'] for n in inventory['nodes']}
    if set(ips) != {'client','web','database','idle','silent'} or len(set(ips.values())) != 5:
        raise ValueError('Expected five distinct inventory nodes')
    expected = [(ips['client'],ips['web'],8080,'tcp',5),
                (ips['web'],ips['database'],8081,'tcp',20)]
    for w, rows in sorted(by_window.items()):
        wanted = [e for e in expected if e[4]<w]
        actual = sorted((r['src_ip'],r['dst_ip'],r['dst_port'],r['protocol']) for r in rows)
        if actual != sorted(e[:4] for e in wanted):
            raise ValueError(f'{w}s: unexpected/missing connections: {actual}')
        for r in rows:
            e = next(e for e in wanted if e[:4] == (r['src_ip'],r['dst_ip'],r['dst_port'],r['protocol']))
            if not e[4]-.25 <= r['t_relative_s'] <= e[4]+2:
                raise ValueError(f'{w}s: connection timing inconsistent: {r}')
            if r['conn_state'] != 'SF' or not (r['orig_pkts'] and r['resp_pkts'] and
                    r['orig_bytes'] and r['resp_bytes']) or r['missed_bytes'] not in (0,None):
                raise ValueError(f'{w}s: connection not normally completed or missing payload: {r}')
    return 'PASS: expected flows, timing, bidirectional payload, normal TCP closure; no idle, silent or extra transport endpoints'


def run_command(args, timeout=120):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'Command failed ({p.returncode}): {" ".join(args)}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip(), p.stderr.strip()


def ensure_image(image):
    probe = subprocess.run(['docker','image','inspect',image],capture_output=True,text=True)
    if probe.returncode:
        print(f'Pulling {image} (first use may require Internet)',flush=True)
        subprocess.run(['docker','pull',image],check=True,timeout=900)
    data = json.loads(run_command(['docker','image','inspect',image])[0])[0]
    return data['Id'], data.get('RepoDigests',[]), data.get('Architecture')


def docker_base():
    return ['docker','run','--rm','--network','none','--cap-drop','ALL',
            '--security-opt','no-new-privileges:true','--user',f'{os.getuid()}:{os.getgid()}',
            '--env','HOME=/tmp','--entrypoint',ZEEK]


def zeek_run(pcap, logs, image_id, ignore_checksums):
    logs.mkdir()
    cmd = docker_base()+['-v',f'{pcap.resolve()}:/input.pcap:ro',
          '-v',f'{logs.resolve()}:/logs:rw','-w','/logs',image_id]
    cmd += (['-C'] if ignore_checksums else [])+['-r','/input.pcap','LogAscii::use_json=T']
    p = subprocess.run(cmd,text=True,capture_output=True,timeout=180)
    (logs/'zeek.stdout.txt').write_text(p.stdout,encoding='utf-8')
    (logs/'zeek.stderr.txt').write_text(p.stderr,encoding='utf-8')
    if p.returncode:
        raise RuntimeError(f'Zeek failed for {pcap}: {p.stderr or p.stdout}')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir',type=Path,required=True)
    ap.add_argument('--output-dir',type=Path,help='New directory (default: RUN_DIR/zeek)')
    ap.add_argument('--image',default=IMAGE)
    ap.add_argument('--strict-checksums',action='store_true',help='Do not pass Zeek -C')
    ap.add_argument('--check-lab',action='store_true',help='Compare exported results to expected scenario AFTER extraction')
    ap.add_argument('--inventory',type=Path,default=ROOT/'inventory.json')
    args = ap.parse_args()
    directory = args.run_dir.resolve()
    pcap, run_path, cap_path = [directory/n for n in ('traffic.pcap','run.json','capture.json')]
    run, cap = [json.loads(p.read_text()) for p in (run_path,cap_path)]
    if run.get('status')!='ok' or run.get('duration_s')!=40 or cap.get('status')!='ok':
        raise ValueError('Expected successful phase 1/2 metadata for 40-second run')
    if 'system_check' not in cap:
        raise ValueError('Expected extended capture metadata; use a fresh five-node run, not the archived four-node experiment')
    t0 = run['t0_epoch']
    if not isinstance(t0,(int,float)) or not math.isfinite(t0) or t0<=0:
        raise ValueError('Invalid T0')
    out = (args.output_dir or directory/'zeek').resolve()
    out.mkdir(parents=True,exist_ok=False)
    meta = {'status':'failed','input_run':str(directory),'t0_epoch':t0,
            'capture_mode':cap.get('mode'),'clock_before':cap.get('clock_before'),
            'clock_after':cap.get('clock_after'),'timestamp_policy':'original PCAP timestamps minus host T0; no offset correction',
            'window_policy':'[T0,T0+W); independent packet prefixes; TCP/UDP endpoints and ARP sender evidence; no inventory filter',
            'arp_evidence':True,
            'checksum_validation':args.strict_checksums,'image':args.image,
            'inputs':{},'windows':[]}
    try:
        meta['inputs']={p.name:sha256(p) for p in (pcap,run_path,cap_path)}
        frames = split_windows(pcap,t0,out/'windows')
        image_id,digests,arch = ensure_image(args.image)
        meta.update(image_id=image_id,image_repo_digests=digests,image_architecture=arch)
        version_out, version_err = run_command(docker_base()+[image_id,'--version'])
        meta['zeek_version'] = version_out or version_err
        print(meta['zeek_version'],flush=True)
        by_window={}
        arp_by_window={}
        for w in WINDOWS:
            folder=out/'windows'/f'{w}s'
            logs=folder/'logs'
            zeek_run(folder/'traffic.pcap',logs,image_id,not args.strict_checksums)
            rows,other=parse_conn(logs/'conn.log',t0,w)
            export_connections(folder,rows,other)
            by_window[w]=rows
            arp = extract_arp(folder/'traffic.pcap', epoch_ns(t0), epoch_ns(Decimal(str(t0))+w))
            dump_json(folder/'arp_evidence.json', arp)
            arp_by_window[w] = arp
            summary=summarize(w,frames[w],rows,other)
            summary['arp_sender_ips'] = sorted({r['sender_ip'] for r in arp})
            summary['extended_ips'] = sorted(set(summary['observed_ips']) | set(summary['arp_sender_ips']))
            summary['extended_ip_count'] = len(summary['extended_ips'])
            meta['windows'].append(summary)
            print(f'{w:2}s: frames: {frames[w]}, TCP/UDP connections: {len(rows)}, IPs: {summary["observed_ip_count"]}',flush=True)
            print(f'  ARP sender IPs: {len(summary["arp_sender_ips"])}; TCP/UDP + ARP IPs: {summary["extended_ip_count"]}', flush=True)
            for r in rows:
                print(f'  T={r["t_relative_s"]:.3f}s {r["src_ip"]}:{r["src_port"]} -> {r["dst_ip"]}:{r["dst_port"]} {r["protocol"]} {r["service"] or "-"}')
        dump_json(out/'summary.json',meta['windows'])
        if args.check_lab:
            meta['lab_check']=check_lab(by_window,json.loads(args.inventory.read_text()))
            print(meta['lab_check'],flush=True)
            inv = json.loads(args.inventory.read_text())
            ips = {n['name']: n['ip'] for n in inv['nodes']}
            for w, evidence in arp_by_window.items():
                senders = {r['sender_ip'] for r in evidence}
                if (ips['idle'] in senders) != (w == 40) or ips['silent'] in senders:
                    raise ValueError(f'{w}s: unexpected Idle/Silent ARP visibility')
            print('PASS: Idle Node observed via ARP only in 40s window; Silent Node not observed', flush=True)
        meta['status']='ok'
    except (Exception,KeyboardInterrupt) as exc:
        meta['error']=str(exc) or type(exc).__name__
        raise
    finally:
        dump_json(out/'analysis.json',meta)
        print(f'Result: {out} ({meta["status"]})',flush=True)
    return 0


if __name__=='__main__':
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        print(f'FAIL: {exc or type(exc).__name__}',file=sys.stderr)
        sys.exit(1)
