#!/usr/bin/env python3
"""Capture the existing five-node Compose experiment on Docker Desktop or Linux."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

from verify_lab import COMPOSE, ROOT, verify, require, invoke
from verify_capture import decode_tcp, validate, validate_system
from pcap_merge import merge, read_pcap

IMAGE = 'pnd-capture:local'
DOCKER = ['docker']
HARDEN = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true']


def docker(*args, timeout=30):
    return invoke(DOCKER + list(args), timeout=timeout)


def logs(name):
    p = subprocess.run(DOCKER + ['logs', name], capture_output=True, text=True, timeout=15)
    p.check_returncode()
    return p.stdout + p.stderr


def clock_check():
    samples = []
    for _ in range(5):
        a = time.time()
        vm = float(invoke(COMPOSE + ['exec', '-T', 'client', 'python', '-c', 'import time; print(time.time())']))
        b = time.time()
        require(b >= a, 'Host clock moved backwards')
        samples.append({'offset_s': vm - (a+b)/2, 'uncertainty_s': (b-a)/2})
    best = min(samples, key=lambda s: s['uncertainty_s'])
    print(f"Clock VM - host: {best['offset_s']:+.3f}s (bound ±{best['uncertainty_s']:.3f}s)", flush=True)
    require(abs(best['offset_s']) + best['uncertainty_s'] <= 0.25,
            'VM/host clock alignment not established within 0.25s; retry after restarting Docker Desktop or reducing load')
    return best


def bridge_available(bridge):
    p = subprocess.run(DOCKER + ['run', '--rm', '--network', 'host', *HARDEN,
                       '--entrypoint', '/bin/sh', IMAGE, '-c', 'ip link show "$1"', 'sh', bridge],
                       text=True, capture_output=True, timeout=30)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def start(name, network, interface, bridge=False):
    # tcpdump is PID 1, stopped via SIGINT. No bind mount, no new endpoint in namespace mode.
    args = ['run', '-d', '--name', name, '--network', network, *HARDEN,
            '--cap-add', 'NET_RAW',
            '--cap-add', 'SETUID',
            '--cap-add', 'SETGID',
            '--user', '0:0', IMAGE, '-i', interface,
            '-nn', '-s', '0', '-U', '-Z', 'root', '-w', '/capture.pcap']
    if not bridge:
        args += ['-p', '-Q', 'inout']
    docker(*args)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        text = logs(name)
        state = docker('inspect', '-f', '{{.State.Running}}', name)
        require(state == 'true', f'{name} exited: {text}')
        if 'listening on ' + interface in text:
            print(f'Ready: {name} ({interface})', flush=True)
            return
        time.sleep(.2)
    raise RuntimeError(f'{name}: tcpdump not ready: {logs(name)}')


def stop_copy(name, path, log_path):
    docker('kill', '--signal=SIGINT', name)
    code = docker('wait', name, timeout=20)
    text = logs(name)
    log_path.write_text(text)
    docker('cp', f'{name}:/capture.pcap', str(path))
    require(code == '0', f'{name}: tcpdump exit {code}')
    drops = re.findall(r'(\d+) packets? dropped by kernel', text)
    require(len(drops) == 1 and int(drops[0]) == 0, f'{name}: missing drop statistics or packet loss; see {log_path}')
    n = sum(1 for _ in read_pcap(path))
    print(f'{name}: {n} frames, 0 kernel drops', flush=True)
    return n


def check_raw(paths, run, inventory):
    # Audit *all* original transport observations, including copies not selected
    # for the merged PCAP, so unexpected ingress/idle traffic cannot be hidden by merge.
    lines = []
    for p in paths:
        lines.extend(decode_tcp(p, 'ip and tcp'))
        require(not decode_tcp(p, '(ip and udp) or (ip6 and (tcp or udp))'),
                f'Unexpected UDP/IPv6 TCP or UDP in raw capture {p}')
    validate(lines, run, inventory)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir', type=Path, required=True)
    p.add_argument('--mode', choices=['auto', 'bridge', 'namespaces'], default='auto')
    args = p.parse_args()
    directory = args.run_dir.resolve()
    require(shutil.which('tcpdump') is not None, 'tcpdump required on host for offline validation')
    directory.mkdir(parents=True, exist_ok=False)
    raw = directory/'raw'; raw.mkdir()
    manifest = {'status': 'failed', 'requested_mode': args.mode, 'observers': {}, 'cleanup_errors': []}
    active = {}
    prefix = 'pnd-cap-' + uuid.uuid4().hex[:10]
    try:
        inventory = json.loads((ROOT/'inventory.json').read_text())
        before = verify()
        with (ROOT/'Dockerfile.capture').open('rb') as definition:
            subprocess.run(DOCKER + ['build', '-t', IMAGE, '-'], stdin=definition, cwd=ROOT, check=True, timeout=300)
        manifest['image_id'] = docker('image', 'inspect', '-f', '{{.Id}}', IMAGE)
        mode = args.mode
        if mode != 'namespaces':
            available, details = bridge_available(inventory['bridge'])
            manifest['bridge_probe'] = details
            if not available and mode == 'bridge':
                raise RuntimeError(f'Bridge not accessible: {details}')
            mode = 'bridge' if available else 'namespaces'
        manifest['mode'] = mode
        print(f'Capture mode: {mode}', flush=True)
        macs = {node['name']: invoke(COMPOSE + ['exec', '-T', node['name'], 'python', '-c',
                    'print(open("/sys/class/net/eth0/address").read().strip())'])
                for node in inventory['nodes']}
        if mode == 'bridge':
            plan = [('bridge', 'host', inventory['bridge'])]
        else:
            plan = []
            for node in inventory['nodes']:
                label = node['name']; cid = before[label]['id']
                plan.append((label, 'container:'+cid, 'eth0'))
        manifest['macs'] = macs
        manifest['clock_before'] = clock_check()
        # Build and all readiness checks happen before T0. Capture starts before generator.
        for label, network, interface in plan:
            name = prefix + '-' + label
            active[label] = name  # cleanup even if start fails after container creation
            manifest['observers'][label] = {'container': name, 'network': network, 'interface': interface}
            start(name, network, interface, bridge=(mode == 'bridge'))
        require(verify() == before, 'Network changed when starting observers')
        time.sleep(2)
        subprocess.run([sys.executable, str(ROOT/'generate_traffic.py'), '--run-file', str(directory/'run.json')],
                       cwd=ROOT, check=True, timeout=90)
        # Stop all observers before any offline decoding.
        for label, name in active.items():
            manifest['observers'][label]['frames'] = stop_copy(name, raw/(label+'.pcap'), raw/(label+'.log'))
        manifest['clock_after'] = clock_check()
        require(verify() == before, 'Lab changed during capture')
        run = json.loads((directory/'run.json').read_text())
        inputs = {label: raw/(label+'.pcap') for label in active}
        check_raw(inputs.values(), run, inventory)
        if mode == 'bridge':
            shutil.copyfile(inputs['bridge'], directory/'traffic.pcap')
        else:
            manifest['merge'] = merge(inputs, macs, directory/'traffic.pcap')
        subprocess.run([sys.executable, str(ROOT/'verify_capture.py'), str(directory/'traffic.pcap'), str(directory/'run.json')],
                       cwd=ROOT, check=True, timeout=30)
        manifest['system_check'] = validate_system(directory/'traffic.pcap', list(inputs.values()), run, inventory, macs)
        manifest['status'] = 'ok'
    except (Exception, KeyboardInterrupt) as exc:
        manifest['error'] = str(exc) or type(exc).__name__
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            manifest['error'] += '\n' + str(exc.stderr)
        print('FAIL: ' + manifest['error'], file=sys.stderr)
    finally:
        for label, name in active.items():
            # Do not remove or stop any of the five lab containers.
            try:
                p = subprocess.run(DOCKER + ['rm', '-f', name], capture_output=True, text=True, timeout=20)
                if p.returncode and 'No such container' not in p.stderr:
                    manifest['cleanup_errors'].append(name + ': ' + p.stderr)
            except (OSError, subprocess.SubprocessError) as exc:
                manifest['cleanup_errors'].append(name + ': ' + str(exc))
        if manifest['cleanup_errors']:
            manifest['status'] = 'failed'
            print('Observer cleanup incomplete; see capture.json', file=sys.stderr)
        (directory/'capture.json').write_text(json.dumps(manifest, indent=2)+'\n')
    print(f'Result: {directory} ({manifest["status"]})', flush=True)
    return 0 if manifest['status'] == 'ok' else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
