#!/usr/bin/env python3
"""Verify Docker ground truth without sending packets into the lab."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
COMPOSE = ['docker', 'compose', '--project-directory', str(ROOT),
           '-f', str(ROOT / 'docker-compose.yml')]


def invoke(args, timeout=15):
    return subprocess.run(args, check=True, text=True, capture_output=True,
                          timeout=timeout, cwd=ROOT).stdout.strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify():
    inventory = json.loads((ROOT / 'inventory.json').read_text())
    network = json.loads(invoke(['docker', 'network', 'inspect', inventory['network']]))[0]
    require(network['Driver'] == 'bridge' and network['Internal'], 'Wrong network type')
    require(not network.get('EnableIPv6'), 'IPv6 enabled unexpectedly')
    require(network['Options'].get('com.docker.network.bridge.name') == inventory['bridge'],
            'Unexpected bridge name')
    require(any(c.get('Subnet') == inventory['subnet'] and c.get('Gateway') == inventory['gateway']
                for c in network['IPAM']['Config']), 'Unexpected subnet or gateway')
    members = network.get('Containers') or {}
    require(len(members) == len(inventory['nodes']) == 5, 'Network must have exactly five containers')
    snapshot = {}
    for node in inventory['nodes']:
        name, ip = node['name'], node['ip']
        ids = invoke(COMPOSE + ['ps', '-q', name]).splitlines()
        require(len(ids) == 1, f'{name}: missing or multiple running containers')
        c = json.loads(invoke(['docker', 'inspect', ids[0]]))[0]
        cid, state, config, hc = c['Id'], c['State'], c['Config'], c['HostConfig']
        require(state['Running'] and not state['Paused'] and not state['Restarting'], f'{name}: not running')
        require(cid in members and members[cid]['IPv4Address'].split('/')[0] == ip,
                f'{name}: incorrect network membership/IP')
        require(set(c['NetworkSettings']['Networks']) == {inventory['network']}, f'{name}: additional networks')
        require(not hc['Privileged'] and not hc.get('PortBindings') and not hc.get('PublishAllPorts'),
                f'{name}: privileged or published ports')
        require(not config.get('Healthcheck') or config['Healthcheck'].get('Test') == ['NONE'],
                f'{name}: unexpected healthcheck')
        require(hc['ReadonlyRootfs'] and any(cap.removeprefix('CAP_') == 'ALL' for cap in (hc.get('CapDrop') or []))
                and config['User'] == '10001:10001', f'{name}: hardening mismatch')
        added = {cap.removeprefix('CAP_') for cap in (hc.get('CapAdd') or [])}
        require(added == ({'NET_RAW'} if name == 'idle' else set()), f'{name}: unexpected added capabilities')
        print(f'{name:10} {ip:15} ' + invoke(COMPOSE + ['exec', '-T', name, 'python', '/app/lab.py', 'check', name]), flush=True)
        snapshot[name] = {'id': cid, 'started_at': state['StartedAt'],
                          'restart_count': c['RestartCount'], 'ip': ip}
    print('OK: five nodes, correct IPs, isolated bridge, no active probes.', flush=True)
    return snapshot


if __name__ == '__main__':
    try:
        verify()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
