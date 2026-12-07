#!/usr/bin/env python3
"""Host scheduler: two HTTP transactions, one simulated ARP announcement, end at T+40."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

from verify_lab import COMPOSE, ROOT, verify


def wait_until(deadline):
    remaining = deadline - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-file', type=Path, default=ROOT / 'run.json')
    args = parser.parse_args()
    path = args.run_file.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents accidental overwriting of run metadata.
    with path.open('x', encoding='utf-8') as out:
        run = {'status': 'failed', 'duration_s': 40, 'events': []}
        try:
            run['before'] = verify()
            t0 = time.monotonic()
            run['t0_epoch'] = time.time()
            run['t0_utc'] = datetime.fromtimestamp(run['t0_epoch'], timezone.utc).isoformat()
            print(f"T=0.000s | {run['t0_utc']} | no scheduled traffic yet", flush=True)
            for target, service, action in [(5, 'client', 'request-web'),
                                             (20, 'web', 'trigger-db'),
                                             (30, 'idle', 'announce-arp')]:
                wait_until(t0 + target)
                event = {'scheduled_s': target, 'service': service, 'action': action,
                         'dispatch_s': time.monotonic() - t0}
                run['events'].append(event)
                print(f"T={event['dispatch_s']:.3f}s | {service}: {action}", flush=True)
                if event['dispatch_s'] > target + 2:
                    raise RuntimeError('Scheduler missed the dispatch window')
                # Only this lab traffic generator uses the Idle Node's NET_RAW capability.
                user = ['-u', '0:0'] if action == 'announce-arp' else []
                proc = subprocess.run(COMPOSE + ['exec', '-T', *user, service, 'python', '/app/lab.py', action],
                                      check=True, timeout=10, cwd=ROOT, text=True, capture_output=True)
                event['response'] = json.loads(proc.stdout)
                event['completed_s'] = time.monotonic() - t0
                print(f"T={event['completed_s']:.3f}s | response: {event['response']}", flush=True)
            wait_until(t0 + 40)
            run['end_elapsed_s'] = time.monotonic() - t0
            run['end_epoch'] = time.time()
            print(f"T={run['end_elapsed_s']:.3f}s | END; containers remain running", flush=True)
            run['after'] = verify()
            if run['before'] != run['after']:
                raise RuntimeError('Container identity/state changed during run')
            # The packet verifier also checks the actual timestamps of TCP SYNs.
            run['status'] = 'ok'
        except (Exception, KeyboardInterrupt) as exc:
            run['error'] = str(exc) or type(exc).__name__
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                run['stderr'] = exc.stderr
            print(f'FAIL: {run["error"]}', file=sys.stderr)
        finally:
            json.dump(run, out, indent=2)
            out.write('\n')
    print(f'Metadata: {path}', flush=True)
    return 0 if run['status'] == 'ok' else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
