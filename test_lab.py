"""Offline tests: real local HTTP/Unix sockets and synthetic tcpdump output."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import lab
from verify_capture import validate


class ServiceTests(unittest.TestCase):
    def test_http_and_local_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock = str(Path(tmp) / 'control.sock')
            with lab.make_http_server('web', '127.0.0.1', 0) as web, \
                 lab.make_http_server('database', '127.0.0.1', 0) as db, \
                 lab.make_control_server(sock) as control:
                servers = (web, db, control)
                threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
                for t in threads:
                    t.start()
                try:
                    with patch.multiple(lab, WEB_IP='127.0.0.1', DB_IP='127.0.0.1',
                                        WEB_PORT=web.server_port, DB_PORT=db.server_port), \
                         patch.object(lab, 'database_request', wraps=lab.database_request) as query:
                        self.assertEqual(lab.client_request(), {'service': 'web', 'status': 'ok'})
                        query.assert_not_called()
                        self.assertEqual(lab.trigger_database(sock), {'service': 'database-simulator', 'result': 42})
                        query.assert_called_once_with()
                finally:
                    for s in servers:
                        s.shutdown()
                    for t in threads:
                        t.join(2)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.inv = json.loads(Path(__file__).with_name('inventory.json').read_text())
        snapshot = {n['name']: n['ip'] for n in self.inv['nodes']}
        self.run = {'status': 'ok', 'duration_s': 40, 't0_epoch': 1000,
                    'before': snapshot, 'after': snapshot.copy(), 'events': [
                        {'scheduled_s': 5, 'service': 'client', 'action': 'request-web',
                         'response': {'service': 'web', 'status': 'ok'}},
                        {'scheduled_s': 20, 'service': 'web', 'action': 'trigger-db',
                         'response': {'service': 'database-simulator', 'result': 42}},
                        {'scheduled_s': 30, 'service': 'idle', 'action': 'announce-arp',
                         'response': {'protocol': 'arp', 'kind': 'announcement', 'ip': '172.30.50.40'}}]}

    def flow(self, a, b, port, t, source_port=40000):
        a, b = f'172.30.50.{a}.{source_port}', f'172.30.50.{b}.{port}'
        events = [(a,b,'S',0), (b,a,'S.',0), (a,b,'.',0), (a,b,'P.',55),
                  (b,a,'P.',100), (a,b,'F.',0), (b,a,'F.',0), (a,b,'.',0)]
        return [f'{1000+t+i*0.01:.6f} IP {src} > {dst}: Flags [{flag}], seq 1, length {length}'
                for i,(src,dst,flag,length) in enumerate(events)]

    def good(self):
        return self.flow(10,20,8080,5.1) + self.flow(20,30,8081,20.1)

    def test_expected_sequence(self):
        self.assertEqual(len(validate(self.good(), self.run, self.inv)), 2)

    def test_early_database(self):
        with self.assertRaisesRegex(RuntimeError, 'first SYN'):
            validate(self.flow(10,20,8080,5.1)+self.flow(20,30,8081,6), self.run, self.inv)

    def test_idle_traffic(self):
        with self.assertRaisesRegex(RuntimeError, 'Idle node'):
            validate(self.good()+self.flow(40,20,8080,30), self.run, self.inv)

    def test_missing_database(self):
        with self.assertRaises(RuntimeError):
            validate(self.flow(10,20,8080,5.1), self.run, self.inv)

    def test_extra_connection(self):
        with self.assertRaises(RuntimeError):
            validate(self.good()+self.flow(10,20,8080,30,40001), self.run, self.inv)

    def test_no_response_payload(self):
        lines = [line for line in self.good() if 'length 100' not in line]
        with self.assertRaisesRegex(RuntimeError, 'payload'):
            validate(lines, self.run, self.inv)


if __name__ == '__main__':
    unittest.main(verbosity=2)
