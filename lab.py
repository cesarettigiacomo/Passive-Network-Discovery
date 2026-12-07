"""Minimal services and an explicitly scheduled ARP announcement."""
import argparse
import http.client
import json
import os
import socket
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

WEB_IP, WEB_PORT = '172.30.50.20', 8080
DB_IP, DB_PORT = '172.30.50.30', 8081
IDLE_IP = '172.30.50.40'
CONTROL = '/tmp/lab-control.sock'
TIMEOUT = 4


def http_get(ip, port, path):
    # Direct TCP/IP: no DNS names, HTTP proxy, redirects or retries.
    conn = http.client.HTTPConnection(ip, port, timeout=TIMEOUT)
    try:
        conn.request('GET', path, headers={'Connection': 'close'})
        response = conn.getresponse()
        body = response.read()
        if response.status != 200:
            raise RuntimeError(f'HTTP {response.status}: {body!r}')
        return json.loads(body)
    finally:
        conn.close()


def client_request():
    result = http_get(WEB_IP, WEB_PORT, '/')
    if result != {'service': 'web', 'status': 'ok'}:
        raise RuntimeError(f'Unexpected web response: {result}')
    return result


def database_request():
    result = http_get(DB_IP, DB_PORT, '/query')
    if result != {'service': 'database-simulator', 'result': 42}:
        raise RuntimeError(f'Unexpected backend response: {result}')
    return result


class LabHTTPServer(HTTPServer):
    def server_bind(self):
        # Avoid HTTPServer's getfqdn(), including at startup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        role = self.server.role
        if role == 'web' and self.path == '/':
            # Deliberately does not query the backend yet.
            code, value = 200, {'service': 'web', 'status': 'ok'}
        elif role == 'database' and self.path == '/query':
            code, value = 200, {'service': 'database-simulator', 'result': 42}
        else:
            code, value = 404, {'error': 'not found'}
        body = json.dumps(value).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def setup(self):
        super().setup()
        self.connection.settimeout(TIMEOUT)


def make_http_server(role, host='0.0.0.0', port=None):
    if port is None:
        port = WEB_PORT if role == 'web' else DB_PORT
    server = LabHTTPServer((host, port), Handler)
    server.role = role
    return server


class ControlHandler(socketserver.StreamRequestHandler):
    def handle(self):
        # Local Unix-domain socket, not a TCP listener on the bridge.
        self.connection.settimeout(TIMEOUT + 2)
        try:
            if self.rfile.readline(64) != b'QUERY\n':
                raise ValueError('Unknown local control command')
            result = database_request()  # Same process as the web HTTP service.
            print(f'WEB -> DATABASE: {result}', flush=True)
            answer = {'ok': True, 'response': result}
        except Exception as exc:
            answer = {'ok': False, 'error': str(exc)}
        self.wfile.write(json.dumps(answer).encode() + b'\n')


def make_control_server(path=CONTROL):
    server = socketserver.UnixStreamServer(path, ControlHandler)
    os.chmod(path, 0o600)
    return server


def trigger_database(path=CONTROL):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT + 2)
        sock.connect(path)
        sock.sendall(b'QUERY\n')
        with sock.makefile('rb') as stream:
            answer = json.loads(stream.readline(4096))
    if not answer.get('ok'):
        raise RuntimeError(f'Backend query failed: {answer}')
    return answer['response']


def serve(role):
    with make_http_server(role) as server:
        if role == 'web':
            # /tmp is a private tmpfs; a stale socket can remain after a crash.
            if os.path.exists(CONTROL):
                os.unlink(CONTROL)
            with make_control_server() as control:
                thread = threading.Thread(target=control.serve_forever, daemon=True)
                thread.start()
                print(f'READY {role} TCP {server.server_port}; Unix control ready')
                server.serve_forever()
        else:
            print(f'READY {role} TCP {server.server_port}')
            server.serve_forever()


def arp_announcement_frame(mac, address):
    """Ethernet broadcast ARP announcement (request, sender IP == target IP)."""
    if len(mac) != 6 or mac[0] & 1 or mac == bytes(6):
        raise ValueError('Expected a unicast interface MAC')
    ip = socket.inet_aton(address)
    ethernet = b'\xff' * 6 + mac + b'\x08\x06'
    arp = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1,
                      mac, ip, bytes(6), ip)
    return (ethernet + arp).ljust(60, b'\x00')


def announce_arp():
    """Simulate one host-originated system announcement, not a discovery probe."""
    import fcntl  # Linux container only
    interface = 'eth0'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        req = struct.pack('256s', interface.encode())
        address = socket.inet_ntoa(fcntl.ioctl(control.fileno(), 0x8915, req)[20:24])
    if address != IDLE_IP:
        raise RuntimeError(f'ARP simulator must run on Idle Node, got {address}')
    with open(f'/sys/class/net/{interface}/address', encoding='ascii') as f:
        mac = bytes.fromhex(f.read().strip().replace(':', ''))
    frame = arp_announcement_frame(mac, address)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as raw:
        raw.bind((interface, 0))
        if raw.send(frame) != len(frame):
            raise RuntimeError('Incomplete ARP frame transmission')
    return {'protocol': 'arp', 'kind': 'announcement', 'ip': address}


def check(role):
    # Read kernel socket state locally. No packets are emitted.
    expected = {'web': {WEB_PORT}, 'database': {DB_PORT}}.get(role, set())
    # Docker's embedded DNS can listen on 127.0.0.11:ephemeral; ignore it.
    with open('/proc/net/tcp', encoding='ascii') as file:
        listeners = {int(row.split()[1].split(':')[1], 16)
                     for row in file.read().splitlines()[1:]
                     if row.split()[3] == '0A'
                     and row.split()[1].split(':')[0] != '0B00007F'}
    if listeners != expected:
        raise RuntimeError(f'{role}: TCP listeners {listeners}, expected {expected}')
    if role == 'web':
        with open('/proc/net/unix', encoding='ascii') as file:
            if not any(row.split()[-1] == CONTROL and row.split()[3] == '00010000'
                       for row in file.read().splitlines()[1:]):
                raise RuntimeError('Web Unix control socket not listening')
    print(f'OK {role}: local readiness verified (no network probe)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='action', required=True)
    for action, roles in [('serve', ['web', 'database']),
                          ('idle', ['client', 'idle', 'silent']),
                          ('check', ['client', 'web', 'database', 'idle', 'silent'])]:
        sub = subs.add_parser(action)
        sub.add_argument('role', choices=roles)
    subs.add_parser('request-web')
    subs.add_parser('trigger-db')
    subs.add_parser('announce-arp')
    args = parser.parse_args()
    if args.action == 'serve':
        serve(args.role)
    elif args.action == 'idle':
        print(f'READY {args.role}; waiting without network activity')
        threading.Event().wait()
    elif args.action == 'check':
        check(args.role)
    elif args.action == 'request-web':
        print(json.dumps(client_request()))
    elif args.action == 'trigger-db':
        print(json.dumps(trigger_database()))
    elif args.action == 'announce-arp':
        print(json.dumps(announce_arp()))


if __name__ == '__main__':
    main()
