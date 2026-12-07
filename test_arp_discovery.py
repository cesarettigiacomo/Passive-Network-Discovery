"""Offline tests of ARP evidence, five-node evaluation and source-frame silence."""
import json
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch, mock_open, MagicMock

from arp_discovery import parse_arp, extract_arp, epoch_ns
from lab import arp_announcement_frame, announce_arp
from pcap_merge import write_pcap, merge
from analyze_zeek import split_windows
from build_graphs import build_graph, extend_graph, build_reference, evaluate
from verify_capture import validate_system

ROOT = Path(__file__).resolve().parent
INV = json.loads((ROOT/'inventory.json').read_text())
MACS = {n['name']:f'02:00:00:00:00:{i:02x}' for i,n in enumerate(INV['nodes'],1)}
IDLE = '172.30.50.40'
SILENT = '172.30.50.50'
T0 = 1000.125
START = epoch_ns(T0)


def mac(name):
    return bytes.fromhex(MACS[name].replace(':',''))


def stamp(sec):
    return START + int(sec * 1e9)


def arp(name='idle', src=IDLE, dst=IDLE, op=1):
    sha = mac(name)
    return b'\xff'*6 + sha + b'\x08\x06' + struct.pack('!HHBBH6s4s6s4s',
        1, 0x800, 6, 4, op, sha, socket.inet_aton(src), bytes(6), socket.inet_aton(dst))


def row(uid, src, dst, t, port):
    return dict(uid=uid,src_ip=src,dst_ip=dst,src_port=40000,dst_port=port,
                t_relative_s=t,protocol='tcp',service='http')


class TestARP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_announcement_encoding(self):
        frame = arp_announcement_frame(mac('idle'), IDLE)
        self.assertEqual(len(frame),60)
        record = parse_arp(frame)
        self.assertEqual(record['sender_ip'], IDLE)
        self.assertEqual(record['sender_mac'], MACS['idle'])
        self.assertTrue(record['announcement'])
        self.assertEqual(record['operation'], 'request')

    def test_generator_sends_one_frame_with_interface_address(self):
        control, raw = MagicMock(), MagicMock()
        control.__enter__.return_value = control
        raw.__enter__.return_value = raw
        raw.send.return_value = 60
        ioctl_response = bytes(20) + socket.inet_aton(IDLE) + bytes(232)
        with patch.object(socket,'AF_PACKET',getattr(socket,'AF_PACKET',17),create=True), \
             patch('socket.socket', side_effect=[control,raw]), \
             patch('fcntl.ioctl',return_value=ioctl_response), \
             patch('builtins.open',mock_open(read_data=MACS['idle'])):
            self.assertEqual(announce_arp(), {'protocol':'arp','kind':'announcement','ip':IDLE})
        raw.bind.assert_called_once_with(('eth0',0))
        raw.send.assert_called_once_with(arp_announcement_frame(mac('idle'),IDLE))

    def test_target_not_sender_and_reply(self):
        record = parse_arp(arp('client','172.30.50.10',SILENT))
        self.assertEqual(record['sender_ip'],'172.30.50.10')
        self.assertFalse(record['announcement'])
        self.assertEqual(parse_arp(arp(op=2))['operation'],'reply')

    def test_invalid_or_probe_frames(self):
        for frame in (arp(src='0.0.0.0'),arp(src='224.0.0.1'),arp()[:41],
                      arp()[:6]+mac('silent')+arp()[12:],arp(op=3),
                      b'\x00'*60):
            with self.subTest(frame=frame):
                self.assertIsNone(parse_arp(frame))

    def test_prefixes_no_future_evidence(self):
        p=self.root/'merged.pcap'
        write_pcap(p,[(stamp(-.1),arp()),(stamp(30),arp()),(stamp(40),arp())])
        out=self.root/'windows'
        split_windows(p,T0,out)
        for w,count in ((10,0),(25,0),(40,1)):
            evidence=extract_arp(out/f'{w}s'/'traffic.pcap',START,stamp(w))
            self.assertEqual(len(evidence),count)
        self.assertEqual(evidence[0]['t_relative_s'],30)

    def test_source_side_merge_preserves_broadcast_announcement(self):
        a,b = self.root/'idle.pcap',self.root/'silent.pcap'
        frame = arp_announcement_frame(mac('idle'),IDLE)
        write_pcap(a,[(stamp(30),frame)])
        write_pcap(b,[(stamp(30.0001),frame)])
        out=self.root/'merged.pcap'
        merge({'idle':a,'silent':b},{n:MACS[n] for n in ('idle','silent')},out)
        self.assertEqual(len(extract_arp(out,START,stamp(40))),1)
        check=validate_system(out,[a,b],{'t0_epoch':T0},INV,MACS)
        self.assertEqual(check['silent_source_frames'],0)

    def test_missing_early_or_wrong_mac_announcement_fails(self):
        for i,records in enumerate([[],[(stamp(20),arp())],[(stamp(30),arp('silent'))]]):
            p=self.root/f'{i}.pcap';write_pcap(p,records)
            with self.assertRaises(RuntimeError):
                validate_system(p,[],{'t0_epoch':T0},INV,MACS)

    def test_silent_frame_in_raw_even_if_absent_from_merged_fails(self):
        merged=self.root/'merged.pcap';raw=self.root/'raw.pcap'
        write_pcap(merged,[(stamp(30),arp())])
        write_pcap(raw,[(stamp(31),b'\xff'*6+mac('silent')+b'\x08\x00'+bytes(46))])
        with self.assertRaisesRegex(RuntimeError,'Silent Node originated'):
            validate_system(merged,[raw],{'t0_epoch':T0},INV,MACS)

    def test_compare_five_assets_and_unchanged_edges(self):
        ref=build_reference(INV,json.loads((ROOT/'reference_flows.json').read_text()))
        rows=[row('a','172.30.50.10','172.30.50.20',5,8080),
              row('b','172.30.50.20','172.30.50.30',20,8081)]
        for w,expected in [(10,(.4,.4,.5)),(25,(.6,.6,1)),(40,(.6,.8,1))]:
            base=build_graph([r for r in rows if r['t_relative_s']<w],w)
            evidence=[dict(parse_arp(arp()),t_relative_s=30)] if w==40 else []
            ext=extend_graph(base,evidence,w)
            m1,m2=evaluate(base,ref,w),evaluate(ext,ref,w)
            self.assertEqual((m1['node_completeness'],m2['node_completeness'],m2['edge_completeness']),expected)
            self.assertEqual(set(base.edges),set(ext.edges))
            self.assertNotIn(IDLE,base)
            self.assertNotIn(SILENT,ext)
            if w==40:
                self.assertEqual(ext.nodes[IDLE]['evidence_sources'],['arp'])
                self.assertEqual(ext.degree(IDLE),0)

    def test_unknown_sender_retained_and_target_not_inferred(self):
        g=build_graph([],10)
        evidence=dict(parse_arp(arp('client','192.0.2.10',SILENT)),t_relative_s=5)
        ext=extend_graph(g,[evidence,evidence],10)
        self.assertEqual(set(ext),{'192.0.2.10'})
        self.assertEqual(ext.nodes['192.0.2.10']['arp_observations'],2)
        self.assertEqual(len(g),0)
        with self.assertRaises(ValueError):
            extend_graph(g,[dict(evidence,t_relative_s=10)],10)


if __name__ == '__main__':
    unittest.main()
