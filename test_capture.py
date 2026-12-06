"""Local tests for the Ethernet PCAP reader/merger; no Docker needed."""
import struct
import tempfile
import unittest
from pathlib import Path
from pcap_merge import read_pcap, write_pcap, merge

A = '02:00:00:00:00:0a'
B = '02:00:00:00:00:0b'
I = '02:00:00:00:00:0c'
G = '02:00:00:00:00:01'


def frame(src, dst, data=b'x'):
    return bytes.fromhex(dst.replace(':','') + src.replace(':','')) + b'\x08\x00' + data


class TestCapture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_roundtrip_and_empty(self):
        p = self.root/'a.pcap'
        write_pcap(p, [(1234567890123, frame(A, B))])
        self.assertEqual(list(read_pcap(p)), [(1234567890123, frame(A, B))])
        q = self.root/'empty.pcap'; write_pcap(q, [])
        self.assertEqual(list(read_pcap(q)), [])

    def test_merge_direction_order_retransmission(self):
        x, y = frame(A,B), frame(B,A)
        paths = {n: self.root/(n+'.pcap') for n in ['a','b','idle']}
        write_pcap(paths['a'], [(100,x),(300,x),(201,y)])
        write_pcap(paths['b'], [(101,x),(200,y),(301,x)])
        write_pcap(paths['idle'], [])
        out = self.root/'out.pcap'
        counts = merge(paths, {'a':A,'b':B,'idle':I}, out)
        self.assertEqual(list(read_pcap(out)), [(100,x),(200,y),(300,x)])
        self.assertEqual(counts['a']['other_lab_source'], 1)
        self.assertEqual(counts['idle']['raw'], 0)

    def test_external_ingress_preserved(self):
        paths = {'a':self.root/'a.pcap','idle':self.root/'idle.pcap'}
        x = frame(G,I)
        write_pcap(paths['a'], []); write_pcap(paths['idle'], [(500,x)])
        out = self.root/'out.pcap'
        c = merge(paths, {'a':A,'idle':I}, out)
        self.assertEqual(list(read_pcap(out)), [(500,x)])
        self.assertEqual(c['idle']['external_source'], 1)

    def test_big_endian_microseconds(self):
        p = self.root/'be.pcap'; x = frame(A,B)
        p.write_bytes(b'\xa1\xb2\xc3\xd4'+struct.pack('>HHIIII',2,4,0,0,65535,1)
                      +struct.pack('>IIII',42,123456,len(x),len(x))+x)
        self.assertEqual(list(read_pcap(p)), [(42123456000,x)])

    def test_truncated_rejected(self):
        p = self.root/'bad.pcap'; write_pcap(p, [(1,frame(A,B))])
        p.write_bytes(p.read_bytes()[:-1])
        with self.assertRaises(ValueError): list(read_pcap(p))

    def test_duplicate_mac_rejected(self):
        with self.assertRaises(ValueError):
            merge({'a':self.root/'a','b':self.root/'b'}, {'a':A,'b':A}, self.root/'out')

    def test_non_ethernet_rejected(self):
        p = self.root/'noneth.pcap'
        p.write_bytes(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHIIII',2,4,0,0,65535,113))
        with self.assertRaises(ValueError): list(read_pcap(p))


if __name__ == '__main__': unittest.main()
