"""Local tests; no Docker/Zeek required. Synthetic fixture data only."""
import json
from pathlib import Path
import tempfile
import unittest

from analyze_zeek import (parse_conn, split_windows, summarize, check_lab,
                          export_connections, epoch_ns, docker_base)
from pcap_merge import read_pcap, write_pcap

T0=1795617446.436521
INVENTORY={'nodes':[{'name':n,'ip':f'172.30.50.{i}'} for n,i in
                    [('client',10),('web',20),('database',30),('idle',40),('silent',50)]]}


def conn(uid='C1', elapsed=5.244, src='172.30.50.10', dst='172.30.50.20', port=8080):
    return {'uid':uid,'ts':T0+elapsed,'id.orig_h':src,'id.orig_p':37942,
            'id.resp_h':dst,'id.resp_p':port,'proto':'tcp','service':'http',
            'duration':.001,'conn_state':'SF','orig_pkts':6,'resp_pkts':6,
            'orig_bytes':89,'resp_bytes':120,'missed_bytes':0}


class TestZeek(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)

    def parse(self, objects, window=40):
        p=self.root/'conn.log'
        p.write_text(''.join(json.dumps(o)+'\n' for o in objects))
        return parse_conn(p,T0,window)

    def test_half_open_packet_prefixes_and_bytes(self):
        t=epoch_ns(T0)
        offsets=(-1,0,5*10**9,10*10**9-1,10*10**9,20*10**9,25*10**9,40*10**9)
        records=[(t+o,bytes([i])*60) for i,o in enumerate(offsets)]
        p=self.root/'input.pcap';write_pcap(p,records)
        out=self.root/'windows'
        self.assertEqual(split_windows(p,T0,out),{10:3,25:5,40:6})
        self.assertEqual(list(read_pcap(out/'10s'/'traffic.pcap')),records[1:4])
        self.assertEqual(list(read_pcap(out/'40s'/'traffic.pcap')),records[1:7])

    def test_empty_prefix(self):
        p=self.root/'input.pcap';write_pcap(p,[(epoch_ns(T0)+20*10**9,b'x'*60)])
        out=self.root/'windows';self.assertEqual(split_windows(p,T0,out)[10],0)
        self.assertEqual(list(read_pcap(out/'10s'/'traffic.pcap')),[])

    def test_json_log_normalization_and_export(self):
        rows,other=self.parse([conn()]);r=rows[0]
        self.assertAlmostEqual(r['t_relative_s'],5.244,places=5)
        self.assertEqual((r['src_ip'],r['dst_port'],r['service']),('172.30.50.10',8080,'http'))
        export_connections(self.root,rows,other)
        self.assertEqual(json.loads((self.root/'connections.json').read_text()),rows)
        self.assertIn('src_ip,src_port,dst_ip,dst_port',(self.root/'connections.csv').read_text())

    def test_unknown_and_idle_not_filtered(self):
        rows,other=self.parse([conn(src='172.30.50.40',dst='192.0.2.9')])
        self.assertEqual(summarize(40,1,rows,other)['observed_ips'],['172.30.50.40','192.0.2.9'])

    def test_non_transport_separate(self):
        rows,other=self.parse([{'proto':'icmp','uid':'I1'},conn()])
        self.assertEqual((len(rows),len(other)),(1,1))

    def test_missing_optional_fields(self):
        c=conn();del c['service'];del c['duration']
        rows,_=self.parse([c]);self.assertIsNone(rows[0]['service']);self.assertIsNone(rows[0]['duration_s'])

    def test_bad_timestamp_or_duplicate(self):
        with self.assertRaises(ValueError): self.parse([conn(elapsed=20)],10)
        with self.assertRaises(ValueError): self.parse([conn(),conn()])

    def test_malformed_log(self):
        p=self.root/'conn.log';p.write_text('not json\n')
        with self.assertRaises(ValueError): parse_conn(p,T0,40)

    def test_lab_check_success_and_failure(self):
        a,_=self.parse([conn()],10)
        b,_=self.parse([conn(),conn('C2',20.229,'172.30.50.20','172.30.50.30',8081)])
        self.assertTrue(check_lab({10:a,25:b,40:b},INVENTORY).startswith('PASS'))
        with self.assertRaises(ValueError): check_lab({10:b,25:b,40:b},INVENTORY)
        with self.assertRaises(ValueError): check_lab({10:a,25:a,40:b},INVENTORY)
        bad=[dict(b[0],conn_state='S0'),b[1]]
        with self.assertRaises(ValueError): check_lab({10:a,25:b,40:bad},INVENTORY)

    def test_docker_is_offline_no_caps(self):
        args=docker_base();self.assertEqual(args[args.index('--network')+1],'none')
        self.assertEqual(args[args.index('--cap-drop')+1],'ALL')
        self.assertNotIn('--privileged',args)

if __name__=='__main__': unittest.main()
