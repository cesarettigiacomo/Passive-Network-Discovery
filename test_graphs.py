import json
from pathlib import Path
import tempfile
import unittest
import networkx as nx
from build_graphs import build_graph,build_reference,evaluate,export_graph,run,extend_graph

ROOT=Path(__file__).resolve().parent
A,B,C,D,E=[f'172.30.50.{n}' for n in (10,20,30,40,50)]
INV={'gateway':'172.30.50.1','nodes':[{'name':n,'role':n,'ip':i} for n,i in zip(('client','web','database','idle','silent'),(A,B,C,D,E))]}
SCHEDULE=json.loads((ROOT/'reference_flows.json').read_text())
def row(uid='c1',src=A,dst=B,t=5.244,port=8080):
    return dict(uid=uid,src_ip=src,dst_ip=dst,src_port=37942,dst_port=port,t_relative_s=t,protocol='tcp',service='http',orig_pkts=6,resp_pkts=6,orig_bytes=89,resp_bytes=100)

class Tests(unittest.TestCase):
    def test_expected_metrics(self):
        ref=build_reference(INV,SCHEDULE)
        for w,rows,n,e in [(10,[row()],.4,.5),(25,[row(),row('c2',B,C,20.229,8081)],.6,1),(40,[row(),row('c3',B,C,20.229,8081)],.6,1)]:
            m=evaluate(build_graph(rows,w),ref,w)
            self.assertEqual((m['node_completeness'],m['edge_completeness'],m['scheduled_edge_completeness']),(n,e,1))
    def test_no_inventory_leak(self):
        g=build_graph([row()],10);self.assertEqual(set(g),{A,B});self.assertEqual(set(g.edges),{(A,B)})
    def test_unexpected_retained(self):
        g=build_graph([row(),row('extra',D,'192.0.2.1')],10)
        m=evaluate(g,build_reference(INV,SCHEDULE),10)
        self.assertEqual(m['unexpected_nodes'],['192.0.2.1']);self.assertIn(D,g);self.assertEqual(m['node_precision'],.75)
    def test_aggregation_and_direction(self):
        g=build_graph([row(),row('c2',port=8081),row('c3',B,A)],10)
        self.assertEqual(g[A][B]['weight'],2);self.assertEqual(g[A][B]['destination_ports'],[8080,8081]);self.assertEqual(g[A][B]['orig_pkts'],12);self.assertIn((B,A),g.edges)
    def test_unknown_counters(self):
        r=row();r['orig_bytes']=None
        g=build_graph([r],10);self.assertIsNone(g[A][B]['orig_bytes'])
    def test_duplicate(self):
        with self.assertRaises(ValueError):build_graph([row(),row()],10)
    def test_invalid_window(self):
        with self.assertRaises(ValueError):build_graph([row(t=20)],10)
    def test_empty(self):
        m=evaluate(build_graph([],10),build_reference(INV,SCHEDULE),10)
        self.assertEqual(m['node_completeness'],0);self.assertIsNone(m['node_precision'])
    def test_graphml_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);export_graph(build_graph([row()],10),p,'obs');g=nx.read_graphml(p/'obs.graphml')
            self.assertTrue(g.is_directed());self.assertEqual(g[A][B]['weight'],1)
    def test_pipeline(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);z=p/'zeek';z.mkdir();(z/'analysis.json').write_text('{"status":"ok","arp_evidence":true}');summary=[]
            for w in (10,25,40):
                rows=[row()]+([row('c2',B,C,20.229,8081)] if w>10 else [])
                f=z/'windows'/f'{w}s';f.mkdir(parents=True);(f/'connections.json').write_text(json.dumps(rows))
                evidence=[{'sender_ip':D,'sender_mac':'02:00:00:00:00:40','t_relative_s':30.1}] if w==40 else []
                (f/'arp_evidence.json').write_text(json.dumps(evidence))
                g=build_graph(rows,w); ext=extend_graph(g,evidence,w)
                summary.append(dict(window_s=w,transport_connections=len(rows),observed_ip_count=len(g),observed_ips=list(g),extended_ip_count=len(ext),extended_ips=list(ext)))
            (z/'summary.json').write_text(json.dumps(summary));inv=p/'inventory.json';inv.write_text(json.dumps(INV));out=p/'graphs'
            m=run(z,inv,ROOT/'reference_flows.json',out)
            self.assertEqual(m[-1]['node_completeness'],.6);self.assertEqual(json.loads((out/'metrics_extended.json').read_text())[-1]['node_completeness'],.8);self.assertTrue((out/'discovery_comparison.png').exists());self.assertTrue((out/'topology_comparison.png').exists());self.assertTrue((out/'completeness.svg').exists())
            self.assertEqual(json.loads((out/'graph_analysis.json').read_text())['status'],'ok')
            with self.assertRaises(FileExistsError):run(z,inv,ROOT/'reference_flows.json',out,False)
if __name__=='__main__':unittest.main()
