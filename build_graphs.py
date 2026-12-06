#!/usr/bin/env python3
"""Build directed communication graphs from phase 3 Zeek exports; evaluate separately."""
import argparse
import csv
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import sys
import networkx as nx

ROOT = Path(__file__).resolve().parent
WINDOWS = (10, 25, 40)
COUNTERS = ('orig_pkts', 'resp_pkts', 'orig_bytes', 'resp_bytes')


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False)+'\n', encoding='utf-8')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ip(value):
    if not isinstance(value, str):
        raise ValueError('IP must be a string')
    return str(ipaddress.ip_address(value))


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def build_graph(rows, window):
    """No inventory, no expected endpoints and no filtering of unknown IPs."""
    if not isinstance(rows, list):
        raise ValueError('connections.json must contain a list')
    g = nx.DiGraph(kind='observed', window_s=window, connection_count=len(rows))
    uids = set()
    for r in rows:
        uid = r['uid']
        if not isinstance(uid, str) or not uid or uid in uids:
            raise ValueError('Invalid or duplicate UID within window')
        uids.add(uid)
        src, dst = ip(r['src_ip']), ip(r['dst_ip'])
        t, protocol, port = r['t_relative_s'], r['protocol'], r['dst_port']
        if not finite(t) or not -1e-6 <= t < window+1e-6:
            raise ValueError(f'Connection outside window {window}: {t}')
        if protocol not in ('tcp','udp') or any(type(p) is not int or not 0 <= p <= 65535 for p in (port,r['src_port'])):
            raise ValueError('Invalid protocol/port in TCP/UDP export')
        service = r.get('service')
        if service is not None and not isinstance(service, str):
            raise ValueError('Invalid service')
        for key in COUNTERS:
            val = r.get(key)
            if val is not None and (type(val) is not int or val < 0):
                raise ValueError(f'Invalid counter: {key}')
        for node in (src,dst):
            if node not in g:
                g.add_node(node, first_seen_s=float(t), connection_count=0)
            g.nodes[node]['first_seen_s'] = min(g.nodes[node]['first_seen_s'], float(t))
        for node in {src,dst}:
            g.nodes[node]['connection_count'] += 1
        if not g.has_edge(src,dst):
            g.add_edge(src,dst, weight=0, first_seen_s=float(t), last_connection_start_s=float(t),
                       protocols=set(), services=set(), destination_ports=set(),
                       transport_services=set(), **{k:0 for k in COUNTERS},
                       **{k+'_known_connections':0 for k in COUNTERS})
        e = g[src][dst]
        e['weight'] += 1
        e['first_seen_s'] = min(e['first_seen_s'],float(t))
        e['last_connection_start_s'] = max(e['last_connection_start_s'],float(t))
        e['protocols'].add(protocol)
        if service:
            e['services'].update(s.strip() for s in service.split(',') if s.strip())
        e['destination_ports'].add(port)
        e['transport_services'].add(f'{protocol}/{port}')
        for k in COUNTERS:
            if r.get(k) is not None:
                e[k] += r[k]
                e[k+'_known_connections'] += 1
    for _,_,e in g.edges(data=True):
        for k in ('protocols','services','destination_ports','transport_services'):
            e[k] = sorted(e[k])
        for k in COUNTERS:
            if e[k+'_known_connections'] == 0:
                e[k] = None  # not zero: all values unavailable
    return g


def build_reference(inventory, schedule):
    """Known assets and programmed flows, NOT all possible network reachability."""
    g = nx.DiGraph(kind='reference', scope='scheduled communications over full run')
    names = {}
    for n in inventory['nodes']:
        addr, name = ip(n['ip']), n['name']
        if addr in g or name in names:
            raise ValueError('Duplicate asset name/IP')
        names[name] = addr
        g.add_node(addr, name=name, role=n['role'])
    if not g or ('gateway' in inventory and ip(inventory['gateway']) in g):
        raise ValueError('Empty inventory or gateway included as asset')
    for event in schedule['flows']:
        a,b = names[event['source']], names[event['destination']]
        t,p,proto = event['time_s'],event['destination_port'],event['protocol']
        if not finite(t) or not 0 <= t < max(WINDOWS) or type(p) is not int or not 0 <= p <= 65535 or proto not in ('tcp','udp'):
            raise ValueError('Invalid scheduled flow')
        if g.has_edge(a,b):
            raise ValueError('Reference schedule requires one event per directed IP pair')
        g.add_edge(a,b, scheduled_time_s=float(t), destination_port=p, protocol=proto)
    return g


def ratio(n,d):
    return n/d if d else None


def evaluate(g, ref, window):
    v, vr, e, er = set(g),set(ref),set(g.edges),set(ref.edges)
    due = {(a,b) for a,b,d in ref.edges(data=True) if d['scheduled_time_s'] < window}
    return dict(window_s=window, connection_count=g.graph['connection_count'],
        observed_nodes=len(v), reference_nodes=len(vr), matched_nodes=len(v & vr),
        node_completeness=ratio(len(v & vr),len(vr)), node_precision=ratio(len(v & vr),len(v)),
        observed_edges=len(e), reference_edges=len(er), matched_edges=len(e & er),
        edge_completeness=ratio(len(e & er),len(er)), edge_precision=ratio(len(e & er),len(e)),
        expected_edges_in_window=len(due), scheduled_edge_completeness=ratio(len(e & due),len(due)),
        missing_nodes=sorted(vr-v), unexpected_nodes=sorted(v-vr),
        missing_edges=sorted(er-e), unexpected_edges=sorted(e-er),
        missing_due_edges=sorted(due-e), edges_not_yet_due=sorted((e & er)-due))


def export_graph(g, folder, name):
    dump(folder/f'{name}.json', {'directed':True, 'graph':dict(g.graph),
          'nodes':[{'ip':n,**a} for n,a in sorted(g.nodes(data=True))],
          'edges':[{'source':u,'target':v,**a} for u,v,a in sorted(g.edges(data=True))]})
    # GraphML supports scalar attributes only. Encode lists as JSON strings; omit None.
    h = nx.DiGraph(**g.graph)
    def attrs(d):
        return {k:json.dumps(v,ensure_ascii=False) if isinstance(v,list) else v for k,v in d.items() if v is not None}
    h.add_nodes_from((n,attrs(a)) for n,a in g.nodes(data=True))
    h.add_edges_from((u,v,attrs(a)) for u,v,a in g.edges(data=True))
    nx.write_graphml_xml(h,folder/f'{name}.graphml')


def pct(x):
    return 'N/A' if x is None else f'{100*x:.0f}%'


def run(zeek_dir, inventory_path, schedule_path, out, figures=True):
    meta = read_json(zeek_dir/'analysis.json')
    if meta.get('status') != 'ok':
        raise ValueError('Phase 3 analysis is not marked ok')
    summary = read_json(zeek_dir/'summary.json')
    if [s['window_s'] for s in summary] != list(WINDOWS):
        raise ValueError('Expected Zeek windows 10, 25, 40 seconds')
    out.mkdir(parents=True,exist_ok=False)
    manifest = {'status':'failed','networkx_version':nx.__version__, 'zeek_version':meta.get('zeek_version'),
                'source':str(zeek_dir.resolve()),'inputs':{},'model':'TCP/UDP directed IP-pair graph; Zeek originator direction; reference is scheduled flows, not reachability'}
    try:
        manifest['inputs'] = {n:digest(zeek_dir/n) for n in ('analysis.json','summary.json')}
        graphs = {}
        for w,s in zip(WINDOWS,summary):
            p = zeek_dir/'windows'/f'{w}s'/'connections.json'
            manifest['inputs'][str(p.relative_to(zeek_dir))] = digest(p)
            g = build_graph(read_json(p),w)
            if (g.graph['connection_count'] != s['transport_connections'] or len(g) != s['observed_ip_count'] or set(g) != set(s['observed_ips'])):
                raise ValueError(f'{w}s: graph inconsistent with Zeek summary')
            graphs[w] = g
            folder = out/f'{w}s';folder.mkdir()
            export_graph(g,folder,'observed')
        # Only now open ground truth, never used to construct observed graphs.
        ref = build_reference(read_json(inventory_path),read_json(schedule_path))
        manifest['reference_inputs'] = {'inventory':digest(inventory_path),'schedule':digest(schedule_path)}
        export_graph(ref,out,'reference')
        metrics = [evaluate(g,ref,w) for w,g in graphs.items()]
        dump(out/'metrics.json',metrics)
        with (out/'metrics.csv').open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=list(metrics[0]));writer.writeheader()
            for m in metrics:
                writer.writerow({k:json.dumps(v) if isinstance(v,list) else v for k,v in m.items()})
        manifest['cumulative_warnings'] = [f'{a}s -> {b}s: nodes/edges disappeared; inspect independent Zeek interpretations'
            for a,b in zip(WINDOWS,WINDOWS[1:]) if not (set(graphs[a]) <= set(graphs[b]) and set(graphs[a].edges) <= set(graphs[b].edges))]
        for m in metrics:
            print(f'{m["window_s"]:2}s: {m["observed_nodes"]}/{m["reference_nodes"]} nodes ({pct(m["node_completeness"])}), '
                  f'{m["observed_edges"]}/{m["reference_edges"]} edges ({pct(m["edge_completeness"])}), connections: {m["connection_count"]}')
            print('  Missing assets:', ', '.join(m['missing_nodes']) or '-')
            if m['unexpected_nodes'] or m['unexpected_edges']:
                print('  Unexpected:',m['unexpected_nodes'],m['unexpected_edges'])
        for warning in manifest['cumulative_warnings']:
            print('WARNING:',warning)
        if figures:
            from plot_graphs import render
            manifest['matplotlib_version'] = render(graphs,ref,metrics,out)
        manifest['status']='ok'
    except (Exception,KeyboardInterrupt) as exc:
        manifest['error']=str(exc) or type(exc).__name__
        raise
    finally:
        dump(out/'graph_analysis.json',manifest)
    return metrics


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',type=Path,default=ROOT/'captures'/'run05')
    p.add_argument('--zeek-dir',type=Path,help='Alternative phase 3 directory')
    p.add_argument('--output-dir',type=Path,help='New directory; default RUN_DIR/graphs')
    p.add_argument('--inventory',type=Path,default=ROOT/'inventory.json')
    p.add_argument('--schedule',type=Path,default=ROOT/'reference_flows.json')
    p.add_argument('--no-figures',action='store_true')
    a=p.parse_args()
    out=a.output_dir or a.run_dir/'graphs'
    run(a.zeek_dir or a.run_dir/'zeek',a.inventory,a.schedule,out,not a.no_figures)
    print(f'Result: {out.resolve()} (ok)')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print(f'FAIL: {exc or type(exc).__name__}',file=sys.stderr);sys.exit(1)
