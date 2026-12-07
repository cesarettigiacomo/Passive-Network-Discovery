"""Retrospective presentation figures. Layout is shared only for visual comparison."""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import networkx as nx


def render(graphs, ref, metrics, out, extended, extended_metrics):
    union=nx.DiGraph()
    for g in [ref,*graphs.values(),*extended.values()]:
        union.add_nodes_from(g); union.add_edges_from(g.edges)
    # Stable, retrospective layout. No extra nodes are ever drawn in observed panels.
    roles={d['name']:n for n,d in ref.nodes(data=True)}
    if set(roles)=={'client','web','database','idle'} and len(union)==4:
        pos={roles['client']:(-1,.3),roles['web']:(0,.3),roles['database']:(1,.3),roles['idle']:(0,-.65)}
    elif set(roles)=={'client','web','database','idle','silent'} and len(union)==5:
        pos={roles['client']:(-1,.38),roles['web']:(0,.38),roles['database']:(1,.38),
             roles['idle']:(-.55,-.58),roles['silent']:(.55,-.58)}
    else:
        pos=nx.spring_layout(union,seed=42)
    def draw(ax,g,reference=False):
        ax.set_axis_off(); ax.set_xlim(-1.45,1.45);ax.set_ylim(-1.15,1.03)
        if not g:
            ax.text(.5,.5,'No observed nodes',ha='center',transform=ax.transAxes);return
        colors=['#334155' if reference else ('#d97706' if g.nodes[n].get('evidence_sources')==['arp'] else '#087e8b') for n in g]
        nx.draw_networkx_nodes(g,pos,ax=ax,node_size=1000,node_color=colors,edgecolors='white',linewidths=1.6)
        nx.draw_networkx_edges(g,pos,ax=ax,node_size=1000,arrows=True,arrowsize=22,width=2,edge_color='#64748b',connectionstyle='arc3,rad=0.08')
        labels={n:(f'{d["name"]}\n{n}' if reference else n) for n,d in g.nodes(data=True)}
        nx.draw_networkx_labels(g,{n:(pos[n][0],pos[n][1]-.29) for n in g},labels=labels,font_size=10,ax=ax)
        edges={(u,v):(f'{d["protocol"]}/{d["destination_port"]}' if reference else ', '.join(d['transport_services'])) for u,v,d in g.edges(data=True)}
        nx.draw_networkx_edge_labels(g,pos,edge_labels=edges,ax=ax,font_size=8,label_pos=.5,rotate=False,connectionstyle='arc3,rad=0.08',bbox={'facecolor':'white','edgecolor':'none','pad':2})
    fig,axes=plt.subplots(2,2,figsize=(13,8),layout='constrained')
    fig.suptitle('Passive Network Discovery | infrastructure and observed graphs',fontsize=18,fontweight='bold')
    draw(axes[0,0],ref,True);axes[0,0].set_title(f'Ground truth · {len(ref)} assets / {len(ref.edges)} scheduled edges',fontsize=13)
    for ax,(w,g),m in zip([axes[0,1],axes[1,0],axes[1,1]],graphs.items(),metrics):
        draw(ax,g); c=m['node_completeness']; ax.set_title(f'0–{w} s · Nodes: {len(g)} / Edges: {len(g.edges)} · {100*c:.0f}% of assets',fontsize=13)
    fig.supxlabel('Edges show connection direction, not individual packets. Shared layout for retrospective comparison only.',fontsize=10)
    for ext in ('png','svg'): fig.savefig(out/f'topology_comparison.{ext}',dpi=180,bbox_inches='tight')
    plt.close(fig)
    fig,axes=plt.subplots(1,3,figsize=(15,5.2),layout='constrained')
    fig.suptitle('Final observation window | TCP/UDP vs TCP/UDP + ARP',fontsize=17,fontweight='bold')
    draw(axes[0],ref,True); axes[0].set_title(f'Ground truth · {len(ref)} assets')
    for ax,g,m,label in [(axes[1],graphs[40],metrics[-1],'TCP/UDP only'),
                         (axes[2],extended[40],extended_metrics[-1],'TCP/UDP + ARP')]:
        draw(ax,g); ax.set_title(f'{label} · {m["matched_nodes"]}/{m["reference_nodes"]} assets ({100*m["node_completeness"]:.0f}%)')
    fig.supxlabel('Orange: ARP-only evidence. Edges represent transport connections, not ARP messages. Shared layout for comparison.',fontsize=10)
    for ext in ('png','svg'): fig.savefig(out/f'discovery_comparison.{ext}',dpi=180,bbox_inches='tight')
    plt.close(fig)
    fig,ax=plt.subplots(figsize=(9,4.8),layout='constrained')
    w=[m['window_s'] for m in metrics]
    for series,k,label,style,offset in [(metrics,'node_completeness','Assets: TCP/UDP','o-',-18),
            (extended_metrics,'node_completeness','Assets: TCP/UDP + ARP','D:',8),
            (metrics,'edge_completeness','Scheduled transport edges (both)','s--',8)]:
        vals=[100*m[k] if m[k] is not None else float('nan') for m in series]
        ax.plot(w,vals,style,label=label,linewidth=2,markersize=7)
        for i,(x,y) in enumerate(zip(w,vals)):
            if y==y and not (series is extended_metrics and y==100*metrics[i]['node_completeness']):
                ax.annotate(f'{y:.0f}%',(x,y),xytext=(0,offset),textcoords='offset points',ha='center')
    ax.set(title='Discovery completeness by cumulative observation window',xlabel='Window duration (s)',ylabel='Completeness (%)',xticks=w,ylim=(0,112),xlim=(7,43))
    ax.set_yticks([0,25,50,75,100]);ax.grid(alpha=.2);ax.legend(loc='lower right')
    for ext in ('png','svg'): fig.savefig(out/f'completeness.{ext}',dpi=180,bbox_inches='tight')
    plt.close(fig)
    return matplotlib.__version__
