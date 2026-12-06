"""Retrospective presentation figures. Layout is shared only for visual comparison."""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import networkx as nx


def render(graphs, ref, metrics, out):
    union=nx.DiGraph()
    for g in [ref,*graphs.values()]:
        union.add_nodes_from(g); union.add_edges_from(g.edges)
    # Stable, retrospective layout. No extra nodes are ever drawn in observed panels.
    roles={d['name']:n for n,d in ref.nodes(data=True)}
    if set(roles)=={'client','web','database','idle'} and len(union)==4:
        pos={roles['client']:(-1,.3),roles['web']:(0,.3),roles['database']:(1,.3),roles['idle']:(0,-.65)}
    else:
        pos=nx.spring_layout(union,seed=42)
    def draw(ax,g,reference=False):
        ax.set_axis_off(); ax.set_xlim(-1.45,1.45);ax.set_ylim(-1.15,1.03)
        if not g:
            ax.text(.5,.5,'No observed nodes',ha='center',transform=ax.transAxes);return
        colors=['#334155' if reference else '#087e8b' for n in g]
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
    fig,ax=plt.subplots(figsize=(9,4.8),layout='constrained')
    w=[m['window_s'] for m in metrics]
    for k,label,style in [('node_completeness','Real assets discovered','o-'),('edge_completeness','Scheduled edges discovered','s--')]:
        vals=[100*m[k] if m[k] is not None else float('nan') for m in metrics]
        ax.plot(w,vals,style,label=label,linewidth=2,markersize=7)
        for x,y in zip(w,vals):
            if y==y: ax.annotate(f'{y:.0f}%',(x,y),xytext=(0,8 if k=='edge_completeness' else -18),textcoords='offset points',ha='center')
    ax.set(title='Discovery completeness by cumulative observation window',xlabel='Window duration (s)',ylabel='Completeness (%)',xticks=w,ylim=(0,112),xlim=(7,43))
    ax.set_yticks([0,25,50,75,100]);ax.grid(alpha=.2);ax.legend(loc='lower right')
    for ext in ('png','svg'): fig.savefig(out/f'completeness.{ext}',dpi=180,bbox_inches='tight')
    plt.close(fig)
    return matplotlib.__version__
