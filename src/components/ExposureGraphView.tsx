import { useState } from 'react';
import { Network, ShieldCheck, Zap, RotateCcw } from 'lucide-react';
import { EXPOSURE_EDGES, EXPOSURE_NODES, type GraphNode } from '../data/securityDeck';

export function ExposureGraphView() {
  const [selectedId, setSelectedId] = useState<string>('rat');
  const [mitigated, setMitigated] = useState<Record<string, boolean>>({});

  const selected = EXPOSURE_NODES.find((n) => n.id === selectedId) ?? EXPOSURE_NODES[0];
  const psBlocked = Boolean(mitigated['ps']);
  const c2Blocked = Boolean(mitigated['c2']);
  const ratBlocked = Boolean(mitigated['rat']);

  const isNodeNeutralized = (id: string) => {
    if (mitigated[id]) return true;
    if (psBlocked && ['host', 'rat', 'run', 'c2', 'cloud', 'dc'].includes(id)) return true;
    if (ratBlocked && ['c2', 'cloud', 'dc'].includes(id)) return true;
    return false;
  };

  const remainingRisk = EXPOSURE_NODES.filter((n) => !isNodeNeutralized(n.id) && (n.risk === 'CRITICAL' || n.risk === 'HIGH')).length;

  const nodeColor = (n: GraphNode) => {
    if (isNodeNeutralized(n.id)) return '#00e676';
    if (n.risk === 'CRITICAL') return '#ff2e5b';
    if (n.risk === 'HIGH') return '#ff6b35';
    return '#ffb020';
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Network size={21} className="text-crimson" />
            Unified Attack-Path &amp; Exposure Graph
          </h1>
          <p className="view-subtitle">
            Instead of 10 disconnected alert tabs, see the full kill-chain path and simulate &ldquo;Kill-Chain Breaker&rdquo; fixes live.
          </p>
        </div>
        <div className="flex-row">
          <button
            className="btn btn-emerald btn-sm"
            onClick={() => setMitigated({ ps: true, c2: true })}
          >
            <Zap size={13} /> Apply 2 Choke-Point Fixes
          </button>
          <button className="btn btn-sm" onClick={() => setMitigated({})}>
            <RotateCcw size={13} /> Reset Graph
          </button>
        </div>
      </div>

      <div className="grid-3">
        <div className="kpi-card">
          <div className="kpi-label"><span>Active Exposed Nodes</span></div>
          <div className="kpi-value" style={{ color: remainingRisk === 0 ? 'var(--emerald)' : 'var(--crimson)' }}>
            {remainingRisk} / {EXPOSURE_NODES.length}
          </div>
          <div className="kpi-meta">{remainingRisk === 0 ? 'All downstream paths neutralized!' : 'Click a node or apply choke points'}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Choke Point #1</span></div>
          <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--cyan)' }}>PowerShell -Enc (PID 3904)</div>
          <div className="kpi-meta">Blocking cuts 75% of downstream blast radius</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Choke Point #2</span></div>
          <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--amber)' }}>Egress TCP/4443 (C2)</div>
          <div className="kpi-meta">Sinkholing severs remote operator control</div>
        </div>
      </div>

      <div className="split-asym">
        <div className="card" style={{ padding: 10, overflowX: 'auto' }}>
          <svg viewBox="0 0 900 340" style={{ width: '100%', minWidth: 660, height: 'auto', display: 'block', background: '#030508', borderRadius: 10, border: '1px solid var(--border-subtle)' }}>
            <defs>
              <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#ff2e5b" />
              </marker>
              <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#00e676" />
              </marker>
            </defs>

            {EXPOSURE_EDGES.map((edge) => {
              const from = EXPOSURE_NODES.find((n) => n.id === edge.from)!;
              const to = EXPOSURE_NODES.find((n) => n.id === edge.to)!;
              const blocked = isNodeNeutralized(edge.from) || isNodeNeutralized(edge.to);
              const mx = (from.x + to.x) / 2;
              const my = (from.y + to.y) / 2 - 8;
              return (
                <g key={`${edge.from}-${edge.to}`}>
                  <line
                    x1={from.x + 56}
                    y1={from.y}
                    x2={to.x - 58}
                    y2={to.y}
                    stroke={blocked ? '#00e676' : edge.chokePoint ? '#ffb020' : '#ff2e5b'}
                    strokeWidth={edge.chokePoint ? 2.5 : 1.75}
                    strokeDasharray={blocked ? '5 5' : undefined}
                    markerEnd={blocked ? 'url(#arrow-green)' : 'url(#arrow-red)'}
                    opacity={blocked ? 0.5 : 0.9}
                  />
                  <text x={mx} y={my} textAnchor="middle" fill={blocked ? '#00e676' : '#8fa5be'} fontSize="10" fontFamily="monospace">
                    {blocked ? 'BLOCKED' : edge.label}
                  </text>
                </g>
              );
            })}

            {EXPOSURE_NODES.map((node) => {
              const col = nodeColor(node);
              const active = node.id === selected.id;
              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x - 62}, ${node.y - 26})`}
                  style={{ cursor: 'pointer' }}
                  onClick={() => setSelectedId(node.id)}
                >
                  <rect
                    width="124"
                    height="52"
                    rx="9"
                    fill={active ? '#111a26' : '#080c12'}
                    stroke={col}
                    strokeWidth={active ? 2.6 : 1.4}
                  />
                  <text x="62" y="21" textAnchor="middle" fill="#f2f7fc" fontSize="11.5" fontWeight="700">
                    {node.label}
                  </text>
                  <text x="62" y="38" textAnchor="middle" fill={col} fontSize="9.5" fontFamily="monospace">
                    {isNodeNeutralized(node.id) ? 'MITIGATED' : node.sub.slice(0, 19)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="card col" style={{ gap: 12 }}>
          <div className="flex-between">
            <span className="card-title" style={{ margin: 0 }}>{selected.label}</span>
            <span className={`badge ${isNodeNeutralized(selected.id) ? 'badge-ok' : selected.risk === 'CRITICAL' ? 'badge-critical' : 'badge-high'}`}>
              {isNodeNeutralized(selected.id) ? 'MITIGATED' : selected.risk}
            </span>
          </div>
          <div className="mono text-cyan" style={{ fontSize: 12 }}>{selected.sub}</div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{selected.detail}</p>
          <div
            style={{
              padding: 10,
              borderRadius: 8,
              background: 'var(--emerald-dim)',
              border: '1px solid var(--emerald-border)',
              fontSize: 12.5,
              color: '#9bf5c8',
            }}
          >
            <strong>Recommended Fix:</strong> {selected.mitigation}
          </div>
          <button
            className={`btn ${mitigated[selected.id] ? 'btn-amber' : 'btn-emerald'}`}
            onClick={() => setMitigated((p) => ({ ...p, [selected.id]: !p[selected.id] }))}
          >
            <ShieldCheck size={14} />
            {mitigated[selected.id] ? 'Undo Containment Simulation' : 'Simulate Blocking This Node'}
          </button>
          {(c2Blocked && !psBlocked) && (
            <div className="alert-banner info">C2 egress blocked! Host remains infected locally until PowerShell / PID 4812 is cleared.</div>
          )}
        </div>
      </div>
    </div>
  );
}
