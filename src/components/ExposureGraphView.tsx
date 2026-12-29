import { useState } from 'react';
import { Network, ShieldCheck, Zap, RotateCcw } from 'lucide-react';
import { EXPOSURE_EDGES, EXPOSURE_NODES, type GraphNode } from '../data/securityDeck';

interface LayoutPos {
  x: number;
  y: number;
  w: number;
  h: number;
}

const NODE_LAYOUT: Record<string, LayoutPos> = {
  lnk:   { x: 96,   y: 200, w: 152, h: 60 },
  ps:    { x: 326,  y: 200, w: 154, h: 60 },
  host:  { x: 576,  y: 200, w: 152, h: 60 },
  rat:   { x: 786,  y: 96,  w: 158, h: 60 },
  run:   { x: 786,  y: 304, w: 158, h: 60 },
  c2:    { x: 1068, y: 74,  w: 218, h: 60 },
  cloud: { x: 1068, y: 200, w: 186, h: 60 },
  dc:    { x: 1068, y: 326, w: 186, h: 60 },
};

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

  const remainingRisk = EXPOSURE_NODES.filter(
    (n) => !isNodeNeutralized(n.id) && (n.risk === 'CRITICAL' || n.risk === 'HIGH')
  ).length;

  const nodeColor = (n: GraphNode) => {
    if (isNodeNeutralized(n.id)) return 'var(--v2-ok)';
    if (n.risk === 'CRITICAL') return 'var(--v2-attacker)';
    return 'var(--v2-warn)';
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
            Inspect the full kill-chain path and simulate &ldquo;Kill-Chain Breaker&rdquo; choke-point fixes live. Simulated training topology.
          </p>
        </div>
        <div className="flex-row">
          <button
            className="btn btn-emerald btn-sm"
            onClick={() => setMitigated({ ps: true, c2: true })}
          >
            <Zap size={14} /> Apply 2 Choke-Point Fixes
          </button>
          <button className="btn btn-sm" onClick={() => setMitigated({})}>
            <RotateCcw size={14} /> Reset Graph
          </button>
        </div>
      </div>

      <div className="grid-3">
        <div className="kpi-card">
          <div className="kpi-label"><span>Active Exposed Nodes</span></div>
          <div className="kpi-value" style={{ color: remainingRisk === 0 ? 'var(--v2-ok)' : 'var(--v2-attacker)' }}>
            {remainingRisk} / {EXPOSURE_NODES.length}
          </div>
          <div className="kpi-meta">{remainingRisk === 0 ? 'All downstream paths neutralized' : 'Click a node or apply choke points'}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Choke Point #1</span></div>
          <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--v2-defender)' }}>PowerShell -Enc (PID 3904)</div>
          <div className="kpi-meta">Blocking cuts 75% of downstream blast radius</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Choke Point #2</span></div>
          <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--v2-warn)' }}>Egress TCP/4443 (C2)</div>
          <div className="kpi-meta">Sinkholing severs remote operator control</div>
        </div>
      </div>

      <div className="col" style={{ gap: 14 }}>
        <div className="card" style={{ padding: 12, overflowX: 'auto' }}>
          <svg
            viewBox="0 0 1196 400"
            role="img"
            aria-label="Interactive INC-2026-0419 attack path graph"
            style={{
              width: '100%',
              height: 'auto',
              display: 'block',
              background: 'var(--v2-inset)',
              borderRadius: 10,
              border: '1px solid var(--v2-border-subtle)',
            }}
          >
            <defs>
              <marker id="arrow-v2-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--v2-attacker)" />
              </marker>
              <marker id="arrow-v2-warn" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--v2-warn)" />
              </marker>
              <marker id="arrow-v2-ok" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--v2-ok)" />
              </marker>
            </defs>

            {EXPOSURE_EDGES.map((edge) => {
              const from = NODE_LAYOUT[edge.from];
              const to = NODE_LAYOUT[edge.to];
              if (!from || !to) return null;
              const blocked = isNodeNeutralized(edge.from) || isNodeNeutralized(edge.to);
              const isVertical = Math.abs(from.x - to.x) < 10;

              const x1 = isVertical ? from.x : from.x + from.w / 2;
              const y1 = isVertical ? from.y - from.h / 2 : from.y;
              const x2 = isVertical ? to.x : to.x - to.w / 2;
              const y2 = isVertical ? to.y + to.h / 2 : to.y;
              const mx = (x1 + x2) / 2;
              const my = (y1 + y2) / 2;
              const labelText = blocked ? 'BLOCKED' : edge.label;
              const pillW = Math.max(58, labelText.length * 6.8 + 14);

              return (
                <g key={`${edge.from}-${edge.to}`}>
                  <line
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={blocked ? 'var(--v2-ok)' : edge.chokePoint ? 'var(--v2-warn)' : 'var(--v2-attacker)'}
                    strokeWidth={edge.chokePoint ? 2.5 : 1.7}
                    strokeDasharray={blocked ? '5 4' : undefined}
                    markerEnd={
                      blocked
                        ? 'url(#arrow-v2-ok)'
                        : edge.chokePoint
                          ? 'url(#arrow-v2-warn)'
                          : 'url(#arrow-v2-red)'
                    }
                    opacity={blocked ? 0.65 : 0.9}
                  />
                  <rect
                    x={mx - pillW / 2}
                    y={my - 10}
                    width={pillW}
                    height={20}
                    rx={4}
                    fill="var(--v2-surface)"
                    stroke="var(--v2-border-subtle)"
                    strokeWidth={1}
                  />
                  <text
                    x={mx}
                    y={my + 4}
                    textAnchor="middle"
                    fill={blocked ? 'var(--v2-ok)' : 'var(--v2-text-secondary)'}
                    fontSize="11"
                    fontFamily="var(--v2-font-mono)"
                  >
                    {labelText}
                  </text>
                </g>
              );
            })}

            {EXPOSURE_NODES.map((node) => {
              const pos = NODE_LAYOUT[node.id];
              if (!pos) return null;
              const col = nodeColor(node);
              const active = node.id === selected.id;
              return (
                <g
                  key={node.id}
                  transform={`translate(${pos.x - pos.w / 2}, ${pos.y - pos.h / 2})`}
                  style={{ cursor: 'pointer' }}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.label}: ${node.sub}`}
                  onClick={() => setSelectedId(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedId(node.id);
                    }
                  }}
                >
                  <rect
                    width={pos.w}
                    height={pos.h}
                    rx={10}
                    fill={active ? 'var(--v2-hover)' : 'var(--v2-surface)'}
                    stroke={col}
                    strokeWidth={active ? 2.6 : 1.5}
                  />
                  <text
                    x={pos.w / 2}
                    y={24}
                    textAnchor="middle"
                    fill="var(--v2-text-primary)"
                    fontSize="13"
                    fontWeight="600"
                    fontFamily="var(--v2-font-sans)"
                  >
                    {node.label}
                  </text>
                  <text
                    x={pos.w / 2}
                    y={43}
                    textAnchor="middle"
                    fill={col}
                    fontSize="11"
                    fontFamily="var(--v2-font-mono)"
                  >
                    {isNodeNeutralized(node.id) ? 'MITIGATED' : node.sub}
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
          <code className="ui-evidence">{selected.sub}</code>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--v2-text-secondary)' }}>{selected.detail}</p>
          <div
            style={{
              padding: 10,
              borderRadius: 8,
              background: 'var(--v2-ok-tint)',
              border: '1px solid var(--v2-ok-border)',
              fontSize: 13,
              color: 'var(--v2-ok)',
            }}
          >
            <strong>Recommended Fix:</strong> {selected.mitigation}
          </div>
          <div className="flex-row">
            <button
              className={`btn ${mitigated[selected.id] ? 'btn-amber' : 'btn-emerald'}`}
              onClick={() => setMitigated((p) => ({ ...p, [selected.id]: !p[selected.id] }))}
            >
              <ShieldCheck size={14} />
              {mitigated[selected.id] ? 'Undo Containment Simulation' : 'Simulate Blocking This Node'}
            </button>
          </div>
          {c2Blocked && !psBlocked && (
            <div className="alert-banner info">C2 egress blocked. Host remains infected locally until PowerShell / PID 4812 is cleared.</div>
          )}
        </div>
      </div>
    </div>
  );
}
