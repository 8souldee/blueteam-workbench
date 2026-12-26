import { useMemo, useState } from 'react';
import { Code2, Copy, Check, Search } from 'lucide-react';
import { PYTHON_PARSER_SCRIPT } from '../data/incidentData';
import { TOOL_ARSENAL, type SecurityTool } from '../data/toolArsenal';

const CATEGORIES: Array<'All' | SecurityTool['category']> = [
  'All',
  'Enterprise Stack',
  'Log Pipelines',
  'DFIR & Malware Analysis',
  'Legacy RATs',
  'Kali & Pentest / Recon',
];

export function ArsenalView() {
  const [cat, setCat] = useState<'All' | SecurityTool['category']>('All');
  const [team, setTeam] = useState<'All' | SecurityTool['team']>('All');
  const [search, setSearch] = useState('');
  const [copied, setCopied] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return TOOL_ARSENAL.filter((t) => {
      if (cat !== 'All' && t.category !== cat) return false;
      if (team !== 'All' && t.team !== team) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.purpose.toLowerCase().includes(q) ||
        t.realRole.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q)
      );
    });
  }, [cat, team, search]);

  const copyScript = () => {
    navigator.clipboard?.writeText(PYTHON_PARSER_SCRIPT).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Code2 size={21} className="text-cyan" />
            Python Automation &amp; Security Tool Arsenal
          </h1>
          <p className="view-subtitle">
            Production-ready Python ETL script matching the SIEM parser toggle, plus a searchable Red vs. Blue tool matrix.
          </p>
        </div>
      </div>

      {/* PyCharm Panel */}
      <div className="card">
        <div className="flex-between" style={{ marginBottom: 10 }}>
          <div className="flex-row">
            <span className="badge badge-ok">PyCharm / Python 3.10+</span>
            <span className="mono" style={{ fontSize: 12.5, fontWeight: 700 }}>backend/parse_logs.py</span>
            <span className="text-muted" style={{ fontSize: 11.5 }}>Zero external dependencies (stdlib only)</span>
          </div>
          <button className="btn btn-cyan btn-sm" onClick={copyScript}>
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? 'Copied Script' : 'Copy Python Script'}
          </button>
        </div>
        <pre className="code-block" style={{ maxHeight: 320, color: '#e2f1ff' }}>{PYTHON_PARSER_SCRIPT}</pre>
      </div>

      {/* Searchable Tool Matrix */}
      <div className="card col" style={{ gap: 12 }}>
        <div className="flex-between">
          <h2 className="card-title" style={{ margin: 0 }}>Searchable Red vs. Blue Security Tool Matrix</h2>
          <span className="mono text-muted" style={{ fontSize: 11.5 }}>{filtered.length} tools</span>
        </div>

        <div className="tab-strip">
          {CATEGORIES.map((c) => (
            <button key={c} className={`tab-btn ${cat === c ? 'active' : ''}`} onClick={() => setCat(c)}>
              {c}
            </button>
          ))}
        </div>

        <div className="toolbar">
          <div style={{ position: 'relative', flex: '1 1 240px' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input
              className="input"
              style={{ paddingLeft: 32 }}
              placeholder="Search Splunk, Wireshark, Ghidra, Nmap, Burp, Quasar, Kali..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" style={{ width: 'auto', minWidth: 130 }} value={team} onChange={(e) => setTeam(e.target.value as typeof team)}>
            <option value="All">All Roles</option>
            <option value="Blue">Blue Team</option>
            <option value="Red">Red Team</option>
            <option value="Both">Both / Purple</option>
            <option value="Threat">Threat / RAT</option>
          </select>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>Tool / Platform</th><th>Category</th><th>Role</th><th>Operational Value</th><th>Blind Spot / Caveat</th></tr>
            </thead>
            <tbody>
              {filtered.map((t) => (
                <tr key={t.name}>
                  <td style={{ color: 'var(--text-primary)', fontWeight: 700, minWidth: 190 }}>{t.name}</td>
                  <td><span className="badge" style={{ fontSize: 10 }}>{t.category}</span></td>
                  <td>
                    <span className={`badge ${t.team === 'Blue' ? 'badge-cyan' : t.team === 'Red' ? 'badge-high' : t.team === 'Threat' ? 'badge-critical' : 'badge-ok'}`}>
                      {t.team}
                    </span>
                  </td>
                  <td style={{ minWidth: 230 }}>
                    <div style={{ color: 'var(--text-primary)', marginBottom: 2 }}>{t.purpose}</div>
                    <div className="text-muted" style={{ fontSize: 11.5 }}>{t.realRole}</div>
                  </td>
                  <td style={{ minWidth: 200, color: 'var(--amber)', fontSize: 11.5 }}>{t.gapOrCaveat}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
