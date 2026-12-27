import { useMemo, useState } from 'react';
import { Database, Search, Sparkles, ArrowUpRight, AlertCircle } from 'lucide-react';
import { SIEM_FEED_META, SIEM_LOGS, type SiemFeed, type SiemSeverity } from '../data/incidentData';
import { parseCustomLogLine } from '../utils/logParser';

interface SiemConsoleViewProps {
  onSendToChef: (payload: string, hint?: string) => void;
}

const FEED_KEYS: Array<SiemFeed | 'all'> = ['all', 'network', 'system', 'custom', 'cloud', 'memory'];
const SEVERITIES: Array<SiemSeverity | 'ALL'> = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export function SiemConsoleView({ onSendToChef }: SiemConsoleViewProps) {
  const [feed, setFeed] = useState<SiemFeed | 'all'>('all');
  const [severity, setSeverity] = useState<SiemSeverity | 'ALL'>('ALL');
  const [query, setQuery] = useState('');
  const [parseCustom, setParseCustom] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return SIEM_LOGS.filter((log) => {
      if (feed !== 'all' && log.feed !== feed) return false;
      if (severity !== 'ALL' && log.severity !== severity) return false;
      if (!q) return true;
      return (
        log.summary.toLowerCase().includes(q) ||
        log.raw.toLowerCase().includes(q) ||
        log.source.toLowerCase().includes(q) ||
        log.host.toLowerCase().includes(q) ||
        log.id.toLowerCase().includes(q)
      );
    });
  }, [feed, severity, query]);

  const sevBadge = (s: SiemSeverity) => {
    if (s === 'CRITICAL') return 'badge-critical';
    if (s === 'HIGH') return 'badge-high';
    if (s === 'MEDIUM') return 'badge-medium';
    if (s === 'LOW') return 'badge-low';
    return 'badge';
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Database size={21} className="text-cyan" />
            Multi-Source SIEM &amp; Log Aggregation Console
          </h1>
          <p className="view-subtitle">
            Splunk / Sentinel / ELK + NXLog style live hunting across 5 distinct telemetry streams.
          </p>
        </div>
        <button
          id="btn-parse-custom-logs"
          className={`btn ${parseCustom ? 'btn-emerald' : 'btn-amber'}`}
          onClick={() => setParseCustom((v) => !v)}
        >
          <Sparkles size={14} />
          {parseCustom ? 'Python ETL Active: Structured JSON' : 'Parse Custom Logs (Python ETL)'}
        </button>
      </div>

      <div className="tab-strip" role="tablist">
        {FEED_KEYS.map((key) => {
          const count = key === 'all' ? SIEM_LOGS.length : SIEM_LOGS.filter((l) => l.feed === key).length;
          return (
            <button
              key={key}
              className={`tab-btn ${feed === key ? 'active' : ''}`}
              onClick={() => setFeed(key)}
            >
              <span>{key === 'all' ? 'All Feeds' : SIEM_FEED_META[key].short}</span>
              <span className="badge" style={{ fontSize: 10 }}>{count}</span>
            </button>
          );
        })}
      </div>

      <div className="card" style={{ padding: 12 }}>
        <div className="toolbar">
          <div style={{ position: 'relative', flex: '1 1 240px' }}>
            <Search
              size={14}
              style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }}
            />
            <input
              id="siem-search-input"
              className="input mono"
              style={{ paddingLeft: 32 }}
              placeholder="Search keyword, PID, IP, hash, b64, registry... (e.g. 4812, 4443, Run)"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          <select
            id="siem-severity-select"
            className="select"
            style={{ width: 'auto', minWidth: 140 }}
            value={severity}
            onChange={(e) => setSeverity(e.target.value as SiemSeverity | 'ALL')}
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s === 'ALL' ? 'All Severities' : s}</option>
            ))}
          </select>

          <button className="btn btn-sm" onClick={() => { setQuery('4812'); setFeed('all'); }}>
            Pivot: PID 4812
          </button>
          <button className="btn btn-sm" onClick={() => { setQuery(''); setFeed('custom'); setParseCustom(true); }}>
            Inspect Raw App
          </button>
          <span className="mono text-muted" style={{ fontSize: 11.5, marginLeft: 'auto' }}>
            {filtered.length} / {SIEM_LOGS.length} events
          </span>
        </div>
      </div>

      {feed === 'cloud' && (
        <div className="alert-banner info">
          <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>
            <strong>Simulated Cloud (*aaS) API Pull Latency:</strong> Notice <span className="mono">event_time</span> vs.{' '}
            <span className="mono">ingest_time</span> (~14-minute delay). OAuth token replay and SharePoint bulk downloads
            arrived well after the endpoint beacon started.
          </span>
        </div>
      )}

      <div className="table-wrap" style={{ maxHeight: 560 }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>ID / Time (UTC)</th>
              <th>Feed</th>
              <th>Severity</th>
              <th>Host &amp; Source</th>
              <th>{parseCustom ? 'Summary & Parsed JSON / Telemetry' : 'Summary & Raw Log Line'}</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((log) => {
              const meta = SIEM_FEED_META[log.feed];
              const isCustomParsed = parseCustom && log.feed === 'custom';
              const parsed = isCustomParsed ? parseCustomLogLine(log.raw) : null;
              return (
                <tr
                  key={log.id}
                  className={
                    log.severity === 'CRITICAL'
                      ? 'row-alert'
                      : log.severity === 'HIGH'
                        ? 'row-warn'
                        : ''
                  }
                >
                  <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 11 }}>
                    <div style={{ color: 'var(--text-primary)', fontWeight: 700 }}>{log.id}</div>
                    <div className="text-muted">{log.ts.replace('2026-12-26T', '')}</div>
                  </td>
                  <td>
                    <span className="badge" style={{ color: meta.color, borderColor: meta.color + '55' }}>
                      {meta.short}
                    </span>
                  </td>
                  <td>
                    <span className={`badge ${sevBadge(log.severity)}`}>{log.severity}</span>
                  </td>
                  <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                    <div style={{ color: 'var(--text-primary)' }}>{log.host}</div>
                    <div className="text-muted">{log.source}</div>
                  </td>
                  <td style={{ minWidth: 200 }}>
                    <div className="flex-between" style={{ marginBottom: 4, gap: 6 }}>
                      <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                        {log.summary}
                      </span>
                      {log.chefPayload && (
                        <button
                          className="btn btn-sm btn-amber"
                          style={{ padding: '2px 8px', fontSize: 11 }}
                          onClick={() => onSendToChef(log.chefPayload!, log.chefHint)}
                        >
                          Decode <ArrowUpRight size={11} />
                        </button>
                      )}
                    </div>
                    {isCustomParsed && parsed ? (
                      <pre
                        className="code-block"
                        style={{
                          padding: '7px 9px',
                          fontSize: 10.5,
                          color: 'var(--emerald)',
                          borderColor: 'var(--emerald-border)',
                          background: 'rgba(0,230,118,0.04)',
                        }}
                      >
                        {JSON.stringify(parsed, null, 2)}
                      </pre>
                    ) : (
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          color: log.feed === 'custom' ? 'var(--amber)' : 'var(--text-secondary)',
                          wordBreak: 'break-all',
                          background: 'var(--v2-inset, #05080c)',
                          padding: '5px 7px',
                          borderRadius: 6,
                          border: '1px solid var(--border-subtle)',
                        }}
                      >
                        {log.raw}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', padding: 28, color: 'var(--text-muted)' }}>
                  No telemetry events match your current filters. Try clearing the search box.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
