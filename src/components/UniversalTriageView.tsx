import { useRef, useState } from 'react';
import { FileSearch, Upload, ShieldAlert, ShieldCheck, AlertTriangle, Sparkles } from 'lucide-react';
import { analyzeArtifact, TRIAGE_SAMPLES, type TriageReport } from '../utils/triageEngine';

export function UniversalTriageView() {
  const fileRef = useRef<HTMLInputElement>(null);
  const [pasteName, setPasteName] = useState('pasted-artifact.txt');
  const [pasteText, setPasteText] = useState(TRIAGE_SAMPLES[0].content);
  const [dragOver, setDragOver] = useState(false);
  const [report, setReport] = useState<TriageReport | null>(null);
  const [loading, setLoading] = useState(false);

  const runAnalysis = async (name: string, data: string | ArrayBuffer) => {
    setLoading(true);
    try {
      const res = await analyzeArtifact(name, data);
      setReport(res);
    } finally {
      setLoading(false);
    }
  };

  const handleFiles = async (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    await runAnalysis(file.name, buf);
  };

  const verdictColor =
    report?.verdict === 'MALICIOUS / CRITICAL'
      ? 'var(--crimson)'
      : report?.verdict === 'HIGH RISK'
        ? 'var(--coral)'
        : report?.verdict === 'SUSPICIOUS'
          ? 'var(--amber)'
          : 'var(--emerald)';

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <FileSearch size={21} className="text-emerald" />
            Universal Drop-Box — Static Triage &amp; Gap Analyzer
          </h1>
          <p className="view-subtitle">
            Drop ANY real file, URL, source snippet, config, or log line. Runs 100% locally in-browser (never executes files):
            SHA-256, entropy, magic bytes, malware/ransomware cues, secrets, OWASP bugs &amp; CIS/NIST gaps.
          </p>
        </div>
      </div>

      <div className="grid-2">
        <div
          className={`drop-zone ${dragOver ? 'drag-over' : ''}`}
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            handleFiles(e.dataTransfer.files);
          }}
          onClick={() => fileRef.current?.click()}
        >
          <input
            ref={fileRef}
            type="file"
            style={{ display: 'none' }}
            onChange={(e) => handleFiles(e.target.files)}
          />
          <Upload size={28} className="text-cyan" style={{ marginBottom: 8 }} />
          <div style={{ fontSize: 14, fontWeight: 700, marginBottom: 4 }}>
            Drop any file here or tap to browse
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Supports `.exe`, `.dll`, `.pdf`, `.apk`, `.py`, `.js`, `.env`, `.log`, `.eml`, `.json`, `.txt`, etc.
            <br />Static-only inspection — safe on laptop, tablet &amp; mobile.
          </div>
        </div>

        <div className="card col" style={{ gap: 8 }}>
          <div className="flex-between">
            <span className="card-title" style={{ margin: 0 }}>Or Paste Code / URL / Log / Config</span>
            <input
              className="input mono"
              style={{ width: 170, padding: '4px 8px', fontSize: 12 }}
              value={pasteName}
              onChange={(e) => setPasteName(e.target.value)}
            />
          </div>
          <textarea
            className="textarea"
            rows={4}
            value={pasteText}
            onChange={(e) => setPasteText(e.target.value)}
            placeholder="Paste suspicious script, URL, .env secrets, SQL query, or ransomware note..."
          />
          <div className="toolbar">
            <button
              id="btn-run-triage"
              className="btn btn-emerald btn-sm"
              disabled={loading}
              onClick={() => runAnalysis(pasteName, pasteText)}
            >
              <Sparkles size={13} /> {loading ? 'Analyzing...' : 'Run Full Static Triage'}
            </button>
            {TRIAGE_SAMPLES.map((s) => (
              <button
                key={s.id}
                className="btn btn-sm"
                onClick={() => {
                  setPasteName(s.filename);
                  setPasteText(s.content);
                  runAnalysis(s.filename, s.content);
                }}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {report && (
        <div className="col" style={{ gap: 14 }}>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label"><span>Risk Verdict</span></div>
              <div className="kpi-value" style={{ color: verdictColor, fontSize: 20 }}>{report.riskScore} / 100</div>
              <div className="kpi-meta" style={{ color: verdictColor, fontWeight: 700 }}>{report.verdict}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><span>Shannon Entropy</span></div>
              <div className="kpi-value text-cyan">{report.entropy}</div>
              <div className="kpi-meta">{report.entropy >= 7.1 ? 'Likely packed/encrypted' : 'Normal distribution'}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><span>Detected Type</span></div>
              <div style={{ fontSize: 13.5, fontWeight: 700, color: 'var(--text-primary)' }}>{report.artifactType}</div>
              <div className="kpi-meta" style={{ color: report.magicSummary.includes('MISMATCH') ? '#ff6b8b' : 'var(--emerald)' }}>
                {report.magicSummary} · {report.sizeBytes.toLocaleString()} B
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label"><span>Findings &amp; Gaps</span></div>
              <div className="kpi-value text-amber">{report.findings.length}</div>
              <div className="kpi-meta">{report.missingControls.length} control gap(s) mapped</div>
            </div>
          </div>

          <div className="card">
            <div className="flex-between" style={{ marginBottom: 8 }}>
              <span className="card-title" style={{ margin: 0 }}>SHA-256 Digest &amp; Artifact Metadata</span>
              <span className="badge badge-cyan">{report.targetName}</span>
            </div>
            <div className="code-block" style={{ fontSize: 12, color: 'var(--cyan)' }}>{report.sha256}</div>
          </div>

          <div className="grid-2">
            <div className="card col">
              <h2 className="card-title" style={{ margin: 0 }}>
                {report.findings.length > 0 ? <ShieldAlert size={16} className="text-crimson" /> : <ShieldCheck size={16} className="text-emerald" />}
                Detected Risks ({report.findings.length})
              </h2>
              {report.findings.length === 0 ? (
                <div className="alert-banner success">No static malware, secret, ransomware, or OWASP patterns triggered.</div>
              ) : (
                report.findings.map((f) => (
                  <div
                    key={f.id}
                    style={{
                      padding: 10,
                      borderRadius: 8,
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--v2-inset)',
                    }}
                  >
                    <div className="flex-between" style={{ marginBottom: 4 }}>
                      <span className={`badge ${f.severity === 'CRITICAL' ? 'badge-critical' : f.severity === 'HIGH' ? 'badge-high' : 'badge-medium'}`}>
                        {f.severity} · {f.confidence}
                      </span>
                      <span className="mono text-muted" style={{ fontSize: 12 }}>{f.control}</span>
                    </div>
                    <div style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>{f.title}</div>
                    <div className="mono" style={{ fontSize: 12, color: 'var(--amber)', margin: '4px 0', wordBreak: 'break-all' }}>
                      Evidence: {f.evidence}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--emerald)' }}>Fix: {f.remediation}</div>
                  </div>
                ))
              )}
            </div>

            <div className="col" style={{ gap: 14 }}>
              <div className="card col">
                <h2 className="card-title" style={{ margin: 0 }}>
                  <AlertTriangle size={16} className="text-amber" />
                  Missing Security Controls (Gap Analysis)
                </h2>
                {report.missingControls.map((g, i) => (
                  <div key={i} style={{ padding: 10, borderRadius: 8, border: '1px solid var(--border-subtle)', background: 'var(--v2-inset)' }}>
                    <div className="flex-between">
                      <strong style={{ fontSize: 12.5 }}>{g.control}</strong>
                      <span className={`badge ${g.priority === 'P1' ? 'badge-critical' : g.priority === 'P2' ? 'badge-medium' : 'badge-ok'}`}>{g.priority}</span>
                    </div>
                    <div className="mono text-muted" style={{ fontSize: 12, margin: '2px 0 4px' }}>{g.framework}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{g.fix}</div>
                  </div>
                ))}
              </div>

              <div className="card col">
                <h2 className="card-title" style={{ margin: 0 }}>Extracted IOCs &amp; Top ASCII Strings</h2>
                <div className="flex-row" style={{ gap: 5 }}>
                  {report.iocs.domains.map((d) => <span key={d} className="badge badge-critical">{d}</span>)}
                  {report.iocs.ips.map((i) => <span key={i} className="badge badge-high">{i}</span>)}
                  {report.iocs.registry.map((r) => <span key={r} className="badge badge-cyan">{r}</span>)}
                </div>
                <pre className="code-block" style={{ maxHeight: 150, fontSize: 12 }}>{report.topStrings.join('\n') || '(none)'}</pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
