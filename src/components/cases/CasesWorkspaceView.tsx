import { useRef, useState } from 'react';
import {
  Briefcase,
  Plus,
  Download,
  Upload,
  Printer,
  Copy,
  Check,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  buildCaseReportMarkdown,
  exportAttackNavigatorLayer,
  exportBlocklist,
  exportIocCsv,
  exportStixBundle,
  validateImportedCases,
  type CaseRecord,
} from '../../utils/caseWorkspace';
import { Badge, Button, Input, Notice, Panel, SegmentedControl, Textarea } from '../ui';
import { SafeMarkdown } from '../ui/SafeMarkdown';

interface CasesWorkspaceViewProps {
  cases: CaseRecord[];
  activeCaseId: string;
  onSelectCase: (id: string) => void;
  onCreateCase: (title: string) => void;
  onUpdateNotes: (id: string, notes: string) => void;
  onRemoveEvidence: (caseId: string, evId: string) => void;
  onImportCases: (incoming: CaseRecord[]) => void;
}

type CaseTab = 'evidence' | 'custody' | 'report' | 'exports';

function downloadText(filename: string, text: string, mime = 'text/plain') {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function CasesWorkspaceView({
  cases,
  activeCaseId,
  onSelectCase,
  onCreateCase,
  onUpdateNotes,
  onRemoveEvidence,
  onImportCases,
}: CasesWorkspaceViewProps) {
  const [tab, setTab] = useState<CaseTab>('evidence');
  const [newTitle, setNewTitle] = useState('');
  const [reportMode, setReportMode] = useState<'executive' | 'technical'>('executive');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [importMsg, setImportMsg] = useState<{ ok: boolean; msg: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const active = cases.find((c) => c.id === activeCaseId) ?? cases[0];
  if (!active) return null;

  const reportMd = buildCaseReportMarkdown(active, reportMode);
  const stixJson = exportStixBundle(active);
  const csvText = exportIocCsv(active);
  const blocklistText = exportBlocklist(active);
  const navJson = exportAttackNavigatorLayer(active);

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  };

  const handleImportFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const txt = await file.text();
      const loaded = validateImportedCases(txt);
      onImportCases(loaded);
      setImportMsg({ ok: true, msg: `Imported ${loaded.length} case(s).` });
    } catch (e) {
      setImportMsg({ ok: false, msg: e instanceof Error ? e.message : 'Invalid JSON file.' });
    }
  };

  return (
    <div className="br-page">
      <header className="br-head">
        <div>
          <div className="br-head-meta">
            <Badge tone="defender"><Briefcase size={12} aria-hidden="true" /> Case Workspace</Badge>
            <Badge tone="neutral">SHA-256 Chain of Custody</Badge>
            <Badge tone="neutral">Local Storage</Badge>
          </div>
          <h1 className="v2-h1 v2-vt-active-title">Cases, Reports &amp; IOC Exports</h1>
          <p className="v2-prose" style={{ margin: '6px 0 0', fontSize: 'var(--v2-text-sm)' }}>
            Manage multiple incidents, pin evidence from any view, generate Executive/Technical reports, and export STIX 2.1, CSV, Blocklists, or ATT&amp;CK Navigator layers.
          </p>
        </div>

        <div className="br-btn-group">
          <Button onClick={() => downloadText(`blueteam-cases-${active.id}.json`, JSON.stringify(cases, null, 2), 'application/json')}>
            <Download size={14} aria-hidden="true" />
            <span>Export JSON</span>
          </Button>
          <Button onClick={() => fileRef.current?.click()}>
            <Upload size={14} aria-hidden="true" />
            <span>Import JSON</span>
          </Button>
          <input ref={fileRef} type="file" accept=".json" style={{ display: 'none' }} onChange={(e) => handleImportFile(e.target.files?.[0])} />
        </div>
      </header>

      {importMsg && (
        <Notice tone={importMsg.ok ? 'ok' : 'attacker'} title={importMsg.ok ? 'Import complete' : 'Import failed'}>
          {importMsg.msg}
        </Notice>
      )}

      {/* Case Switcher & Create */}
      <Panel>
        <div className="ui-panel-head" style={{ marginBottom: 10 }}>
          <h2 className="v2-h3">Active cases ({cases.length})</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!newTitle.trim()) return;
              onCreateCase(newTitle.trim());
              setNewTitle('');
            }}
            style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}
          >
            <Input
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="New case title..."
              style={{ width: 220 }}
              aria-label="New case title"
            />
            <Button type="submit" variant="primary">
              <Plus size={14} aria-hidden="true" />
              <span>Create</span>
            </Button>
          </form>
        </div>

        <div className="br-btn-group">
          {cases.map((c) => (
            <Button
              key={c.id}
              variant={c.id === active.id ? 'defender' : 'default'}
              onClick={() => onSelectCase(c.id)}
            >
              <span className="v2-mono" style={{ fontSize: 12 }}>{c.id}</span>
              <span>· {c.evidence.length} IOC(s)</span>
            </Button>
          ))}
        </div>
      </Panel>

      <SegmentedControl<CaseTab>
        label="Case workspace tabs"
        value={tab}
        onChange={setTab}
        options={[
          { value: 'evidence', label: `Evidence & Notes (${active.evidence.length})` },
          { value: 'custody', label: `Chain of Custody (${active.custody.length})` },
          { value: 'report', label: 'Report Builder' },
          { value: 'exports', label: 'STIX / CSV / Navigator' },
        ]}
      />

      {tab === 'evidence' && (
        <div className="br-split">
          <Panel>
            <h2 className="v2-h3" style={{ marginBottom: 10 }}>Pinned evidence</h2>
            <div className="br-list">
              {active.evidence.length === 0 && (
                <div className="v2-label">No evidence pinned yet. Use &ldquo;Pin to case&rdquo; in the Inspector or Forensic Tools.</div>
              )}
              {active.evidence.map((ev) => (
                <div key={ev.id} className="ui-panel-subtle" style={{ display: 'flex', justifyContent: 'space-between', gap: 10, alignItems: 'flex-start' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 4 }}>
                      <Badge tone="neutral">{ev.id}</Badge>
                      <Badge tone="defender">{ev.kind}</Badge>
                      {ev.mitre && <Badge tone="warn">{ev.mitre}</Badge>}
                    </div>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>{ev.label}</div>
                    <code className="ui-evidence" style={{ marginTop: 4 }}>{ev.value}</code>
                    <div className="v2-label" style={{ marginTop: 4 }}>SHA-256: <span className="v2-mono">{ev.sha256.slice(0, 16)}…</span></div>
                  </div>
                  <Button iconOnly variant="ghost" aria-label={`Remove ${ev.id}`} onClick={() => onRemoveEvidence(active.id, ev.id)}>
                    <Trash2 size={14} aria-hidden="true" />
                  </Button>
                </div>
              ))}
            </div>
          </Panel>

          <Panel>
            <h2 className="v2-h3" style={{ marginBottom: 6 }}>Case notes ({active.id})</h2>
            <p className="v2-label" style={{ margin: '0 0 8px' }}>Saved locally and included in Executive &amp; Technical reports.</p>
            <Textarea
              rows={9}
              value={active.notes}
              onChange={(e) => onUpdateNotes(active.id, e.target.value)}
              aria-label="Case notes"
            />
          </Panel>
        </div>
      )}

      {tab === 'custody' && (
        <Panel>
          <div className="ui-panel-head" style={{ marginBottom: 10 }}>
            <h2 className="v2-h3">SHA-256 linked chain of custody</h2>
            <Badge tone="ok"><ShieldCheck size={12} aria-hidden="true" /> Tamper-evident hash chain</Badge>
          </div>
          <div className="br-stream">
            {[...active.custody].reverse().map((entry) => (
              <div key={entry.id} className="br-stream-row" style={{ cursor: 'default' }}>
                <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>{entry.id}</span>
                <span className="v2-mono" style={{ fontSize: 12 }}>{entry.ts.slice(11, 19)}Z</span>
                <Badge tone="defender">{entry.action}</Badge>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 13 }}>{entry.detail}</div>
                  <div className="v2-label v2-mono">hash: {entry.entryHash.slice(0, 20)}… ← prev: {entry.prevHash.slice(0, 12)}</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {tab === 'report' && (
        <Panel>
          <div className="ui-panel-head" style={{ marginBottom: 12 }}>
            <SegmentedControl<'executive' | 'technical'>
              label="Report audience"
              value={reportMode}
              onChange={setReportMode}
              options={[
                { value: 'executive', label: 'Executive Brief' },
                { value: 'technical', label: 'Technical DFIR' },
              ]}
            />
            <div className="br-btn-group">
              <Button onClick={() => copyText('report', reportMd)}>
                {copiedKey === 'report' ? <Check size={14} /> : <Copy size={14} />}
                <span>{copiedKey === 'report' ? 'Copied' : 'Copy Markdown'}</span>
              </Button>
              <Button onClick={() => downloadText(`${active.id}-${reportMode}.md`, reportMd, 'text/markdown')}>
                <Download size={14} />
                <span>.md</span>
              </Button>
              <Button variant="primary" onClick={() => window.print()}>
                <Printer size={14} />
                <span>Print / PDF</span>
              </Button>
            </div>
          </div>
          <div className="ui-panel-subtle">
            <SafeMarkdown text={reportMd} />
          </div>
        </Panel>
      )}

      {tab === 'exports' && (
        <div className="br-list">
          {[
            { key: 'stix', title: 'STIX 2.1 Bundle (JSON)', file: `${active.id}.stix.json`, text: stixJson },
            { key: 'nav', title: 'ATT&CK Navigator Layer v4.5 (JSON)', file: `${active.id}.navigator.json`, text: navJson },
            { key: 'csv', title: 'IOC Table (CSV)', file: `${active.id}.iocs.csv`, text: csvText },
            { key: 'bl', title: 'Firewall / DNS Blocklist (TXT)', file: `${active.id}.blocklist.txt`, text: blocklistText },
          ].map((ex) => (
            <Panel key={ex.key}>
              <div className="ui-panel-head" style={{ marginBottom: 8 }}>
                <h2 className="v2-h3">{ex.title}</h2>
                <div className="br-btn-group">
                  <Button onClick={() => copyText(ex.key, ex.text)}>
                    {copiedKey === ex.key ? <Check size={14} /> : <Copy size={14} />}
                    <span>{copiedKey === ex.key ? 'Copied' : 'Copy'}</span>
                  </Button>
                  <Button onClick={() => downloadText(ex.file, ex.text)}>
                    <Download size={14} />
                    <span>Download</span>
                  </Button>
                </div>
              </div>
              <pre className="v2-raw-box" style={{ maxHeight: 190, overflowY: 'auto' }}>{ex.text}</pre>
            </Panel>
          ))}
        </div>
      )}
    </div>
  );
}
