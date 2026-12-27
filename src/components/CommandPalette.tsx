import { useEffect, useMemo, useRef, useState } from 'react';
import { Search, ArrowRight, Terminal, ShieldAlert, Wrench, Sparkles, X } from 'lucide-react';
import type { ViewId } from './SidebarNav';
import { TOOL_ARSENAL } from '../data/toolArsenal';

export interface PaletteItem {
  id: string;
  group: 'Views' | 'Quick Actions' | 'Incident IOCs' | 'Security Tools';
  label: string;
  hint: string;
  action: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: ViewId) => void;
  onOpenMission: () => void;
  onSendToChef: (payload: string, hint?: string) => void;
}

const VIEW_ENTRIES: Array<{ id: ViewId; label: string; hint: string }> = [
  { id: 'overview', label: 'Command Overview', hint: 'KPIs, posture score, gap table' },
  { id: 'brain', label: 'Live Brain & Replay', hint: 'Time-travel scrubber, Blind-Spot Simulator, custom file IOC ingest' },
  { id: 'killchain', label: 'Red vs. Blue Kill-Chain', hint: 'Split-view attack path vs blind spots' },
  { id: 'siem', label: 'SIEM Log Console', hint: '27 events, 5 feeds, Python ETL JSON' },
  { id: 'dfir', label: 'DFIR & Malware Lab', hint: 'CyberChef, Wireshark, FTK, VT, ANY.RUN, Ghidra' },
  { id: 'hunt', label: 'Threat Hunt & FIM', hint: 'Bulk logs, Email forensics, FIM diff, Defang' },
  { id: 'deception', label: 'Deception & Canaries', hint: 'Auto-correlator, tripwires, blast radius' },
  { id: 'warroom', label: 'Crisis War-Room & Compliance', hint: 'IR runbook, NIST/CIS/SOC2, CERT-In readiness' },
  { id: 'ai', label: 'Sentinel AI Engine', hint: 'Gemini 3.5 defensive copilot + playbooks' },
  { id: 'purple', label: 'Purple-Team & 2026 Breaches', hint: 'MITRE coverage, AI guardrails, live posture' },
  { id: 'pentest', label: 'Pentest & Reports', hint: 'PTES/OWASP checklist, scope, report export' },
  { id: 'osint', label: 'OSINT & Breach Hub', hint: '14 OSINT platforms + HIBP metadata CLI' },
  { id: 'asm', label: 'ASM & Supply-Chain', hint: 'Typosquats, KEV/EPSS, OSV.dev CLI' },
  { id: 'triage', label: 'Universal Drop-Box', hint: 'Offline static file/URL/secret/malware triage' },
  { id: 'utils', label: 'Crypto / JWT / Rules', hint: 'JWT, HTTP headers, Solidity, CIDR, CVSS, Sigma/YARA' },
  { id: 'graph', label: 'Exposure Graph', hint: 'Interactive SVG kill-chain choke points' },
  { id: 'deck', label: 'Nmap / Burp / Kali Deck', hint: 'Terminal sim, Nmap tables, Burp Repeater' },
  { id: 'arsenal', label: 'Python & Tool Matrix', hint: 'Copyable ETL script + 24-tool reference' },
];

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onOpenMission,
  onSendToChef,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const items = useMemo<PaletteItem[]>(() => {
    const views: PaletteItem[] = VIEW_ENTRIES.map((v) => ({
      id: `v-${v.id}`,
      group: 'Views',
      label: v.label,
      hint: v.hint,
      action: () => onNavigate(v.id),
    }));
    const quick: PaletteItem[] = [
      { id: 'q-mission', group: 'Quick Actions', label: 'Open Hunt the Incursion Tracker', hint: 'Verify 3 IOCs & close INC-2026-0419', action: onOpenMission },
      { id: 'q-b64', group: 'Quick Actions', label: 'Decode App Log Base64 in CyberChef', hint: 'Loads APP-302 C2 string', action: () => onSendToChef('c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl', 'Base64 C2 Domain') },
      { id: 'q-xor', group: 'Quick Actions', label: 'Decode Ghidra XOR 0x5A Array', hint: 'Loads encrypted C2 host bytes', action: () => onSendToChef('29 23 34 39 77 3F 3E 3D 3F 74 39 35 38 3B 36 2E 77 28 3F 36 3B 23 74 3F 22 3B 37 2A 36 3F', 'XOR Key 0x5A / Brute-Force') },
    ];
    const iocs: PaletteItem[] = [
      { id: 'i-c2', group: 'Incident IOCs', label: 'sync-edge.cobalt-relay.example', hint: 'Decoded C2 domain (TCP/4443)', action: () => onNavigate('dfir') },
      { id: 'i-ip', group: 'Incident IOCs', label: '198.51.100.42:4443', hint: 'TEST-NET-2 simulated C2 relay', action: () => onNavigate('siem') },
      { id: 'i-pid', group: 'Incident IOCs', label: 'svch0st_upd.exe (PID 4812)', hint: 'Masqueraded Quasar/DarkLedger RAT', action: () => onNavigate('deception') },
      { id: 'i-reg', group: 'Incident IOCs', label: 'WinTelemetrySync (HKCU Run)', hint: 'Primary persistence artifact', action: () => onNavigate('siem') },
    ];
    const tools: PaletteItem[] = TOOL_ARSENAL.slice(0, 18).map((t) => ({
      id: `t-${t.name}`,
      group: 'Security Tools',
      label: t.name,
      hint: `${t.category} · ${t.team}`,
      action: () => onNavigate('arsenal'),
    }));
    return [...quick, ...views, ...iocs, ...tools];
  }, [onNavigate, onOpenMission, onSendToChef]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 18);
    return items
      .filter((it) => it.label.toLowerCase().includes(q) || it.hint.toLowerCase().includes(q) || it.group.toLowerCase().includes(q))
      .slice(0, 20);
  }, [items, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setCursor(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    setCursor(0);
  }, [query]);

  if (!open) return null;

  const exec = (item: PaletteItem | undefined) => {
    if (!item) return;
    item.action();
    onClose();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global Command Palette"
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(0, 0, 0, 0.78)',
        backdropFilter: 'blur(6px)',
        zIndex: 100,
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        padding: '10vh 14px 16px',
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 'min(640px, 100%)',
          background: '#080c12',
          border: '1px solid var(--cyan-border)',
          borderRadius: 14,
          overflow: 'hidden',
          boxShadow: '0 24px 80px rgba(0, 0, 0, 0.9)',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '12px 14px',
            borderBottom: '1px solid var(--border-subtle)',
            background: '#05080d',
          }}
        >
          <Search size={16} className="text-cyan" />
          <input
            ref={inputRef}
            id="cmd-palette-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setCursor((c) => Math.min(filtered.length - 1, c + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setCursor((c) => Math.max(0, c - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                exec(filtered[cursor]);
              }
            }}
            placeholder="Jump to module, tool, IOC, or action... (↑↓ Enter Esc)"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--text-primary)',
              fontSize: 13.5,
            }}
          />
          <button className="btn btn-icon btn-sm" onClick={onClose} aria-label="Close palette">
            <X size={14} />
          </button>
        </div>

        <div style={{ maxHeight: 380, overflowY: 'auto', padding: 6 }}>
          {filtered.map((item, idx) => {
            const active = idx === cursor;
            const Icon =
              item.group === 'Incident IOCs'
                ? ShieldAlert
                : item.group === 'Quick Actions'
                  ? Sparkles
                  : item.group === 'Security Tools'
                    ? Wrench
                    : Terminal;
            return (
              <button
                key={item.id}
                onMouseEnter={() => setCursor(idx)}
                onClick={() => exec(item)}
                style={{
                  width: '100%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  padding: '9px 10px',
                  borderRadius: 8,
                  border: active ? '1px solid var(--cyan-border)' : '1px solid transparent',
                  background: active ? 'var(--cyan-dim)' : 'transparent',
                  color: active ? 'var(--cyan)' : 'var(--text-primary)',
                  textAlign: 'left',
                }}
              >
                <div className="flex-row" style={{ gap: 10, minWidth: 0, flexWrap: 'nowrap' }}>
                  <Icon size={15} style={{ flexShrink: 0 }} />
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600 }} className="truncate">{item.label}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }} className="truncate">{item.hint}</div>
                  </div>
                </div>
                <div className="flex-row" style={{ gap: 6, flexShrink: 0 }}>
                  <span className="badge" style={{ fontSize: 9.5 }}>{item.group}</span>
                  {active && <ArrowRight size={13} />}
                </div>
              </button>
            );
          })}
          {filtered.length === 0 && (
            <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)', fontSize: 12.5 }}>
              No matching views, tools, or IOCs for &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
