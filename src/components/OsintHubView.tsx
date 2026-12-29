import { useMemo, useState } from 'react';
import { Globe, ExternalLink, Copy, Check, Search, ShieldCheck } from 'lucide-react';

interface OsintTool {
  name: string;
  category: 'Domain & CT' | 'Network & Exposure' | 'Threat Intel & Malware' | 'Breach Metadata (Legal)' | 'Vuln & CVE';
  summary: string;
  urlBuilder: (target: string) => string;
  apiNote: string;
}

const MAJOR_OSINT_TOOLS: OsintTool[] = [
  { name: 'crt.sh (Certificate Transparency)', category: 'Domain & CT', summary: 'Passive subdomain discovery from public TLS Certificate Transparency logs.', urlBuilder: (t) => `https://crt.sh/?q=%25.${encodeURIComponent(t)}`, apiNote: 'Public JSON API (can be slow/rate-limited; try Censys/CertSpotter if timeout)' },
  { name: 'ICANN RDAP Lookup', category: 'Domain & CT', summary: 'Official modern WHOIS replacement returning registrar, dates & DNSSEC status.', urlBuilder: (t) => `https://lookup.icann.org/en/lookup?name=${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · RFC 7480–7484' },
  { name: 'DNSDumpster', category: 'Domain & CT', summary: 'Historical DNS, MX, TXT (SPF/DMARC), and subdomain mapping.', urlBuilder: (t) => `https://dnsdumpster.com/?q=${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Passive DNS' },
  { name: 'Wayback Machine (CDX)', category: 'Domain & CT', summary: 'Historical URLs, retired endpoints, and old public web snapshots.', urlBuilder: (t) => `https://web.archive.org/web/*/${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Public archive' },
  { name: 'Shodan', category: 'Network & Exposure', summary: 'Internet-wide exposed port, banner, TLS cert, and IoT search engine.', urlBuilder: (t) => `https://www.shodan.io/search?query=${encodeURIComponent(t)}`, apiNote: 'Browser WAF protected (HEAD 403) · BYO API key' },
  { name: 'Censys Search', category: 'Network & Exposure', summary: 'Host & certificate intelligence mapping shadow services and alt-HTTPS ports.', urlBuilder: (t) => `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(t)}`, apiNote: 'Browser WAF protected (HEAD 403) · Free account' },
  { name: 'Hurricane Electric BGP', category: 'Network & Exposure', summary: 'ASN ownership, IP prefixes, peering, and hosting provider attribution.', urlBuilder: (t) => `https://bgp.he.net/search?search%5Bsearch%5D=${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Public BGP intel' },
  { name: 'URLScan.io', category: 'Threat Intel & Malware', summary: 'Safe cloud rendering of suspicious URLs: redirects, DOM, requests & screenshots.', urlBuilder: (t) => `https://urlscan.io/search/#${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Avoid internal URLs' },
  { name: 'VirusTotal', category: 'Threat Intel & Malware', summary: 'Multi-engine reputation for hashes, IPs, URLs, and domains.', urlBuilder: (t) => `https://www.virustotal.com/gui/search/${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Query hashes first' },
  { name: 'AbuseIPDB', category: 'Threat Intel & Malware', summary: 'Crowdsourced IP abuse confidence, brute-force & scanner reports.', urlBuilder: (t) => `https://www.abuseipdb.com/check/${encodeURIComponent(t)}`, apiNote: 'Browser WAF protected (HEAD 403) · Free API tier' },
  { name: 'ThreatFox (Abuse.ch)', category: 'Threat Intel & Malware', summary: 'Abuse.ch open threat-intel feeds for malware hashes, C2s & YARA IOCs.', urlBuilder: (t) => `https://threatfox.abuse.ch/browse.php?search=ioc%3A${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Community feed' },
  { name: 'Have I Been Pwned (HIBP)', category: 'Breach Metadata (Legal)', summary: 'Official breach-NOTIFICATION metadata check (breach name/date/classes — NEVER stolen passwords/dumps).', urlBuilder: (t) => `https://haveibeenpwned.com/account/${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · backend/osint_passive.py' },
  { name: 'CISA KEV Catalog', category: 'Vuln & CVE', summary: 'Authoritative list of Known Exploited Vulnerabilities actively targeted in the wild.', urlBuilder: () => 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', apiNote: 'Browser WAF protected (HEAD 403) · Public JSON feed' },
  { name: 'NVD CVE Database', category: 'Vuln & CVE', summary: 'Official NIST CVE & CVSS vulnerability lookup.', urlBuilder: (t) => `https://nvd.nist.gov/vuln/search/results?query=${encodeURIComponent(t)}`, apiNote: 'Verified HTTP 200 · Open REST API' },
  { name: 'OSV.dev', category: 'Vuln & CVE', summary: 'Open-source dependency & supply-chain vulnerability database.', urlBuilder: (t) => `https://osv.dev/list?q=${encodeURIComponent(t)}`, apiNote: 'Open REST API · npm/PyPI/Go/Rust' },
];

const CATS = ['All', 'Domain & CT', 'Network & Exposure', 'Threat Intel & Malware', 'Breach Metadata (Legal)', 'Vuln & CVE'] as const;

export function OsintHubView() {
  const [target, setTarget] = useState('example.com');
  const [cat, setCat] = useState<(typeof CATS)[number]>('All');
  const [search, setSearch] = useState('');
  const [copiedCli, setCopiedCli] = useState(false);

  const safeTarget = useMemo(
    () => target.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '') || 'example.com',
    [target]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return MAJOR_OSINT_TOOLS.filter((t) => {
      if (cat !== 'All' && t.category !== cat) return false;
      if (!q) return true;
      return t.name.toLowerCase().includes(q) || t.summary.toLowerCase().includes(q);
    });
  }, [cat, search]);

  const cliBlock = `# Run real passive OSINT (stdlib only — zero external scraping hacks!)
python3 backend/osint_passive.py dns ${safeTarget}
python3 backend/osint_passive.py ct ${safeTarget}
python3 backend/osint_passive.py rdap ${safeTarget}
# Optional breach-notification metadata check (requires your official HIBP_API_KEY)
export HIBP_API_KEY="your-official-hibp-key"
python3 backend/osint_passive.py hibp-meta security@${safeTarget}`;

  const copyCli = () => {
    navigator.clipboard?.writeText(cliBlock).catch(() => {});
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 1500);
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Globe size={21} className="text-sky" />
            Major OSINT &amp; Breach-Metadata Hub
          </h1>
          <p className="view-subtitle">
            14 major legitimate OSINT platforms + Python passive recon CLI (`dns`, `crt.sh`, `RDAP`, and official `HIBP` breach metadata).
          </p>
        </div>
      </div>

      <div className="alert-banner info">
        <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>
          <strong>Safe, Legal Intelligence Only:</strong> No dark-web marketplace scraping or stolen credential-dump downloading.
          Breach checks use official notification metadata APIs (e.g., <strong>Have I Been Pwned</strong>) telling you <em>if</em> an authorized account/domain was exposed and what data class to rotate.
        </span>
      </div>

      <div className="card col" style={{ gap: 10 }}>
        <div className="toolbar">
          <label className="mono text-muted" style={{ fontSize: 11.5 }}>TARGET:</label>
          <input
            className="input mono"
            style={{ maxWidth: 260 }}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="domain.example / IP / hash / email"
          />
          <div style={{ position: 'relative', flex: '1 1 200px' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input className="input" style={{ paddingLeft: 32 }} placeholder="Filter tools..." value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
        </div>
        <div className="tab-strip">
          {CATS.map((c) => (
            <button key={c} className={`tab-btn ${cat === c ? 'active' : ''}`} onClick={() => setCat(c)}>{c}</button>
          ))}
        </div>
      </div>

      <div className="grid-2">
        {filtered.map((t) => {
          const href = t.urlBuilder(safeTarget);
          return (
            <div key={t.name} className="card col" style={{ gap: 7 }}>
              <div className="flex-between">
                <strong style={{ fontSize: 13.5, color: 'var(--text-primary)' }}>{t.name}</strong>
                <span className="badge badge-cyan" style={{ fontSize: 10 }}>{t.category}</span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{t.summary}</div>
              <div className="flex-between">
                <span className="mono text-muted" style={{ fontSize: 11 }}>{t.apiNote}</span>
                <a className="btn btn-sm btn-cyan" href={href} target="_blank" rel="noopener noreferrer">
                  Launch <ExternalLink size={11} />
                </a>
              </div>
            </div>
          );
        })}
      </div>

      <div className="card col" style={{ gap: 8 }}>
        <div className="flex-between">
          <span className="card-title" style={{ margin: 0 }}>Real Passive OSINT CLI Commands (`backend/osint_passive.py`)</span>
          <button className="btn btn-sm btn-emerald" onClick={copyCli}>
            {copiedCli ? <Check size={12} /> : <Copy size={12} />} {copiedCli ? 'Copied' : 'Copy CLI'}
          </button>
        </div>
        <pre className="code-block" style={{ color: 'var(--emerald)' }}>{cliBlock}</pre>
      </div>
    </div>
  );
}
