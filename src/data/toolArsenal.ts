export interface SecurityTool {
  name: string;
  category:
    | 'Enterprise Stack'
    | 'Log Pipelines'
    | 'DFIR & Malware Analysis'
    | 'Legacy RATs'
    | 'Kali & Pentest / Recon';
  team: 'Blue' | 'Red' | 'Both' | 'Threat';
  purpose: string;
  realRole: string;
  gapOrCaveat: string;
}

export const TOOL_ARSENAL: SecurityTool[] = [
  // ── Enterprise Stack ──
  {
    name: 'Microsoft Defender / CrowdStrike / SentinelOne',
    category: 'Enterprise Stack',
    team: 'Blue',
    purpose: 'EDR / XDR endpoint visibility, process trees & host isolation',
    realRole: 'Catches behavioral anomalies (e.g., svch0st_upd.exe reading lsass.exe) & enables live containment.',
    gapOrCaveat: 'Misses blind spots when scripts run in-memory, agents are outdated, or alerting thresholds are noisy.',
  },
  {
    name: 'Palo Alto / Fortinet / Suricata',
    category: 'Enterprise Stack',
    team: 'Blue',
    purpose: 'Next-Gen Firewalls (NGFW) & IDS/IPS perimeter inspection',
    realRole: 'Blocks known bad ports (like 6667) and detects Suricata/Snort protocol anomalies.',
    gapOrCaveat: 'Encrypted TLS traffic on 4443 or DNS tunneling slips through without TLS inspection & JA3 profiling.',
  },
  {
    name: 'Tenable Nessus / Qualys / OpenVAS',
    category: 'Enterprise Stack',
    team: 'Blue',
    purpose: 'Vulnerability management & patch posture scanning',
    realRole: 'Discovers missing OS patches, weak TLS ciphers, exposed services & CVEs before adversaries do.',
    gapOrCaveat: 'Point-in-time scans do not detect active intrusions, zero-days, or abused legitimate OAuth tokens.',
  },
  {
    name: 'Burp Suite Professional / OWASP ZAP',
    category: 'Enterprise Stack',
    team: 'Both',
    purpose: 'Web application intercepting proxy, Repeater & DAST scanner',
    realRole: 'Tests authorized web apps/APIs for OWASP Top 10 flaws (SQLi, XSS, Broken Auth, SSRF, CORS).',
    gapOrCaveat: 'Requires explicit written scope; business-logic flaws still require skilled human analysis.',
  },
  {
    name: 'Metasploit / Cobalt Strike (Authorized)',
    category: 'Enterprise Stack',
    team: 'Red',
    purpose: 'Authorized adversary emulation & penetration testing suites',
    realRole: 'Simulates real-world attack chains to validate Blue Team detections and purple-team readiness.',
    gapOrCaveat: 'Point-in-time exercises must stay strictly inside contracted scope and rules of engagement.',
  },

  // ── Log Pipelines ──
  {
    name: 'Splunk Enterprise / Cloud',
    category: 'Log Pipelines',
    team: 'Blue',
    purpose: 'High-scale SIEM, SPL hunting & real-time correlation engine',
    realRole: 'Unifies firewall, EDR, DNS, and custom app logs into fast search, alerts & SOAR playbooks.',
    gapOrCaveat: 'Ingestion cost spikes if noisy logs are unparsed; custom messy formats need props/transforms.',
  },
  {
    name: 'Microsoft Sentinel',
    category: 'Log Pipelines',
    team: 'Blue',
    purpose: 'Cloud-native SIEM/SOAR using KQL (Kusto Query Language)',
    realRole: 'Ideal for M365, Entra ID, Azure, and multi-cloud OAuth/audit event correlation.',
    gapOrCaveat: 'Cloud API connectors can introduce polling latency (simulated 14-min blind spot in this lab).',
  },
  {
    name: 'ELK Stack (Elasticsearch, Logstash, Kibana)',
    category: 'Log Pipelines',
    team: 'Blue',
    purpose: 'Open-source log aggregation, parsing & dashboard visualization',
    realRole: 'Cost-effective SOC stack for custom JSON ETL pipelines, threat hunting & anomaly charts.',
    gapOrCaveat: 'Requires careful index lifecycle management, tuning & RBAC hardening.',
  },
  {
    name: 'NXLog / Sysmon / Fluent Bit',
    category: 'Log Pipelines',
    team: 'Blue',
    purpose: 'Lightweight log shippers & Windows kernel telemetry collectors',
    realRole: 'Streams EventIDs (Sysmon 1/3/10/13/23) and custom app text files reliably to SIEM.',
    gapOrCaveat: 'Misconfigured filters can accidentally drop critical persistence or PowerShell events.',
  },

  // ── DFIR & Malware Analysis ──
  {
    name: 'Wireshark / tshark',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Deep packet inspection (PCAP), protocol dissection & Hex/ASCII dump',
    realRole: 'Exposes C2 handshakes, beacon intervals, JA3 fingerprints, DNS lookups & lateral SMB probes.',
    gapOrCaveat: 'Full packet capture requires substantial storage and cannot decrypt TLS without keys/SSLKEYLOGFILE.',
  },
  {
    name: 'CyberChef',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Client-side Swiss Army Knife for decoding & de-obfuscation',
    realRole: 'Chained Base64, Hex, XOR brute-force, UTF-16LE PowerShell & regex IOC extraction safely offline.',
    gapOrCaveat: 'Best for payload triage; complex custom packers still need disassembly.',
  },
  {
    name: 'Ghidra / IDA Free',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Binary reverse engineering & decompilation to pseudo-C',
    realRole: 'Reveals hidden XOR keys, C2 endpoints, mutex names & kill-switch routines inside malware.',
    gapOrCaveat: 'Steeper learning curve; heavily obfuscated .NET/VM-protected binaries add analysis time.',
  },
  {
    name: 'FTK Imager / Autopsy / EnCase',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Disk imaging, MFT timeline analysis & deleted file carving',
    realRole: 'Recovers deleted droppers (Q3_Invoice_Reconcile.pdf.lnk), Prefetch & registry hive artifacts.',
    gapOrCaveat: 'Requires strict write-blocking & SHA-256 chain-of-custody hashing to preserve evidence.',
  },
  {
    name: 'Volatility 3',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Volatile RAM memory forensics & rootkit/injection detection',
    realRole: 'Finds unbacked RWX memory regions (malfind), active sockets (netscan) & decrypted C2 strings.',
    gapOrCaveat: 'Must capture RAM before reboot or process termination destroys volatile evidence.',
  },
  {
    name: 'ANY.RUN / VMware Isolated Sandbox',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Dynamic behavioral analysis inside disposable virtual machines',
    realRole: 'Records live process trees, dropped files, registry writes & DNS/C2 callbacks safely isolated.',
    gapOrCaveat: 'Evasive malware checks for VM artifacts or sleeps to bypass short sandbox timers.',
  },
  {
    name: 'VirusTotal / MalwareBazaar / ThreatFox',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Multi-engine hash/IP/domain reputation & IOC enrichment',
    realRole: 'Quickly verifies if a SHA-256 hash or IP is already flagged across AV engines & OSINT feeds.',
    gapOrCaveat: 'Never upload confidential internal files to public VT; query hashes first to avoid leaking data.',
  },
  {
    name: 'YARA & Sigma Rules',
    category: 'DFIR & Malware Analysis',
    team: 'Blue',
    purpose: 'Signature-based malware matching (YARA) & SIEM detection rules (Sigma)',
    realRole: 'Turns one analyst discovery into automated detection across thousands of endpoints & logs.',
    gapOrCaveat: 'Overly broad rules create false-positive fatigue; validate against clean baselines.',
  },

  // ── Legacy & Commodity RATs ──
  {
    name: 'QuasarRAT (Open-Source .NET)',
    category: 'Legacy RATs',
    team: 'Threat',
    purpose: 'Well-known C# Remote Administration / Trojan codebase',
    realRole: 'Commonly studied by SOC teams: reverse TCP/TLS beacon, file manager, keylogger & persistence.',
    gapOrCaveat: 'Often forked/packed with XOR/confuser loaders to evade static hash signatures.',
  },
  {
    name: 'DarkComet RAT',
    category: 'Legacy RATs',
    team: 'Threat',
    purpose: 'Classic Delphi-based commodity RAT',
    realRole: 'Historical baseline for Run-key persistence, mutex locking & custom port C2 communication.',
    gapOrCaveat: 'Still seen in recycled phishing kits; detectable via behavioral EDR + memory strings.',
  },
  {
    name: 'BlackShades / njRAT',
    category: 'Legacy RATs',
    team: 'Threat',
    purpose: 'Legacy commodity remote access & credential theft trojans',
    realRole: 'Demonstrates why outbound egress filtering + script-block logging defeat noisy commodity threats.',
    gapOrCaveat: 'Relies heavily on social engineering (LNK/macro lures) to bypass perimeter controls.',
  },

  // ── Kali Linux / Recon / OSINT ──
  {
    name: 'Nmap (Network Mapper)',
    category: 'Kali & Pentest / Recon',
    team: 'Both',
    purpose: 'Port discovery, service fingerprinting, OS detection & NSE scripts',
    realRole: 'Maps attack surface, verifies firewall rules & finds unexpected open ports (e.g., 4443, 445).',
    gapOrCaveat: 'Only scan hosts/networks you own or have explicit written permission to assess.',
  },
  {
    name: 'Kali Linux Toolkit (amass, subfinder, nikto, gobuster)',
    category: 'Kali & Pentest / Recon',
    team: 'Red',
    purpose: 'Authorized penetration testing, OSINT & web surface enumeration',
    realRole: 'Bundles 600+ assessment tools for asset discovery, header/path auditing & purple-team tests.',
    gapOrCaveat: 'High-noise active scans trip IDS/WAF alerts; use passive OSINT & rate limits first.',
  },
  {
    name: 'Shodan / Censys / crt.sh',
    category: 'Kali & Pentest / Recon',
    team: 'Both',
    purpose: 'Passive internet-wide banner search & Certificate Transparency OSINT',
    realRole: 'Reveals accidentally exposed databases, RDP, expired certs & shadow subdomains without touching target.',
    gapOrCaveat: 'Verify ownership before reporting or remediating; API quotas apply on free tiers.',
  },
  {
    name: 'Semgrep / Trivy / Gitleaks (SAST + SCA)',
    category: 'Kali & Pentest / Recon',
    team: 'Blue',
    purpose: 'Static code vulnerability, container/SBOM CVE & secret scanning',
    realRole: 'Stops SQLi, XSS, vulnerable dependencies & leaked API keys before code ever ships.',
    gapOrCaveat: 'Needs triage tuning to prioritize exploitable EPSS/CISA-KEV bugs over theoretical warnings.',
  },
];
