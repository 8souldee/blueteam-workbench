export interface MissionObjective {
  id: 'c2' | 'process' | 'persistence';
  label: string;
  shortLabel: string;
  placeholder: string;
  hint: string;
  sourceTip: string;
  validate: (val: string) => boolean;
  canonical: string;
}

const clean = (s: string) => s.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:[0-9]+$/, '');

export const MISSION_OBJECTIVES: MissionObjective[] = [
  {
    id: 'c2',
    label: '1. Decoded C2 Domain',
    shortLabel: 'C2 Domain',
    placeholder: 'e.g. host.domain.example',
    hint: 'Decode the Base64 blob in Custom App Logs (APP-302/303), inspect Wireshark Packet #7, or XOR-decode Ghidra bytes with key 0x5A.',
    sourceTip: 'SIEM Raw App / CyberChef / Ghidra',
    canonical: 'sync-edge.cobalt-relay.example',
    validate: (val: string) => {
      const c = clean(val);
      return c === 'sync-edge.cobalt-relay.example' || c === 'sync-edge[.]cobalt-relay[.]example';
    },
  },
  {
    id: 'process',
    label: '2. Malicious Process Name or PID',
    shortLabel: 'Process / PID',
    placeholder: 'e.g. malware.exe or 4812',
    hint: 'Check Sysmon EID-1 (SYS-203), Endpoint RAM Dump (MEM-501), or the ANY.RUN sandbox tree. Notice the zero "0" masquerading as "o"!',
    sourceTip: 'SIEM SYS/RAM / ANY.RUN Sandbox',
    canonical: 'svch0st_upd.exe (PID 4812)',
    validate: (val: string) => {
      const c = val.trim().toLowerCase();
      return c.includes('svch0st_upd') || c === '4812' || c.includes('pid 4812') || c.includes('pid:4812');
    },
  },
  {
    id: 'persistence',
    label: '3. Persistence Artifact (Run Key)',
    shortLabel: 'Persistence',
    placeholder: 'e.g. WinTelemetrySync or HKCU\\...\\Run\\...',
    hint: 'Check Sysmon EID-13 (SYS-204), FTK Imager registry hive entry, or the Ghidra decompiled RegisterRunKey() call.',
    sourceTip: 'SIEM SYS-204 / FTK Imager / Ghidra',
    canonical: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync',
    validate: (val: string) => {
      const c = val.trim().toLowerCase();
      return (
        c.includes('wintelemetrysync') ||
        c.includes('currentversion\\run') ||
        c.includes('telemetrytask')
      );
    },
  },
];
