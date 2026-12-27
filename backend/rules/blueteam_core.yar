/* BlueTeam Workbench — Core Defensive YARA Rulepack (Strictly Detection Only) */

rule DarkLedger_QuasarRAT_Simulation {
  meta:
    author = "BlueTeam Workbench"
    description = "Detects simulated Quasar/DarkLedger-RAT lab indicators (INC-2026-0419)"
    severity = "critical"
    mitre = "T1547.001, T1036.005"
  strings:
    $mutex  = "Global\\QL_RAT_2026_MUTEX" ascii wide
    $runkey = "WinTelemetrySync" ascii wide
    $proc   = "svch0st_upd.exe" ascii wide nocase
    $c2_xor = { 29 23 34 39 77 3F 3E 3D 3F 74 39 35 38 3B 36 2E }
  condition:
    2 of them
}

rule Suspicious_Encoded_PowerShell_Cradle {
  meta:
    author = "BlueTeam Workbench"
    description = "Flags hidden PowerShell download cradle / encoded command patterns"
    severity = "high"
    mitre = "T1059.001"
  strings:
    $ps = "powershell" ascii wide nocase
    $enc1 = "-EncodedCommand" ascii wide nocase
    $enc2 = "-enc " ascii wide nocase
    $dl = "DownloadString" ascii wide nocase
    $iex = "IEX (" ascii wide nocase
  condition:
    $ps and ($enc1 or $enc2) and ($dl or $iex)
}

rule Ransomware_Shadow_Copy_Deletion_Cue {
  meta:
    author = "BlueTeam Workbench"
    description = "Flags common recovery-inhibiting shadow copy deletion strings"
    severity = "critical"
    mitre = "T1490"
  strings:
    $vss = "vssadmin delete shadows" ascii wide nocase
    $bcd = "recoveryenabled no" ascii wide nocase
    $wb  = "wbadmin delete" ascii wide nocase
  condition:
    any of them
}
