---
title: "Ransomware Precursors Hunting Pack"
scenario: Pre-Ransomware Deployment
mitre_tactics: [Defense Evasion, Impact, Lateral Movement, Credential Access]
queries: 6
data_sources: [DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, SecurityEvent, SignInLogs]
last_updated: 2026-04-17
---

# Ransomware Precursors Hunting Pack

Ransomware actors spend between 24 and 120 hours inside a network before triggering
encryption. That window is the only reliable opportunity to detect and stop the attack.
The pre-encryption phase has a consistent behavioral fingerprint across groups:
credential harvesting → internal reconnaissance → lateral movement to high-value targets
→ defense evasion (log clearing, AV killing) → staging (shadow copy deletion) → encryption.

This pack hunts that window. Each stage surfaces a distinct signal; the final stage
correlates them all onto a per-device timeline.

---

## Investigation Flow

```
Stage 1: Initial Foothold              Stage 2: Internal Recon
LOLBIN or script execution             LDAP/SMB enumeration,
post-phishing or spray                 BloodHound-style AD queries
         │                                      │
         ▼                                      ▼
Stage 3: Lateral Movement              Stage 4: Defense Evasion
PsExec / WMI to high-value             Event log clearing,
servers (DC, backup, file)             AV termination
         │                                      │
         ▼                                      ▼
Stage 5: Pre-Encryption Staging        Stage 6: Correlation
Shadow copy deletion,                  All signals onto one
bcdedit, mass rename                   device timeline
```

---

## Stage 1 — Initial Foothold: LOLBin / Script Execution

Run **`queries/defense-evasion/lolbin-execution.kql`** to find the initial execution
vector. Focus on high-fidelity results (score ≥ 4) — these represent LOLBins with
network indicators or encoded payloads in their arguments.

```kql
// Quick scope: show only LOLBin executions with URLs embedded
// Run this as a supplement to the full query
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where ProcessCommandLine matches regex @"(https?|ftp)://[^\s]+"
| where FileName in~ (dynamic([
    "certutil.exe","bitsadmin.exe","mshta.exe",
    "regsvr32.exe","rundll32.exe","wscript.exe","cscript.exe"
  ]))
| project TimeGenerated, DeviceName, AccountName, FileName,
          ExtractedURL = extract(@"(https?://[^\s]+)", 1, ProcessCommandLine),
          ProcessCommandLine
| order by TimeGenerated asc
```

---

## Stage 2 — Internal Reconnaissance

Ransomware actors enumerate AD (users, groups, OUs, GPOs) and map the network before
moving laterally. BloodHound-specific commands and LDAP enumeration are high signal.

```kql
let LookbackWindow = 7d;
let ReconCommands  = dynamic([
    "net user /domain", "net group /domain", "net localgroup",
    "nltest /domain_trusts", "nltest /dclist",
    "Get-ADDomain", "Get-ADUser", "Get-ADGroup",
    "whoami /all", "ipconfig /all",
    "arp -a", "route print",
    "bloodhound", "sharphound"
]);

DeviceProcessEvents
| where TimeGenerated >= ago(LookbackWindow)
| where ProcessCommandLine has_any (ReconCommands)
      or FileName has_any (dynamic(["bloodhound", "sharphound", "adfind", "adrecon", "powerview"]))
| summarize
    CommandCount   = count(),
    Commands       = make_set(ProcessCommandLine, 10),
    Techniques     = make_set(FileName, 5)
    by DeviceName, AccountName, bin(TimeGenerated, 1h)
| order by CommandCount desc
```

> **Signal:** Multiple recon commands from the same account within an hour is attacker
> activity. BloodHound/SharpHound execution is near-certain compromise — escalate immediately.

---

## Stage 3 — Lateral Movement to High-Value Targets

Run **`queries/lateral-movement/smb-lateral-movement.kql`**. Prioritize results where
`TargetHosts` includes:
- Domain controller hostnames (match against known DC names)
- Backup server hostnames
- File servers with broad network shares

```kql
// Cross-reference lateral move targets against your DC/backup server list
// Replace with _GetWatchlist('critical-servers') | project SearchKey in production
let CriticalServers = dynamic(["dc01", "dc02", "backup01", "fileserver01"]);

DeviceNetworkEvents
| where TimeGenerated >= ago(7d)
| where RemotePort == 445
| where RemoteDeviceName has_any (CriticalServers)
| summarize
    UniqueSourceDevices = dcount(DeviceId),
    SourceDevices       = make_set(DeviceName, 10),
    FirstContact        = min(TimeGenerated)
    by RemoteDeviceName
| order by UniqueSourceDevices desc
```

---

## Stage 4 — Defense Evasion

Run **`queries/defense-evasion/audit-log-tampering.kql`**.

Focus on devices where `TamperScore >= 4` — this means multiple signal types were
observed, which is nearly always ransomware pre-staging. A single log-clear event
(score 2) should be noted but may have benign explanations.

```kql
// Quick check: was AV killed within 6 hours of a shadow-copy deletion on the same device?
let AVKills =
    DeviceProcessEvents
    | where TimeGenerated >= ago(7d)
    | where ProcessCommandLine has_any ("stop WinDefend", "MsMpEng", "taskkill /im MsMpEng")
    | project DeviceId, AVKillTime = TimeGenerated;

let ShadowDeletes =
    DeviceProcessEvents
    | where TimeGenerated >= ago(7d)
    | where ProcessCommandLine has "delete" and FileName has_any ("vssadmin", "wmic", "diskshadow")
    | project DeviceId, ShadowDeleteTime = TimeGenerated;

AVKills
| join kind=inner ShadowDeletes on DeviceId
| where abs(datetime_diff('hour', AVKillTime, ShadowDeleteTime)) <= 6
| project DeviceId, AVKillTime, ShadowDeleteTime
```

---

## Stage 5 — Pre-Encryption Staging

Run **`queries/impact/ransomware-precursors.kql`** as the final pre-encryption check.

Results with `DistinctSignals >= 3` within a 2-hour window are **Critical** — you are
inside the pre-encryption window. Response actions should be triggered immediately:

1. Isolate the device(s) from MDE (`Isolate Device` in the Defender portal)
2. Revoke active sessions for accounts on those devices
3. Initiate incident creation from the Sentinel hunting bookmarks

---

## Stage 6 — Full Device Timeline Correlation

Combine all signals onto a single timeline for the highest-risk devices:

```kql
let HighRiskDevices = dynamic(["<device_name_from_stage5>"]);
let LookbackWindow  = 2d;

union
(DeviceProcessEvents  | where TimeGenerated >= ago(LookbackWindow)
 | where DeviceName in (HighRiskDevices)
 | project TimeGenerated, DeviceName, EventType = "Process",
           AccountName, Detail = ProcessCommandLine),
(DeviceFileEvents     | where TimeGenerated >= ago(LookbackWindow)
 | where DeviceName in (HighRiskDevices)
 | project TimeGenerated, DeviceName, EventType = "FileEvent",
           AccountName, Detail = strcat(ActionType, ": ", FileName)),
(DeviceNetworkEvents  | where TimeGenerated >= ago(LookbackWindow)
 | where DeviceName in (HighRiskDevices) and RemotePort == 445
 | project TimeGenerated, DeviceName, EventType = "SMB",
           AccountName = InitiatingProcessAccountName,
           Detail = strcat("→ ", RemoteIP, ":", tostring(RemotePort)))
| order by TimeGenerated asc
```

> **Demo talking point:** This single-pane timeline across Process, File, and Network
> events uses a `union` across three MDE tables in native KQL. In Splunk, this requires
> three separate searches joined via subsearches or stats — significantly more complex
> to author and slower to execute at scale.

---

## Response Actions After Confirmation

| Signal Combination | Recommended Action |
|---|---|
| Stage 1 + 2 only | Monitor, create incident, watch for Stage 3 |
| Stage 1 + 2 + 3 | Isolate originating device, force MFA re-auth for lateral accounts |
| Stage 4 + 5 | **Critical** — isolate ALL affected devices, incident P1 |
| Stage 6 timeline shows mass rename | Encryption has begun — invoke IR playbook |

---

## Related Queries

| Query | File |
|---|---|
| LOLBin Execution | `queries/defense-evasion/lolbin-execution.kql` |
| SMB Lateral Movement | `queries/lateral-movement/smb-lateral-movement.kql` |
| Audit Log Tampering | `queries/defense-evasion/audit-log-tampering.kql` |
| Ransomware Precursors | `queries/impact/ransomware-precursors.kql` |
| Statistical Beaconing | `queries/command-and-control/beaconing-detection.kql` |
