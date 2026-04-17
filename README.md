# sentinel-advanced-hunting

Advanced threat hunting queries and hunting packs for Microsoft Sentinel, organized by MITRE ATT&CK tactic. Built for security operations teams who need production-ready KQL with clear detection logic and tuning guidance.

---

## Structure

```
sentinel-advanced-hunting/
├── queries/                    # KQL hunting queries by MITRE ATT&CK tactic
│   ├── initial-access/
│   ├── persistence/
│   ├── privilege-escalation/
│   ├── defense-evasion/
│   ├── credential-access/
│   ├── lateral-movement/
│   ├── exfiltration/
│   ├── command-and-control/
│   └── impact/
├── hunting-packs/              # Curated multi-query packs for specific threat scenarios
├── analytics-rules/            # Scheduled and NRT analytics rule templates (ARM/YAML)
├── notebooks/                  # Jupyter notebooks for guided hunting workflows
└── docs/                       # Query authoring standards, data table reference, tuning guides
```

---

## Query Format

Each `.kql` file follows a standard header for context and operationalization:

```kql
// Title:       <Query name>
// Description: <What this detects and why it matters>
// MITRE ATT&CK: <Tactic> | <Technique ID> - <Technique Name>
// Data Sources: <Log tables required>
// Author:      Krish | github.com/krishnamanchikalapudi
// Last Updated: YYYY-MM-DD
//
// Tuning Notes:
//   - <Known false positive sources>
//   - <Recommended threshold adjustments>

<KQL query body>
```

---

## Data Sources

Queries in this repo target the following Sentinel / Defender data tables:

| Table | Description |
|---|---|
| `SecurityEvent` | Windows Security Event logs |
| `Syslog` | Linux syslog |
| `SignInLogs` | Entra ID sign-in activity |
| `AuditLogs` | Entra ID audit events |
| `OfficeActivity` | Microsoft 365 audit logs |
| `DeviceEvents` | Defender for Endpoint device events |
| `DeviceProcessEvents` | Process creation events (MDE) |
| `DeviceNetworkEvents` | Network connection events (MDE) |
| `DeviceFileEvents` | File activity events (MDE) |
| `AzureActivity` | Azure control plane activity |
| `CommonSecurityLog` | CEF/Syslog from third-party sources |
| `BehaviorAnalytics` | UEBA entity insights |

---

## Query Index

### Credential Access

| File | Detection | MITRE |
|---|---|---|
| [`queries/credential-access/entra-password-spray.kql`](queries/credential-access/entra-password-spray.kql) | Single-IP targeting multiple accounts via legacy auth | T1110.003 |
| [`queries/credential-access/oauth-consent-phishing.kql`](queries/credential-access/oauth-consent-phishing.kql) | High-risk OAuth permission grants with UEBA enrichment | T1528 |
| [`queries/credential-access/service-principal-abuse.kql`](queries/credential-access/service-principal-abuse.kql) | SP credential add followed by anomalous sign-in | T1528, T1098.001 |

### Persistence

| File | Detection | MITRE |
|---|---|---|
| [`queries/persistence/new-privileged-role-assignment.kql`](queries/persistence/new-privileged-role-assignment.kql) | Direct and PIM-eligible high-privilege role assignments | T1098.003 |
| [`queries/persistence/suspicious-oauth-app-grant.kql`](queries/persistence/suspicious-oauth-app-grant.kql) | Risk-scored OAuth consent grants (unverified publisher, tenant-wide) | T1528, T1137 |

### Privilege Escalation

| File | Detection | MITRE |
|---|---|---|
| [`queries/privilege-escalation/pim-activation-anomaly.kql`](queries/privilege-escalation/pim-activation-anomaly.kql) | PIM activations outside baseline hours or from new countries | T1078.004 |
| [`queries/privilege-escalation/token-theft-replay.kql`](queries/privilege-escalation/token-theft-replay.kql) | Refresh token replay via impossible travel + device fingerprint shift | T1550.001, T1550.004 |

### Lateral Movement

| File | Detection | MITRE |
|---|---|---|
| [`queries/lateral-movement/impossible-travel.kql`](queries/lateral-movement/impossible-travel.kql) | UEBA-enriched impossible travel with km/h speed estimate | T1078 |
| [`queries/lateral-movement/smb-lateral-movement.kql`](queries/lateral-movement/smb-lateral-movement.kql) | PsExec / WMI / DCOM correlated with outbound SMB connections | T1021.002, T1021.003, T1047 |

### Defense Evasion

| File | Detection | MITRE |
|---|---|---|
| [`queries/defense-evasion/lolbin-execution.kql`](queries/defense-evasion/lolbin-execution.kql) | LOLBin execution with suspicious parents and network indicators | T1218, T1197 |
| [`queries/defense-evasion/audit-log-tampering.kql`](queries/defense-evasion/audit-log-tampering.kql) | Multi-signal log clearing, audit policy change, and agent heartbeat gap | T1070.001, T1562.002 |

### Exfiltration

| File | Detection | MITRE |
|---|---|---|
| [`queries/exfiltration/sharepoint-mass-download.kql`](queries/exfiltration/sharepoint-mass-download.kql) | Peer-normalized bulk download anomaly detection | T1048, T1213.002 |
| [`queries/exfiltration/dns-tunneling-detection.kql`](queries/exfiltration/dns-tunneling-detection.kql) | DNS tunneling via entropy, label length, and query rate signals | T1048.003, T1071.004 |
| [`queries/exfiltration/email-forwarding-rules.kql`](queries/exfiltration/email-forwarding-rules.kql) | External forwarding rules, post-compromise correlation | T1114.003, T1048 |

### Initial Access

| File | Detection | MITRE |
|---|---|---|
| [`queries/initial-access/mfa-fatigue-push.kql`](queries/initial-access/mfa-fatigue-push.kql) | MFA push fatigue — approval after burst of denials | T1078, T1621 |

### Command and Control

| File | Detection | MITRE |
|---|---|---|
| [`queries/command-and-control/beaconing-detection.kql`](queries/command-and-control/beaconing-detection.kql) | Statistical beaconing via jitter coefficient of variation | T1071.001, T1095 |

### Impact

| File | Detection | MITRE |
|---|---|---|
| [`queries/impact/ransomware-precursors.kql`](queries/impact/ransomware-precursors.kql) | Multi-signal pre-encryption chain (shadow copy, bcdedit, mass rename) | T1490, T1486 |

---

## Hunting Packs

Hunting packs group related queries into a structured investigation workflow for a specific threat scenario.

| Pack | Scenario | Queries |
|---|---|---|
| [`hunting-packs/entra-id-compromise.md`](hunting-packs/entra-id-compromise.md) | Full identity attack chain: spray → MFA fatigue → token theft → privilege escalation | 6 |
| [`hunting-packs/bec-business-email-compromise.md`](hunting-packs/bec-business-email-compromise.md) | BEC chain: initial access → inbox rule → mailbox collection → exfiltration | 5 |
| [`hunting-packs/ransomware-precursors.md`](hunting-packs/ransomware-precursors.md) | Pre-encryption staging: recon → lateral movement → defense evasion → shadow copy deletion | 6 |

---

## Notebooks

| Notebook | Description |
|---|---|
| [`notebooks/identity-attack-chain-investigation.ipynb`](notebooks/identity-attack-chain-investigation.ipynb) | MSTICPy-driven investigation of the full identity attack chain: spray → MFA fatigue → impossible travel → UEBA risk → role assignment. Produces geolocation maps, UEBA trend charts, TI enrichment, and automated Sentinel bookmarks. |

Run on an Azure Machine Learning compute instance attached to your Sentinel workspace.
See [Sentinel Notebooks setup](https://learn.microsoft.com/azure/sentinel/notebooks) for configuration.

---

## Getting Started

1. Clone the repo
2. Open a query in the Sentinel hunting blade or Log Analytics workspace
3. Adjust time ranges and threshold values per the tuning notes in each file
4. Promote high-signal queries to analytics rules using templates in `/analytics-rules`
5. For guided multi-stage investigations, use the hunting packs in `/hunting-packs`
6. For advanced visualization and TI enrichment, run the notebook in `/notebooks`

---

## Contributing

See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for query standards, naming conventions, and the PR process.

---

## References

- [MITRE ATT&CK for Enterprise](https://attack.mitre.org/matrices/enterprise/)
- [Microsoft Sentinel KQL Reference](https://learn.microsoft.com/en-us/azure/sentinel/)
- [Defender for Endpoint Advanced Hunting Schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
