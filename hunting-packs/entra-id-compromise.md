---
title: "Entra ID Compromise — Full Attack Chain Hunting Pack"
scenario: Identity-Based Attack Chain (Spray → MFA Fatigue → Token Theft → Privilege Escalation)
mitre_tactics: [Credential Access, Initial Access, Privilege Escalation, Persistence]
queries: 6
data_sources: [SignInLogs, AuditLogs, AADServicePrincipalSignInLogs, BehaviorAnalytics, IdentityInfo]
last_updated: 2026-04-17
---

# Entra ID Compromise — Full Attack Chain Hunting Pack

The majority of cloud breaches start in Entra ID. Attackers follow a consistent escalation
path: gain initial access via credential attack or phishing → escalate by abusing MFA gaps
or stealing tokens → establish persistence through role assignments, OAuth apps, or service
principal manipulation → move laterally using the cloud identity layer itself.

This pack traces that chain across six stages using native Sentinel tables. Every stage
produces pivot data for the next. Run them in sequence for a structured investigation.

---

## Attack Chain Overview

```
Stage 1: Credential Attack             Stage 2: MFA Bypass
Password spray or credential           MFA fatigue push spam or
stuffing establishes valid creds       Adversary-in-the-Middle phishing
         │                                      │
         ▼                                      ▼
Stage 3: Token Theft                   Stage 4: Persistence
Refresh token replay or                Role assignment, OAuth app
impossible travel pattern              grant, or SP credential add
         │                                      │
         ▼                                      ▼
Stage 5: Privilege Escalation          Stage 6: UEBA Confirmation
PIM activation anomaly or             BehaviorAnalytics entity
Global Admin assignment               risk score and timeline
```

---

## Stage 1 — Credential Attack Detection

Run **`queries/credential-access/entra-password-spray.kql`** to identify spray sources.

For targeted credential stuffing (one account, many passwords from many IPs), use this
supplemental query:

```kql
// Single-account, multi-IP brute force — distinct from spray (multi-account, single-IP)
let LookbackWindow = 1d;

SignInLogs
| where TimeGenerated >= ago(LookbackWindow)
| where ResultType != "0"
| where ResultType in (
    "50126",  // Invalid credentials
    "50053",  // Account locked
    "50055"   // Password expired
  )
| summarize
    FailureCount    = count(),
    DistinctIPs     = dcount(IPAddress),
    SourceIPs       = make_set(IPAddress, 20),
    ErrorCodes      = make_set(ResultType, 5),
    FirstSeen       = min(TimeGenerated),
    LastSeen        = max(TimeGenerated)
    by UserPrincipalName
| where FailureCount >= 20 and DistinctIPs >= 3     // Many failures from many IPs = stuffing
| order by DistinctIPs desc
```

> **Pivot:** Feed `UserPrincipalName` from Stage 1 into all subsequent stages.

---

## Stage 2 — MFA Bypass Attempt

Run **`queries/initial-access/mfa-fatigue-push.kql`** for push fatigue detection.

For AiTM (Adversary-in-the-Middle) phishing detection — where attackers proxy the login
page and capture session cookies — look for authentication that completed without a
device-bound MFA method:

```kql
let SuspectUser = "<upn_from_stage1>";

SignInLogs
| where TimeGenerated >= ago(7d)
| where UserPrincipalName =~ SuspectUser
| where ResultType == "0"
| extend
    MFAMethod     = tostring(AuthenticationDetails[0].authenticationMethod),
    MFADetail     = tostring(AuthenticationDetails[0].authenticationStepResultDetail),
    IsPhishResist = iff(
                        MFAMethod in ("FIDO2 security key", "Windows Hello for Business",
                                      "Certificate-based authentication"),
                        true, false)
| where not(IsPhishResist)   // Filter to sessions NOT backed by phishing-resistant MFA
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          MFAMethod, MFADetail, IsPhishResist, ResourceDisplayName,
          UserAgent, DeviceDetail
| order by TimeGenerated asc
```

> **Demo talking point:** Sentinel's `AuthenticationDetails` array contains per-step MFA
> method data that lets you distinguish phishing-resistant (FIDO2, WHfB) from phishable
> (SMS, TOTP, push) completions. This field exists in Entra's native SignInLogs table
> and requires no custom parsing — in Splunk it would require CEF/JSON parsing from the
> Entra Diagnostic Settings export and a custom field extraction.

---

## Stage 3 — Token Theft or Impossible Travel

Run **`queries/privilege-escalation/token-theft-replay.kql`** for token replay indicators.
Run **`queries/lateral-movement/impossible-travel.kql`** for geolocation-based detection.

Confirm a token is being replayed (not just VPN) by checking whether the second-leg
session has a different device compliance posture:

```kql
let SuspectUser = "<upn_from_stage1>";

SignInLogs
| where TimeGenerated >= ago(3d)
| where UserPrincipalName =~ SuspectUser
| where ResultType == "0"
| extend
    IsCompliant      = tostring(DeviceDetail.isCompliant),
    IsManaged        = tostring(DeviceDetail.isManaged),
    DeviceOS         = tostring(DeviceDetail.operatingSystem),
    TrustType        = tostring(DeviceDetail.trustType),
    SessionId        = tostring(UniqueTokenIdentifier)
| project TimeGenerated, IPAddress, Location, IsCompliant, IsManaged,
          DeviceOS, TrustType, AuthenticationRequirement, SessionId
| order by TimeGenerated asc
```

> **Signal:** A compliant device session followed by a non-compliant session from a
> different IP within minutes is textbook token theft. The attacker has the token but
> not the enrolled device.

---

## Stage 4 — Persistence via Role or OAuth

Run **`queries/persistence/new-privileged-role-assignment.kql`** — filter to
`AssignedToUPN` or `ActorUPN` matching the suspect.

Run **`queries/persistence/suspicious-oauth-app-grant.kql`** — filter to
`ActorUPN` matching the suspect.

Also check for federated identity credential additions (token-based backdoor):

```kql
let SuspectUser = "<upn_from_stage1>";
let CompromiseTime = datetime("<signin_time_from_stage2>");

AuditLogs
| where TimeGenerated >= CompromiseTime
| where InitiatedBy.user.userPrincipalName =~ SuspectUser
    or InitiatedBy.app.displayName != ""     // Actions taken as an app (token replay)
| where OperationName in (
    "Add service principal credentials",
    "Add federated identity credential to application",
    "Consent to application",
    "Add eligible member to role",
    "Add member to role",
    "Update application – Certificates and secrets management",
    "Add owner to application"
  )
| extend
    TargetResource = tostring(TargetResources[0].displayName),
    Actor          = coalesce(
                         tostring(InitiatedBy.user.userPrincipalName),
                         tostring(InitiatedBy.app.displayName)
                     )
| project TimeGenerated, OperationName, TargetResource, Actor,
          ActorIP = tostring(InitiatedBy.user.ipAddress), CorrelationId
| order by TimeGenerated asc
```

---

## Stage 5 — Privilege Escalation Confirmation

Run **`queries/privilege-escalation/pim-activation-anomaly.kql`** scoped to the suspect.

For direct Global Admin assignment (no PIM), this typically appears as an `Add member
to role` event with no corresponding PIM activation — run:

```kql
let SuspectUser = "<upn_from_stage1>";
let HighPrivRoles = dynamic([
    "Global Administrator", "Privileged Role Administrator",
    "Security Administrator", "Exchange Administrator"
]);

AuditLogs
| where TimeGenerated >= ago(14d)
| where Category == "RoleManagement"
| where OperationName == "Add member to role"   // NOT PIM — direct permanent assignment
| extend
    RoleName      = tostring(TargetResources[0].displayName),
    AssignedToUPN = tostring(TargetResources[1].userPrincipalName),
    ActorUPN      = tostring(InitiatedBy.user.userPrincipalName)
| where RoleName in (HighPrivRoles)
| where AssignedToUPN =~ SuspectUser or ActorUPN =~ SuspectUser
| project TimeGenerated, RoleName, AssignedToUPN, ActorUPN,
          ActorIP = tostring(InitiatedBy.user.ipAddress), CorrelationId
| order by TimeGenerated asc
```

---

## Stage 6 — UEBA Entity Risk Timeline

Confirm that the machine-learning layer independently detected the anomalous behavior:

```kql
let SuspectUser = "<upn_from_stage1>";

BehaviorAnalytics
| where TimeGenerated >= ago(30d)
| where UserPrincipalName =~ SuspectUser
| project
    TimeGenerated,
    RiskScore     = InvestigationPriority,
    AnomalyType   = ActivityType,
    Reasons,
    SourceIPs     = SourceIPAddress,
    Location      = SourceLocation
| order by TimeGenerated asc
```

Cross-reference the UEBA risk score peak timestamp against your Stage 1-5 timeline.
In most confirmed compromises, the UEBA score spikes in the same 24-hour window as the
initial foothold — which is the core value of the entity behavior baseline.

> **Demo talking point:** This is the Sentinel capability that is hardest to replicate
> in Splunk without purchasing Splunk UBA as a separate product. UEBA in Sentinel is
> included with E5 licensing, runs against the same workspace without data duplication,
> and the `BehaviorAnalytics` table participates in standard KQL joins — meaning every
> query in this pack can be enriched with entity risk in a single `join` line.

---

## Identity Graph: Group Membership Blast Radius

After confirming Stage 4 persistence, determine the blast radius of the compromised
account by querying its group memberships and what resources those groups can access:

```kql
let SuspectUser = "<upn_from_stage1>";

IdentityInfo
| where TimeGenerated >= ago(7d)
| where AccountUPN =~ SuspectUser
| project
    UserDisplayName    = AccountDisplayName,
    Department,
    JobTitle,
    GroupMemberships,
    AssignedRoles,
    IsAccountEnabled,
    RiskLevel          = tostring(AccountRiskLevel)
| mv-expand Group = GroupMemberships
| project UserDisplayName, Department, JobTitle, Group = tostring(Group),
          AssignedRoles, IsAccountEnabled, RiskLevel
```

---

## Bookmark Checklist for Incident Creation

| Stage | What to Bookmark |
|---|---|
| Stage 1 | First attacker IP, spray window timestamps |
| Stage 2 | Successful auth `CorrelationId` after denials |
| Stage 3 | Session with compliance mismatch, travel pair |
| Stage 4 | Role assignment / OAuth grant `CorrelationId` |
| Stage 5 | PIM activation with anomaly flags |

When all five stages are bookmarked, create the incident from the hunting session.
Sentinel will link the bookmarks as evidence automatically.

---

## Related Queries

| Query | File |
|---|---|
| Password Spray | `queries/credential-access/entra-password-spray.kql` |
| OAuth Consent Phishing | `queries/credential-access/oauth-consent-phishing.kql` |
| Service Principal Abuse | `queries/credential-access/service-principal-abuse.kql` |
| MFA Fatigue Push | `queries/initial-access/mfa-fatigue-push.kql` |
| Token Theft Replay | `queries/privilege-escalation/token-theft-replay.kql` |
| PIM Activation Anomaly | `queries/privilege-escalation/pim-activation-anomaly.kql` |
| New Privileged Role Assignment | `queries/persistence/new-privileged-role-assignment.kql` |
| Suspicious OAuth App Grant | `queries/persistence/suspicious-oauth-app-grant.kql` |
