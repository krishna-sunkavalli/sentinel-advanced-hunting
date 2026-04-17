---
title: "BEC — Business Email Compromise Hunting Pack"
scenario: Business Email Compromise
mitre_tactics: [Initial Access, Credential Access, Collection, Exfiltration]
queries: 5
data_sources: [SignInLogs, AuditLogs, OfficeActivity, BehaviorAnalytics]
last_updated: 2026-04-17
---

# BEC — Business Email Compromise Hunting Pack

BEC is the highest-dollar-loss attack category in M365 environments. Attackers follow a
consistent playbook: compromise credentials → sign in from a new location → create forwarding
rules → read email to understand ongoing transactions → redirect payments or harvest contacts.
The attack is nearly silent because it uses legitimate features. Detection requires correlating
activity across multiple tables that Sentinel ingests natively and Splunk requires custom
connectors to access.

This pack walks through the full BEC chain in five query stages.

---

## Investigation Flow

```
Stage 1: Initial Access                Stage 2: Persistence
Compromised sign-in from               Inbox rule created to forward
new location / after spray             or hide email
         │                                      │
         ▼                                      ▼
Stage 3: Collection                    Stage 4: Exfiltration
Unusual mailbox search activity        BulkEmailDownload or
or mail access from new clients        SharePoint access
         │
         ▼
Stage 5: UEBA Correlation
Confirm with BehaviorAnalytics
entity risk enrichment
```

---

## Stage 1 — Identify the Initial Compromise Sign-In

Look for the sign-in that established the attacker's foothold. The key signals are:
a new country/ASN, successful auth after recent password-spray attempts, or a
token-based sign-in that bypassed MFA.

Run **`queries/credential-access/entra-password-spray.kql`** first to find spray activity.

Then pivot to this inline query to find successful sign-ins from unfamiliar locations
in the hours following a spray burst:

```kql
let SpraySourceIPs =
    SignInLogs
    | where TimeGenerated >= ago(7d)
    | where ResultType != "0"
    | summarize FailureCount = count() by IPAddress
    | where FailureCount >= 10
    | project IPAddress;

SignInLogs
| where TimeGenerated >= ago(7d)
| where ResultType == "0"
| where IPAddress !in (SpraySourceIPs)        // Not from the spray IPs themselves
| where isnotempty(Location)
| join kind=inner (
    // Find users who were targeted in the spray
    SignInLogs
    | where TimeGenerated >= ago(7d)
    | where ResultType != "0"
    | where IPAddress in (SpraySourceIPs)
    | distinct UserPrincipalName
) on UserPrincipalName
| extend IsWeekend   = iff(dayofweek(TimeGenerated) in (0d, 6d), true, false)
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          AuthenticationRequirement, IsWeekend, ResourceDisplayName
| order by TimeGenerated asc
```

> **Pivot action:** Take the `UserPrincipalName` from Stage 1 results into Stage 2.

---

## Stage 2 — Inbox Rule Creation

Run **`queries/exfiltration/email-forwarding-rules.kql`** scoped to the suspect user.

Add this filter to the query before running:

```kql
| where UserId == "<suspect_upn_from_stage1>"
```

Look for rules created within 4 hours of the Stage 1 sign-in. The pattern most
consistent with BEC is a `ForwardTo` external address combined with a `SubjectContains`
filter for payment-related keywords ("invoice", "wire", "payment", "banking").

---

## Stage 3 — Mailbox Access and Search Patterns

After establishing a forwarding rule, attackers read existing email to understand
ongoing financial conversations.

```kql
let SuspectUser = "<upn_from_stage1>";
let CompromiseTime = datetime("<signin_time_from_stage1>");

OfficeActivity
| where TimeGenerated >= CompromiseTime
| where UserId =~ SuspectUser
| where Operation in (
    "MailItemsAccessed",
    "SearchQueryInitiatedExchange",
    "MessageBind",
    "FolderBind"
  )
| extend
    FolderName   = tostring(parse_json(Folders)[0].Path),
    ClientInfo   = tostring(ClientInfoString)
| summarize
    OperationCount = count(),
    Operations     = make_set(Operation, 10),
    FoldersAccessed = make_set(FolderName, 20),
    ClientTypes    = make_set(ClientInfo, 5)
    by bin(TimeGenerated, 1h)
| order by TimeGenerated asc
```

> **Signal:** Unusual client strings (unfamiliar mail clients, REST API access) combined
> with access to Inbox, Sent Items, and finance-named folders is high-fidelity BEC activity.

---

## Stage 4 — Data Staging and Exfiltration

Check for bulk SharePoint/OneDrive downloads or mail export activities.
Run **`queries/exfiltration/sharepoint-mass-download.kql`** with:

```kql
| where UserId == "<suspect_upn>"
```

Also check for mail export via the EWS API (common attacker tool):

```kql
let SuspectUser = "<upn_from_stage1>";

OfficeActivity
| where TimeGenerated >= ago(7d)
| where UserId =~ SuspectUser
| where Operation in ("MailboxLogin", "Send", "SendAs", "SendOnBehalf")
| where ClientInfoString has_any ("EWSEditor", "EWS", "OutlookAnywhere", "MAPI over HTTP")
| project TimeGenerated, UserId, Operation, ClientInfoString, ExternalAccess
| order by TimeGenerated asc
```

---

## Stage 5 — UEBA Entity Confirmation

Pull the full UEBA risk picture for the suspect user to confirm anomalous behavior
was machine-detected before the investigation started:

```kql
let SuspectUser = "<upn_from_stage1>";

BehaviorAnalytics
| where TimeGenerated >= ago(30d)
| where UserPrincipalName =~ SuspectUser
| summarize
    PeakRiskScore   = max(InvestigationPriority),
    AllReasons      = make_set(Reasons, 20),
    AnomalyCount    = count()
    by UserPrincipalName, bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```

> **Demo talking point:** In Splunk, none of this UEBA context exists natively. You would
> need a third-party behavioral analytics layer and a custom SPL query to join it against
> the sign-in and mail activity data. In Sentinel, `BehaviorAnalytics` is a first-class table
> that participates in KQL joins with zero additional configuration.

---

## Indicators to Bookmark

During the hunt, use Sentinel Bookmarks to preserve:
- The compromised UPN and first-seen attacker IP
- The inbox rule record with `CorrelationId`
- The Stage 1 sign-in `CorrelationId` (connects the authentication chain)

Bookmarks from this pack feed directly into the Sentinel Incident creation workflow.
Promote to an incident when Stage 1 + Stage 2 are both confirmed.

---

## Related Queries

| Query | File |
|---|---|
| Password Spray Detection | `queries/credential-access/entra-password-spray.kql` |
| Email Forwarding Rules | `queries/exfiltration/email-forwarding-rules.kql` |
| SharePoint Mass Download | `queries/exfiltration/sharepoint-mass-download.kql` |
| Impossible Travel | `queries/lateral-movement/impossible-travel.kql` |
| OAuth Consent Phishing | `queries/credential-access/oauth-consent-phishing.kql` |
