# Contributing Guide

## Query Standards

### Naming Convention

Files use kebab-case and describe the detection, not the data source:

```
<subject>-<behavior>.kql

Examples:
  entra-password-spray.kql
  azure-vm-lateral-movement.kql
  defender-lsass-dump.kql
```

### Required Header

Every query must include the standard header:

```kql
// Title:       
// Description: 
// MITRE ATT&CK: <Tactic> | <Technique ID> - <Technique Name>
// Data Sources: 
// Author:      
// Last Updated: YYYY-MM-DD
//
// Tuning Notes:
//   - 
```

### Query Guidelines

- Use `let` statements for all thresholds and time windows — no magic numbers inline
- Use `project-reorder` to lead with the most actionable fields (entity, count, timestamps)
- Include a comment explaining non-obvious filter logic
- Test against at least 30 days of data before submitting

## PR Process

1. Fork the repo
2. Create a branch: `hunt/<tactic>/<short-description>`
3. Add your query and update the relevant section in `README.md` if adding a new hunting pack
4. Open a PR with a brief description of what the query detects and any known limitations

## Folder Placement

Place queries in the folder matching the **primary** MITRE ATT&CK tactic. If a query spans multiple tactics, use the tactic where detection occurs (not the adversary's goal).
