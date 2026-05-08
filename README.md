# Windows Persistence Triage Reporter

A PowerShell triage tool that collects common Windows persistence artifacts and generates a Markdown investigation report.

---

## Project Goal

I built this project to make Windows persistence review more repeatable.

Instead of manually checking services, scheduled tasks, registry autoruns, local users, group membership, and event logs one by one, this script collects those artifacts and produces a readable report with reasons and suggested triage steps.

The goal is not to prove that something is malicious. The goal is to answer:

```text
Which persistence-related artifacts deserve review first?
```

## What It Checks

| Artifact Type | What the Script Reviews |
|---|---|
| Services | Service names, executable paths, start mode, and command lines |
| Scheduled tasks | Task names, actions, arguments, and suspicious combinations |
| Registry autoruns | Run and RunOnce keys under HKLM and HKCU |
| Local users | Enabled local users with generic names |
| Local Administrators group | Non-default local users with administrator membership |
| Event logs | Recent persistence-related Windows Event IDs |

## Repository Structure

```text
windows-persistence-triage-reporter/
├── Invoke-PersistenceTriage.ps1
├── sample-report.md
├── config/
│   └── suspicious-paths.json
├── samples/
│   └── sample-events.json
├── docs/
│   └── detection-notes.md
├── screenshots/
├── README.md
└── .gitignore
```

## How It Works

The script collects Windows artifacts, compares selected fields against a configurable list of suspicious paths, process names, argument patterns, and naming terms, then generates a Markdown report.

The scoring logic is intentionally simple:

```text
One suspicious trait   = Low
Two suspicious traits  = Medium
Three or more traits   = High
```

This keeps the results explainable. A finding is not labeled as malware. It is labeled as something worth reviewing.

## Example Finding

```text
Finding:
Suspicious scheduled task action

Artifact:
Scheduled Task

Name:
ChromeUpdateCheck

Action:
powershell.exe -NoProfile -WindowStyle Hidden -File C:\Users\Public\update.ps1

Why it was flagged:
- Task launched PowerShell
- Script ran from a user-writable directory
- Task name resembled a browser updater

Suggested triage:
- Review task creation time
- Check related Event ID 4698
- Hash the referenced script
- Review network activity around the last run time
```

## Run the Script

From the project root:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-PersistenceTriage.ps1
```

By default, the report is written to:

```text
.\sample-report.md
```

## Optional Parameters

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-PersistenceTriage.ps1 `
  -OutputPath .\reports\host-triage-report.md `
  -ConfigPath .\config\suspicious-paths.json `
  -EventLookbackDays 14
```

## Generated Report

The generated report includes:

- Executive summary
- Hostname and generation time
- Findings summary table
- Detailed findings
- Reasons each artifact was flagged
- Suggested triage steps
- Recent persistence-related event log entries
- Scope and limitations

## Configuration

Suspicious paths, process names, arguments, and naming terms are stored in:

```text
config\suspicious-paths.json
```

This makes the rule set easy to tune without editing the PowerShell script.

## Detection Notes

Additional notes are available in:

```text
docs\detection-notes.md
```

Those notes explain the detection logic, expected false positives, event IDs, and why the project is scoped as a triage helper.

## Honest Scope

This script does not prove that an artifact is malicious.

Limitations:

- It does not inspect every possible Windows persistence mechanism.
- It intentionally scopes out WMI event subscriptions for a future focused project.
- It does not perform memory analysis.
- It does not replace EDR or forensic tooling.
- It depends on local permissions and available logs.
- It can flag legitimate administrative automation as suspicious.
- It may need tuning for different environments.

## Skills Demonstrated

- PowerShell artifact collection
- Windows persistence triage
- Scheduled task inspection
- Service path inspection
- Registry autorun review
- Local account and group membership review
- Windows Event Log querying with `Get-WinEvent`
- Markdown report generation
- False-positive analysis and rule tuning

## Final Takeaway

Persistence triage is not about finding one magic registry key.

It is about collecting small clues from multiple Windows locations and deciding which combinations deserve attention.