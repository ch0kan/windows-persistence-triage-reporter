# Detection Notes

---

## Executive Summary

This project treats Windows persistence triage as a prioritization problem.

The script does not decide whether something is malware. Instead, it collects common persistence artifacts and flags entries that deserve review based on combinations of signals.

## Persistence Locations Checked

| Location | Why It Matters |
|---|---|
| Services | Can start automatically and may run with elevated privileges |
| Scheduled tasks | Can execute at startup, logon, on timers, or through event triggers |
| Registry Run keys | Common user or machine-level autorun locations |
| Local users | Newly created or generic local users can support persistence |
| Local Administrators group | Privileged group membership can preserve access |
| Event logs | Service creation, task creation, account creation, and group changes provide useful context |

## Signal Strength

The script tries to avoid treating every autorun entry as suspicious.

Example:

```text
Weak signal:
A scheduled task exists.

Stronger signal:
A scheduled task launches PowerShell.

High-value signal:
A scheduled task launches PowerShell with bypass flags and a backup/update-style name.
```

## Suspicious Traits

The current rule set looks for combinations of:

- User-writable paths
- Script interpreters
- Suspicious command-line arguments
- Generic updater, helper, backup, service, or driver naming
- Automatic service startup
- Non-default local administrator membership

## False Positives

False positives are expected.

Examples from normal systems can include:

- Vendor update tasks
- Backup automation
- Administrative PowerShell scripts
- Legitimate services under `C:\ProgramData`
- Windows scheduled tasks that call `rundll32.exe`

The report is meant to help an analyst decide what deserves review first.

## Suggested Triage Workflow

When an artifact is flagged:

1. Confirm whether the name and path match expected software.
2. Review creation or modification time.
3. Hash the referenced executable or script.
4. Export scheduled task XML when reviewing tasks.
5. Check related event IDs.
6. Review recent logons and network activity around the same time period.
7. Document whether the artifact is benign, suspicious, or unknown.

## Event IDs Used

| Event ID | Meaning |
|---:|---|
| 7045 | Service installed on the system |
| 4697 | Service installed, security log auditing dependent |
| 4698 | Scheduled task created |
| 4702 | Scheduled task updated |
| 4720 | User account created |
| 4722 | User account enabled |
| 4732 | Member added to a local group |

## Intentional Scope

WMI event subscriptions are not included in this version.

They are a classic persistence mechanism, but I intentionally scoped them out because they deserve a dedicated analysis rather than being added as a shallow checkbox.

## Final Takeaway

Persistence triage is not about finding one magic key.

It is about collecting small clues from multiple Windows locations and deciding which combinations deserve attention.