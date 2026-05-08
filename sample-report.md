# Windows Persistence Triage Report

---

## Executive Summary

This report documents common Windows persistence artifacts collected from a local system.

The script does not prove that an artifact is malicious. It highlights persistence-related entries that deserve review based on paths, commands, arguments, names, and related event logs.

## Report Metadata

- Hostname: `HOME-PC`
- Generated at: `2026-05-08 14:24:17`
- Event lookback: `7 days`
- Total findings: `14`
- High risk findings: `2`
- Medium risk findings: `3`
- Low risk findings: `9`

## Findings Summary

| Risk | Artifact Type | Name |
|---|---|---|
| High | Scheduled Task | `\Backup Obsidian 1.Cyber to Git` |
| High | Scheduled Task | `\MonthlyConfigBackup` |
| Low | Local Administrators Group | `HOME-PC\Ciocan` |
| Low | Local Administrators Group | `HOME-PC\Администратор` |
| Low | Local Administrators Group | `HOME-PC\срщлфт` |
| Low | Scheduled Task | `\Microsoft\Windows\ApplicationData\CleanupTemporaryState` |
| Low | Scheduled Task | `\Microsoft\Windows\AppxDeploymentClient\Pre-staged app cleanup` |
| Low | Scheduled Task | `\Microsoft\Windows\capabilityaccessmanager\maintenancetasks` |
| Low | Scheduled Task | `\Microsoft\Windows\SharedPC\Account Cleanup` |
| Low | Scheduled Task | `\Microsoft\Windows\StateRepository\MaintenanceTasks` |
| Low | Scheduled Task | `\Microsoft\Windows\Sysmain\WsSwapAssessmentTask` |
| Medium | Scheduled Task | `\Microsoft\Windows\Windows Filtering Platform\BfeOnServiceStartTypeChange` |
| Medium | Scheduled Task | `\Mozilla\Firefox Background Update S-1-5-21-942159509-3720621977-1130098295-1002 308046B0AF4A39CB` |
| Medium | Service | `Jackett` |

## Detailed Findings

### Scheduled Task: \Backup Obsidian 1.Cyber to Git

- Risk: `High`
- Value:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "D:\Backups\scripts\backup-cyber-notes.ps1"
```

Why it was flagged:

- Scheduled task action references suspicious process term: powershell.exe
- Scheduled task action contains suspicious argument term: -ExecutionPolicy Bypass
- Task name resembles common updater/helper naming pattern: backup

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \MonthlyConfigBackup

- Risk: `High`
- Value:

```text
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "D:\Backups\window\backup-configs.ps1"
```

Why it was flagged:

- Scheduled task action references suspicious process term: pwsh.exe
- Scheduled task action contains suspicious argument term: -ExecutionPolicy Bypass
- Task name resembles common updater/helper naming pattern: backup

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Local Administrators Group: HOME-PC\Ciocan

- Risk: `Low`
- Value:

```text
ObjectClass=User; PrincipalSource=Local
```

Why it was flagged:

- Non-default user account is a member of local Administrators

Suggested triage:

- Confirm whether this administrator membership is expected.
- Review group membership change events such as Event ID 4732.
- Check recent logons for this account.

### Local Administrators Group: HOME-PC\Администратор

- Risk: `Low`
- Value:

```text
ObjectClass=User; PrincipalSource=Local
```

Why it was flagged:

- Non-default user account is a member of local Administrators

Suggested triage:

- Confirm whether this administrator membership is expected.
- Review group membership change events such as Event ID 4732.
- Check recent logons for this account.

### Local Administrators Group: HOME-PC\срщлфт

- Risk: `Low`
- Value:

```text
ObjectClass=User; PrincipalSource=Local
```

Why it was flagged:

- Non-default user account is a member of local Administrators

Suggested triage:

- Confirm whether this administrator membership is expected.
- Review group membership change events such as Event ID 4732.
- Check recent logons for this account.

### Scheduled Task: \Microsoft\Windows\ApplicationData\CleanupTemporaryState

- Risk: `Low`
- Value:

```text
%windir%\system32\rundll32.exe Windows.Storage.ApplicationData.dll,CleanupTemporaryState
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\AppxDeploymentClient\Pre-staged app cleanup

- Risk: `Low`
- Value:

```text
%windir%\system32\rundll32.exe %windir%\system32\AppxDeploymentClient.dll,AppxPreStageCleanupRunTask
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\capabilityaccessmanager\maintenancetasks

- Risk: `Low`
- Value:

```text
%windir%\system32\rundll32.exe %windir%\system32\CapabilityAccessManager.dll,CapabilityAccessManagerDoStoreMaintenance
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\SharedPC\Account Cleanup

- Risk: `Low`
- Value:

```text
%windir%\System32\rundll32.exe %windir%\System32\Windows.SharedPC.AccountManager.dll,StartMaintenance
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\StateRepository\MaintenanceTasks

- Risk: `Low`
- Value:

```text
%windir%\system32\rundll32.exe %windir%\system32\Windows.StateRepositoryClient.dll,StateRepositoryDoMaintenanceTasks
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\Sysmain\WsSwapAssessmentTask

- Risk: `Low`
- Value:

```text
%windir%\system32\rundll32.exe sysmain.dll,PfSvWsSwapAssessmentTask
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Microsoft\Windows\Windows Filtering Platform\BfeOnServiceStartTypeChange

- Risk: `Medium`
- Value:

```text
%windir%\system32\rundll32.exe bfe.dll,BfeOnServiceStartTypeChange
```

Why it was flagged:

- Scheduled task action references suspicious process term: rundll32.exe
- Task name resembles common updater/helper naming pattern: service

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Scheduled Task: \Mozilla\Firefox Background Update S-1-5-21-942159509-3720621977-1130098295-1002 308046B0AF4A39CB

- Risk: `Medium`
- Value:

```text
C:\Program Files\Mozilla Firefox\firefox.exe --MOZ_LOG sync,prependheader,timestamp,append,maxsize:1,Dump:5 --MOZ_LOG_FILE C:\ProgramData\Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38\updates\308046B0AF4A39CB\backgroundupdate.moz_log --backgroundtask backgroundupdate
```

Why it was flagged:

- Scheduled task action references suspicious or user-writable location: C:\ProgramData\
- Task name resembles common updater/helper naming pattern: update

Suggested triage:

- Review task creation or update events such as Event ID 4698 or 4702.
- Export the scheduled task XML for full trigger and action review.
- Hash any referenced scripts or executables.
- Review network activity around the task LastRunTime.

### Service: Jackett

- Risk: `Medium`
- Value:

```text
C:\ProgramData\Jackett\JackettService.exe
```

Why it was flagged:

- Service executable path contains suspicious or user-writable location: C:\ProgramData\
- Service is configured to start automatically

Suggested triage:

- Review service creation time and related Event ID 7045.
- Hash the referenced executable or script.
- Check whether the service name matches expected software.
- Review recent network activity from the same host.

## Recent Persistence-Related Events

| Time | Log | Event ID | Provider |
|---|---|---:|---|
| 05/05/2026 22:01:24 | System | 7045 | Service Control Manager |
| 05/05/2026 20:56:24 | System | 7045 | Service Control Manager |

## Scope

This report covers common Windows persistence locations only. It does not inspect every possible persistence mechanism and does not perform memory analysis.

WMI event subscriptions were intentionally scoped out of this version because they deserve their own dedicated analysis instead of being added as a shallow checkbox.

