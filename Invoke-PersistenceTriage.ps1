<#
.SYNOPSIS
Collects common Windows persistence artifacts and generates a Markdown triage report.

.DESCRIPTION
This script reviews common Windows persistence locations such as services,
registry autoruns, scheduled tasks, local users, local Administrators group
membership, and selected persistence-related event logs.

It is designed as a triage helper, not a malware detector. A flagged artifact
means "review this," not "this is malicious."

WMI event subscriptions are intentionally out of scope for this version because
they deserve their own focused analysis rather than a shallow checkbox.
#>

param(
    [string]$OutputPath = ".\sample-report.md",
    [string]$ConfigPath = ".\config\suspicious-paths.json",
    [int]$EventLookbackDays = 7
)

function Import-TriageConfig {
    param(
        [string]$Path
    )

    if (!(Test-Path $Path)) {
        throw "Config file not found: $Path"
    }

    Get-Content $Path -Raw | ConvertFrom-Json
}

function Get-MatchedTerms {
    param(
        [string]$Value,
        [string[]]$Terms
    )

    $Matches = @()

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $Matches
    }

    foreach ($Term in $Terms) {
        if ($Value -like "*$Term*") {
            $Matches += $Term
        }
    }

    return $Matches
}

function Add-Finding {
    param(
        [System.Collections.Generic.List[object]]$Findings,
        [string]$ArtifactType,
        [string]$Name,
        [string]$Value,
        [string[]]$Reasons,
        [string[]]$SuggestedTriage
    )

    if ($Reasons.Count -eq 0) {
        return
    }

    # The risk score is intentionally simple and explainable.
    # More matching reasons means the artifact deserves higher review priority.
    $Risk = "Low"

    if ($Reasons.Count -ge 3) {
        $Risk = "High"
    }
    elseif ($Reasons.Count -eq 2) {
        $Risk = "Medium"
    }

    $Findings.Add([pscustomobject]@{
        ArtifactType    = $ArtifactType
        Name            = $Name
        Value           = $Value
        Risk            = $Risk
        Reasons         = $Reasons
        SuggestedTriage = $SuggestedTriage
    }) | Out-Null
}

function Get-ServiceFindings {
    param(
        [object]$Config
    )

    $Findings = [System.Collections.Generic.List[object]]::new()

    # Services are useful persistence points because they can auto-start
    # and may run with high privileges such as LocalSystem.
    $Services = Get-CimInstance -ClassName Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, StartName, PathName

    foreach ($Service in $Services) {
        $Reasons = @()
        $Path = [string]$Service.PathName

        $PathMatches = Get-MatchedTerms -Value $Path -Terms $Config.suspicious_paths
        foreach ($Match in $PathMatches) {
            $Reasons += "Service executable path contains suspicious or user-writable location: $Match"
        }

        $ProcessMatches = Get-MatchedTerms -Value $Path -Terms $Config.suspicious_process_terms
        foreach ($Match in $ProcessMatches) {
            $Reasons += "Service command references suspicious process term: $Match"
        }

        $ArgumentMatches = Get-MatchedTerms -Value $Path -Terms $Config.suspicious_argument_terms
        foreach ($Match in $ArgumentMatches) {
            $Reasons += "Service command contains suspicious argument term: $Match"
        }

        if ($Service.StartMode -eq "Auto" -and $Reasons.Count -gt 0) {
            $Reasons += "Service is configured to start automatically"
        }

        Add-Finding `
            -Findings $Findings `
            -ArtifactType "Service" `
            -Name $Service.Name `
            -Value $Path `
            -Reasons $Reasons `
            -SuggestedTriage @(
                "Review service creation time and related Event ID 7045.",
                "Hash the referenced executable or script.",
                "Check whether the service name matches expected software.",
                "Review recent network activity from the same host."
            )
    }

    return $Findings
}

function Get-RegistryRunFindings {
    param(
        [object]$Config
    )

    $Findings = [System.Collections.Generic.List[object]]::new()

    # Run and RunOnce keys are common autorun locations.
    # HKLM applies broadly, while HKCU applies to the current user context.
    $RunKeys = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )

    foreach ($RunKey in $RunKeys) {
        if (!(Test-Path $RunKey)) {
            continue
        }

        $Properties = Get-ItemProperty -Path $RunKey

        foreach ($Property in $Properties.PSObject.Properties) {
            if ($Property.Name -like "PS*") {
                continue
            }

            $Name = $Property.Name
            $Value = [string]$Property.Value
            $Reasons = @()

            $PathMatches = Get-MatchedTerms -Value $Value -Terms $Config.suspicious_paths
            foreach ($Match in $PathMatches) {
                $Reasons += "Autorun value points to suspicious or user-writable location: $Match"
            }

            $ProcessMatches = Get-MatchedTerms -Value $Value -Terms $Config.suspicious_process_terms
            foreach ($Match in $ProcessMatches) {
                $Reasons += "Autorun value references suspicious process term: $Match"
            }

            $ArgumentMatches = Get-MatchedTerms -Value $Value -Terms $Config.suspicious_argument_terms
            foreach ($Match in $ArgumentMatches) {
                $Reasons += "Autorun value contains suspicious argument term: $Match"
            }

            Add-Finding `
                -Findings $Findings `
                -ArtifactType "Registry Autorun" `
                -Name "$RunKey\$Name" `
                -Value $Value `
                -Reasons $Reasons `
                -SuggestedTriage @(
                    "Review whether this autorun entry is expected.",
                    "Hash the referenced file.",
                    "Check file creation and modification timestamps.",
                    "Review recent logon and process activity for the user context."
                )
        }
    }

    return $Findings
}

function Get-ScheduledTaskFindings {
    param(
        [object]$Config
    )

    $Findings = [System.Collections.Generic.List[object]]::new()

    # Scheduled tasks are high-value for persistence because they can run
    # at logon, startup, on timers, or after specific triggers.
    $Tasks = Get-ScheduledTask

    foreach ($Task in $Tasks) {
        $ActionText = ($Task.Actions | ForEach-Object {
            "$($_.Execute) $($_.Arguments)"
        }) -join " "

        $Reasons = @()

        $PathMatches = Get-MatchedTerms -Value $ActionText -Terms $Config.suspicious_paths
        foreach ($Match in $PathMatches) {
            $Reasons += "Scheduled task action references suspicious or user-writable location: $Match"
        }

        $ProcessMatches = Get-MatchedTerms -Value $ActionText -Terms $Config.suspicious_process_terms
        foreach ($Match in $ProcessMatches) {
            $Reasons += "Scheduled task action references suspicious process term: $Match"
        }

        $ArgumentMatches = Get-MatchedTerms -Value $ActionText -Terms $Config.suspicious_argument_terms
        foreach ($Match in $ArgumentMatches) {
            $Reasons += "Scheduled task action contains suspicious argument term: $Match"
        }

        # Names like "update" or "helper" are not suspicious alone.
        # They only add weight when the task action already has suspicious traits.
        $NameMatches = Get-MatchedTerms -Value $Task.TaskName -Terms $Config.suspicious_name_terms
        foreach ($Match in $NameMatches) {
            if ($Reasons.Count -gt 0) {
                $Reasons += "Task name resembles common updater/helper naming pattern: $Match"
            }
        }

        Add-Finding `
            -Findings $Findings `
            -ArtifactType "Scheduled Task" `
            -Name "$($Task.TaskPath)$($Task.TaskName)" `
            -Value $ActionText `
            -Reasons $Reasons `
            -SuggestedTriage @(
                "Review task creation or update events such as Event ID 4698 or 4702.",
                "Export the scheduled task XML for full trigger and action review.",
                "Hash any referenced scripts or executables.",
                "Review network activity around the task LastRunTime."
            )
    }

    return $Findings
}

function Get-LocalAccountFindings {
    $Findings = [System.Collections.Generic.List[object]]::new()

    try {
        # Local accounts can be used for persistence when attackers create
        # generic-looking users such as support, backup, or svc.
        $EnabledUsers = Get-LocalUser | Where-Object { $_.Enabled -eq $true }

        foreach ($User in $EnabledUsers) {
            $Reasons = @()

            if ($User.Name -match "^(backup|support|admin2|svc|helpdesk)$") {
                $Reasons += "Enabled local user has a generic name that may deserve review"
            }

            Add-Finding `
                -Findings $Findings `
                -ArtifactType "Local User" `
                -Name $User.Name `
                -Value "Enabled=$($User.Enabled); LastLogon=$($User.LastLogon); PasswordLastSet=$($User.PasswordLastSet)" `
                -Reasons $Reasons `
                -SuggestedTriage @(
                    "Confirm whether this local user is expected.",
                    "Review account creation and enablement events such as Event ID 4720 or 4722.",
                    "Check whether the account is a member of privileged groups."
                )
        }
    }
    catch {
        Write-Warning "Could not collect local users: $($_.Exception.Message)"
    }

    return $Findings
}

function Get-LocalAdminFindings {
    $Findings = [System.Collections.Generic.List[object]]::new()

    try {
        # Local Administrators membership is high-value because it can turn
        # an otherwise ordinary local account into a persistent privileged foothold.
$AdministratorsGroup = Get-LocalGroup | Where-Object { $_.SID -like "*-544" } | Select-Object -First 1

if (-not $AdministratorsGroup) {
    throw "Could not find the local Administrators group by SID ending in -544."
}

$Admins = Get-LocalGroupMember -Group $AdministratorsGroup.Name

        foreach ($Admin in $Admins) {
            $Reasons = @()

            if ($Admin.ObjectClass -eq "User" -and $Admin.Name -notmatch "Administrator") {
                $Reasons += "Non-default user account is a member of local Administrators"
            }

            Add-Finding `
                -Findings $Findings `
                -ArtifactType "Local Administrators Group" `
                -Name $Admin.Name `
                -Value "ObjectClass=$($Admin.ObjectClass); PrincipalSource=$($Admin.PrincipalSource)" `
                -Reasons $Reasons `
                -SuggestedTriage @(
                    "Confirm whether this administrator membership is expected.",
                    "Review group membership change events such as Event ID 4732.",
                    "Check recent logons for this account."
                )
        }
    }
    catch {
        Write-Warning "Could not collect local Administrators group members: $($_.Exception.Message)"
    }

    return $Findings
}

function Get-PersistenceEvents {
    param(
        [int]$LookbackDays
    )

    $StartTime = (Get-Date).AddDays(-$LookbackDays)

    $EventQueries = @(
        @{ LogName = "System"; Id = 7045 },
        @{ LogName = "Security"; Id = 4697 },
        @{ LogName = "Security"; Id = 4698 },
        @{ LogName = "Security"; Id = 4702 },
        @{ LogName = "Security"; Id = 4720 },
        @{ LogName = "Security"; Id = 4722 },
        @{ LogName = "Security"; Id = 4732 }
    )

    $Events = @()

    foreach ($Query in $EventQueries) {
        try {
            $Events += Get-WinEvent -FilterHashtable @{
                LogName   = $Query.LogName
                Id        = $Query.Id
                StartTime = $StartTime
            } -ErrorAction Stop | Select-Object -First 10 TimeCreated, LogName, Id, ProviderName, Message
        }
        catch {
            # Not every Windows system has every audit policy enabled.
            # Missing logs are expected, so the script continues.
            continue
        }
    }

    return $Events | Sort-Object TimeCreated -Descending
}

function ConvertTo-MarkdownList {
    param(
        [string[]]$Items
    )

    if ($Items.Count -eq 0) {
        return "- None"
    }

    return ($Items | ForEach-Object { "- $_" }) -join "`n"
}

function New-MarkdownReport {
    param(
        [object[]]$Findings,
        [object[]]$Events,
        [string]$ComputerName,
        [string]$OutputPath,
        [int]$EventLookbackDays
    )

    $GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $HighCount = ($Findings | Where-Object { $_.Risk -eq "High" }).Count
    $MediumCount = ($Findings | Where-Object { $_.Risk -eq "Medium" }).Count
    $LowCount = ($Findings | Where-Object { $_.Risk -eq "Low" }).Count

    $Lines = [System.Collections.Generic.List[string]]::new()

    $Lines.Add("# Windows Persistence Triage Report")
    $Lines.Add("")
    $Lines.Add("---")
    $Lines.Add("")
    $Lines.Add("## Executive Summary")
    $Lines.Add("")
    $Lines.Add("This report documents common Windows persistence artifacts collected from a local system.")
    $Lines.Add("")
    $Lines.Add("The script does not prove that an artifact is malicious. It highlights persistence-related entries that deserve review based on paths, commands, arguments, names, and related event logs.")
    $Lines.Add("")
    $Lines.Add("## Report Metadata")
    $Lines.Add("")
    $Lines.Add("- Hostname: ``$ComputerName``")
    $Lines.Add("- Generated at: ``$GeneratedAt``")
    $Lines.Add("- Event lookback: ``$EventLookbackDays days``")
    $Lines.Add("- Total findings: ``$($Findings.Count)``")
    $Lines.Add("- High risk findings: ``$HighCount``")
    $Lines.Add("- Medium risk findings: ``$MediumCount``")
    $Lines.Add("- Low risk findings: ``$LowCount``")
    $Lines.Add("")
    $Lines.Add("## Findings Summary")
    $Lines.Add("")
    $Lines.Add("| Risk | Artifact Type | Name |")
    $Lines.Add("|---|---|---|")

    if ($Findings.Count -eq 0) {
        $Lines.Add("| None | None | No suspicious persistence artifacts were flagged. |")
    }
    else {
        foreach ($Finding in ($Findings | Sort-Object Risk, ArtifactType, Name)) {
            $Lines.Add("| $($Finding.Risk) | $($Finding.ArtifactType) | ``$($Finding.Name)`` |")
        }
    }

    $Lines.Add("")
    $Lines.Add("## Detailed Findings")
    $Lines.Add("")

    if ($Findings.Count -eq 0) {
        $Lines.Add("No suspicious persistence artifacts were flagged by the current rule set.")
        $Lines.Add("")
    }
    else {
        foreach ($Finding in ($Findings | Sort-Object Risk, ArtifactType, Name)) {
            $Lines.Add("### $($Finding.ArtifactType): $($Finding.Name)")
            $Lines.Add("")
            $Lines.Add("- Risk: ``$($Finding.Risk)``")
            $Lines.Add("- Value:")
            $Lines.Add("")
            $Lines.Add('```text')
            $Lines.Add([string]$Finding.Value)
            $Lines.Add('```')
            $Lines.Add("")
            $Lines.Add("Why it was flagged:")
            $Lines.Add("")
            $Lines.Add((ConvertTo-MarkdownList -Items $Finding.Reasons))
            $Lines.Add("")
            $Lines.Add("Suggested triage:")
            $Lines.Add("")
            $Lines.Add((ConvertTo-MarkdownList -Items $Finding.SuggestedTriage))
            $Lines.Add("")
        }
    }

    $Lines.Add("## Recent Persistence-Related Events")
    $Lines.Add("")
    $Lines.Add("| Time | Log | Event ID | Provider |")
    $Lines.Add("|---|---|---:|---|")

    if ($Events.Count -eq 0) {
        $Lines.Add("| None | None | None | No recent persistence-related events were collected. |")
    }
    else {
        foreach ($Event in $Events) {
            $Lines.Add("| $($Event.TimeCreated) | $($Event.LogName) | $($Event.Id) | $($Event.ProviderName) |")
        }
    }

    $Lines.Add("")
    $Lines.Add("## Scope")
    $Lines.Add("")
    $Lines.Add("This report covers common Windows persistence locations only. It does not inspect every possible persistence mechanism and does not perform memory analysis.")
    $Lines.Add("")
    $Lines.Add("WMI event subscriptions were intentionally scoped out of this version because they deserve their own dedicated analysis instead of being added as a shallow checkbox.")
    $Lines.Add("")

    $Report = $Lines -join "`n"
    Set-Content -Path $OutputPath -Value $Report -Encoding UTF8
}

$Config = Import-TriageConfig -Path $ConfigPath

$AllFindings = [System.Collections.Generic.List[object]]::new()

Write-Host "[+] Collecting Windows services..."
(Get-ServiceFindings -Config $Config) | ForEach-Object { $AllFindings.Add($_) | Out-Null }

Write-Host "[+] Collecting registry autorun entries..."
(Get-RegistryRunFindings -Config $Config) | ForEach-Object { $AllFindings.Add($_) | Out-Null }

Write-Host "[+] Collecting scheduled tasks..."
(Get-ScheduledTaskFindings -Config $Config) | ForEach-Object { $AllFindings.Add($_) | Out-Null }

Write-Host "[+] Collecting local users..."
(Get-LocalAccountFindings) | ForEach-Object { $AllFindings.Add($_) | Out-Null }

Write-Host "[+] Collecting local Administrators group members..."
(Get-LocalAdminFindings) | ForEach-Object { $AllFindings.Add($_) | Out-Null }

Write-Host "[+] Collecting persistence-related events..."
$Events = Get-PersistenceEvents -LookbackDays $EventLookbackDays

Write-Host "[+] Generating Markdown report..."
New-MarkdownReport `
    -Findings $AllFindings `
    -Events $Events `
    -ComputerName $env:COMPUTERNAME `
    -OutputPath $OutputPath `
    -EventLookbackDays $EventLookbackDays

Write-Host "[+] Completed triage collection"
Write-Host "[+] Findings: $($AllFindings.Count)"
Write-Host "[+] Report written to: $OutputPath"