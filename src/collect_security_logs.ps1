
# Mini SOC - Windows Security Log Collector
# Collects successful and failed authentication events.

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$OutputDirectory = Join-Path $ProjectRoot "logs"
$OutputFile = Join-Path $OutputDirectory "security_events.json"

# Event IDs:
# 4624 = Successful logon
# 4625 = Failed logon

$EventIds = @(4624, 4625)
$StartTime = (Get-Date).AddHours(-24)

Write-Host "Mini SOC - Security Log Collector"
Write-Host "Collecting events from the last 24 hours..."

try {
    $Events = @(
        Get-WinEvent -FilterHashtable @{
            LogName   = "Security"
            Id        = $EventIds
            StartTime = $StartTime
        } -MaxEvents 2000 -ErrorAction Stop
    )

    $Results = foreach ($Event in $Events) {

        [xml]$Xml = $Event.ToXml()

        $EventData = @{}

        foreach ($Item in $Xml.Event.EventData.Data) {
            $FieldName = [string]$Item.Name

            if ([string]::IsNullOrWhiteSpace($FieldName)) {
                $FieldName = "UnknownField"
            }

            $EventData[$FieldName] = $Item.InnerText
        }

        [PSCustomObject]@{
            timestamp  = $Event.TimeCreated.ToString("o")
            event_id   = $Event.Id
            record_id  = $Event.RecordId
            computer   = $Event.MachineName
            provider   = $Event.ProviderName
            event_data = $EventData
        }
    }

    $Results = @($Results)

    if (-not (Test-Path $OutputDirectory)) {
        New-Item -ItemType Directory -Force `
            -Path $OutputDirectory | Out-Null
    }

    ConvertTo-Json -InputObject $Results -Depth 6 |
        Set-Content -Path $OutputFile -Encoding UTF8

    Write-Host ""
    Write-Host "Collection completed successfully."
    Write-Host "Total events: $($Results.Count)"
    Write-Host "Output: $OutputFile"

    $Results |
        Group-Object event_id |
        Select-Object Name, Count |
        Format-Table -AutoSize
}
catch {
    Write-Host "Collection failed: $($_.Exception.Message)" `
        -ForegroundColor Red

    exit 1
}
