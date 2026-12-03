# export_logs.ps1
#
# Pulls the events WinLogGuard cares about from the Security log and the
# PowerShell operational log, and writes them to a CSV file in the format
# winlogguard.py expects.
#
# Run this from an elevated PowerShell prompt:
#   .\export_logs.ps1 -OutputPath events.csv

param(
    [string]$OutputPath = "events.csv"
)

$results = @()

# Failed logons, successful logons, and cleared logs all come from the
# Security log.
$securityEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id      = 4624, 4625, 1102
} -ErrorAction SilentlyContinue

foreach ($event in $securityEvents) {
    $xml = [xml]$event.ToXml()
    $eventData = $xml.Event.EventData.Data

    $account = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
    $sourceIp = ($eventData | Where-Object { $_.Name -eq "IpAddress" }).'#text'

    $results += [PSCustomObject]@{
        TimeCreated = $event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        EventID     = $event.Id
        Account     = $account
        SourceIP    = $sourceIp
        LogName     = "Security"
        Message     = ""
    }
}

# PowerShell script block logging events, if enabled, come from a
# different log and carry the script text in the message itself.
$psEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-PowerShell/Operational"
    Id      = 4104
} -ErrorAction SilentlyContinue

foreach ($event in $psEvents) {
    $results += [PSCustomObject]@{
        TimeCreated = $event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        EventID     = $event.Id
        Account     = $env:USERNAME
        SourceIP    = ""
        LogName     = "Microsoft-Windows-PowerShell/Operational"
        Message     = $event.Message
    }
}

$results | Sort-Object TimeCreated | Export-Csv -Path $OutputPath -NoTypeInformation
Write-Host "Wrote $($results.Count) events to $OutputPath"
