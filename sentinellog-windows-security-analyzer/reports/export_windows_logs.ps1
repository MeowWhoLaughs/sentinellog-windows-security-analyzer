
$StartTime = (Get-Date).AddDays(-7)

$Events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625, 4624, 4740
    StartTime = $StartTime
} -ErrorAction SilentlyContinue

$Results = foreach ($Event in $Events) {

    [xml]$Xml = $Event.ToXml()

    $Data = @{}

    foreach ($Item in $Xml.Event.EventData.Data) {

        $Data[$Item.GetAttribute("Name")] = $Item.InnerText
    }

    $Username = $Data["TargetUserName"]

    if (-not $Username) {
        $Username = $Data["SubjectUserName"]
    }

    $SourceIP = $Data["IpAddress"]

    if (-not $SourceIP) {
        $SourceIP = $Data["ClientAddress"]
    }

    [PSCustomObject]@{
        timestamp = $Event.TimeCreated.ToString("o")
        event_id = [string]$Event.Id
        username = $Username
        source_ip = $SourceIP
        message = $Event.ProviderName
    }
}

$OutputFolder = ".\data"

New-Item -ItemType Directory -Force -Path $OutputFolder | Out-Null

$Results | Export-Csv `
    -Path "$OutputFolder\windows_logs.csv" `
    -NoTypeInformation `
    -Encoding UTF8

Write-Host "Windows security logs exported successfully."
Write-Host "Total records:" $Results.Count
