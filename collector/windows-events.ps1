param(
    [Parameter(Mandatory)][ValidateSet('Security','System')][string]$Channel,
    [Parameter(Mandatory)][long]$After,
    [Parameter(Mandatory)][ValidateRange(1,500)][int]$Limit
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
if ($After -gt 0) {
    try {
        $latest = Get-WinEvent -LogName $Channel -MaxEvents 1
        if ($latest.RecordId -lt $After) { $After = 0 }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
}
$ids = if ($Channel -eq 'Security') { 4624,4625,4672,4728,4732,4756,1102 } else { 7040,7045 }
$eventPredicate = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
$timePredicate = if ($After -eq 0) { ' and TimeCreated[timediff(@SystemTime) <= 3600000]' } else { '' }
$query = "*[System[($eventPredicate) and EventRecordID > $After$timePredicate]]"
try {
    $events = @(Get-WinEvent -LogName $Channel -FilterXPath $query -Oldest -MaxEvents $Limit)
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        '[]'
        exit 0
    }
    throw
}
$allowed = @('TargetUserName','SubjectUserName','IpAddress','TargetSid','MemberSid')
$result = @(
    foreach ($record in $events) {
        $xml = [xml]$record.ToXml()
        $fields = @{}
        foreach ($node in $xml.Event.EventData.Data) {
            $key = $node.GetAttribute('Name')
            if ($key -in $allowed) { $fields[$key] = $node.InnerText }
        }
        @{
            Id = $record.Id
            RecordId = $record.RecordId
            TimeCreated = $record.TimeCreated.ToUniversalTime().ToString('o')
            MachineName = $record.MachineName
            LogName = $Channel
            EventData = $fields
            Message = "Windows event $($record.Id) in $Channel"
        }
    }
)
ConvertTo-Json -InputObject $result -Depth 5 -Compress
