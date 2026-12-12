param(
    [Parameter(Mandatory = $true)]
    [string]$ProofPath,

    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot,

    [string]$ClaudePath,

    [string]$ClaudeVersion,

    [switch]$Wfp,

    [switch]$NoLoopbackExemption
)

$ErrorActionPreference = 'Stop'
$sessionName = 'ClaudeEnvDnsTrace-' + [Guid]::NewGuid().ToString('N')
$traceDirectory = if ($Wfp -and $env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$tracePath = Join-Path $traceDirectory ($sessionName + '.etl')
$xmlPath = Join-Path $traceDirectory ($sessionName + '.xml')
$summaryPath = Join-Path $traceDirectory ($sessionName + '.summary.txt')
$traceStarted = $false
$failure = $null
$proofOutput = @()
$etwOutput = @()

function Get-ReportValue {
    param(
        [string[]]$OutputLines,
        [string]$Name
    )

    $pattern = '^\s*' + [regex]::Escape($Name) + '=(?<value>.*)\s*$'
    foreach ($line in $OutputLines) {
        $match = [regex]::Match($line, $pattern)
        if ($match.Success) {
            return $match.Groups['value'].Value
        }
    }

    return ''
}

function Add-StepSummary {
    param([string]$Text)

    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $Text
    }
}

try {
    if (![String]::IsNullOrWhiteSpace($ClaudePath) -and [String]::IsNullOrWhiteSpace($ClaudeVersion)) {
        throw 'A Claude version must be supplied when an executable path is provided.'
    }
    if ($NoLoopbackExemption -and !$Wfp) {
        throw 'The no-loopback-exemption probe requires --wfp mode.'
    }

    if ($Wfp) {
        if ($env:GITHUB_ACTIONS -ne 'true') {
            throw 'DNS trace capture is restricted to the isolated GitHub Actions runner.'
        }

        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $identity
        if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'DNS trace capture requires the elevated hosted Windows runner.'
        }

    }

    & "$env:WINDIR\System32\logman.exe" start $sessionName -p Microsoft-Windows-DNS-Client 0x8000000040000000 5 -ets -o $tracePath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not start the temporary Windows DNS Client ETW session. Exit code $LASTEXITCODE."
    }
    $traceStarted = $true

    $proofArguments = @('--run', (Resolve-Path -LiteralPath $ProjectRoot).Path)
    if (![String]::IsNullOrWhiteSpace($ClaudePath)) {
        $proofArguments += (Resolve-Path -LiteralPath $ClaudePath).Path
    }
    if ($Wfp) {
        $proofArguments += '--wfp'
    }
    if ($NoLoopbackExemption) {
        $proofArguments += '--wfp-no-loopback-exemption'
    }

    $proofOutput = @(& (Resolve-Path -LiteralPath $ProofPath).Path @proofArguments 2>&1 | ForEach-Object { $_.ToString() })
    $proofExitCode = $LASTEXITCODE

    if (![String]::IsNullOrWhiteSpace($ClaudePath)) {
        $claudeMarkerCount = @($proofOutput | Where-Object { $_ -ceq 'CLAUDE_NATIVE_APPCONTAINER_VERSION=PASS' }).Count
        $claudeVersionLine = @($proofOutput | Where-Object { $_ -like 'Claude CLI AppContainer version=exit-0 *' })
        $expectedVersionPattern = '^Claude CLI AppContainer version=exit-0 ' + [regex]::Escape($ClaudeVersion) + '(\s|$)'
        if ($claudeMarkerCount -ne 1 -or $claudeVersionLine.Count -ne 1 -or
            $claudeVersionLine[0] -notmatch $expectedVersionPattern) {
            $claudeFailure = "The in-AppContainer Claude CLI version did not match pinned version '$ClaudeVersion'. Report=[$($claudeVersionLine -join ' | ')]."
            if ($failure) { $failure = "$failure $claudeFailure" }
            else { $failure = $claudeFailure }
        }
    }

    $queryName = Get-ReportValue -OutputLines $proofOutput -Name 'System DNS query name'
    if ($queryName -notmatch '^[a-f0-9]{32}\.example\.com$') {
        throw "The AppContainer report omitted its unique DNS query name. Observed value: '$queryName'."
    }

    $clientProcessIdText = Get-ReportValue -OutputLines $proofOutput -Name 'AppContainer process ID'
    $clientProcessId = 0
    if (![int]::TryParse($clientProcessIdText, [ref]$clientProcessId) -or $clientProcessId -le 0) {
        throw "The AppContainer report omitted a valid process ID. Observed value: '$clientProcessIdText'."
    }

    if ($proofExitCode -ne 0) {
        $proofFailure = "The AppContainer network proof exited with code $proofExitCode."
        if ($failure) { $failure = "$failure $proofFailure" }
        else { $failure = $proofFailure }
    }

    if ($failure) { throw $failure }

    & "$env:WINDIR\System32\logman.exe" stop $sessionName -ets | Out-Null
    $stopExitCode = $LASTEXITCODE
    if ($stopExitCode -ne 0) {
        throw "Could not stop the temporary Windows DNS Client ETW session. Exit code $stopExitCode."
    }
    $traceStarted = $false

    & "$env:WINDIR\System32\tracerpt.exe" $tracePath -summary $summaryPath -of XML -o $xmlPath -y | Out-Null
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $xmlPath) -or !(Test-Path -LiteralPath $summaryPath)) {
        throw "Could not decode the temporary Windows DNS Client ETW trace. Exit code $LASTEXITCODE."
    }

    $lostEventMatch = [regex]::Match((Get-Content -LiteralPath $summaryPath -Raw), '(?m)^\s*Total Events\s+Lost\s+(?<count>\d+)\s*$')
    if (!$lostEventMatch.Success) {
        throw 'The DNS Client ETW summary did not report an event-loss count.'
    }
    if ([Int64]$lostEventMatch.Groups['count'].Value -ne 0) {
        throw "The DNS Client ETW trace lost $($lostEventMatch.Groups['count'].Value) events."
    }

    [xml]$trace = Get-Content -LiteralPath $xmlPath -Raw
    $matchingEvents = @(
        $trace.SelectNodes("//*[local-name()='Event']") |
            Where-Object {
                $queryField = $_.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='QueryName']")
                $null -ne $queryField -and
                    [String]::Equals($queryField.InnerText.Trim(), $queryName, [StringComparison]::OrdinalIgnoreCase)
            }
    )
    if ($matchingEvents.Count -eq 0) {
        throw "The Windows DNS Client ETW trace did not contain the unique AppContainer query $queryName."
    }

    $initiatedCounts = @{}
    $completedCounts = @{}
    $completedStatuses = @()
    $unexpectedNetworkEvidence = $false
    $reportedProcessEvents = 0
    $foreignProcessEvents = 0
    $networkQueryObservationCount = 0
    $matchingEventSummaries = @()
    foreach ($eventRecord in $matchingEvents) {
        $eventIdNode = $eventRecord.SelectSingleNode("./*[local-name()='System']/*[local-name()='EventID']")
        $executionNode = $eventRecord.SelectSingleNode("./*[local-name()='System']/*[local-name()='Execution']")
        $eventId = if ($eventIdNode) { [int]$eventIdNode.InnerText } else { 0 }
        $eventProcessId = if ($executionNode) { $executionNode.GetAttribute('ProcessID') } else { '' }
        $clientProcessIdField = $eventRecord.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='ClientPID']")
        $eventClientProcessId = if ($clientProcessIdField) { $clientProcessIdField.InnerText.Trim() } else { '' }
        $clientProcessIdPresent = $null -ne $clientProcessIdField
        $executionProcessMatches = $eventProcessId -eq $clientProcessIdText
        $clientProcessMatches = $eventClientProcessId -eq $clientProcessIdText
        $fieldsForReview = @(
            $eventRecord.SelectNodes("./*[local-name()='EventData']/*[local-name()='Data']") |
                Where-Object { $_.GetAttribute('Name') -in @('ClientPID', 'QueryType', 'QueryStatus', 'IsNetworkQuery') } |
                ForEach-Object { "$($_.GetAttribute('Name'))=$($_.InnerText.Trim())" }
        )
        $matchingEventSummaries += "Event $eventId execution PID=$eventProcessId client PID=$eventClientProcessId $($fieldsForReview -join ' ')"
        if (($clientProcessIdPresent -and $clientProcessMatches) -or
            (!$clientProcessIdPresent -and $executionProcessMatches)) {
            $reportedProcessEvents++
        }
        else {
            $foreignProcessEvents++
        }

        if ($eventId -eq 3006) {
            $typeField = $eventRecord.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='QueryType']")
            $networkQueryField = $eventRecord.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='IsNetworkQuery']")
            $queryType = 0
            if (!$typeField -or ![Int32]::TryParse($typeField.InnerText.Trim(), [ref]$queryType)) {
                throw 'The DNS query initiation event did not include a valid query type.'
            }
            $queryTypeKey = [string]$queryType
            if (!$initiatedCounts.ContainsKey($queryTypeKey)) { $initiatedCounts[$queryTypeKey] = 0 }
            $initiatedCounts[$queryTypeKey]++
            $isNetworkQuery = if ($networkQueryField) { $networkQueryField.InnerText.Trim() } else { '' }
            if ($isNetworkQuery -eq '0') {
                $networkQueryObservationCount++
            }
            else {
                $unexpectedNetworkEvidence = $true
            }
        }
        elseif ($eventId -eq 3008) {
            $typeField = $eventRecord.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='QueryType']")
            $statusField = $eventRecord.SelectSingleNode("./*[local-name()='EventData']/*[local-name()='Data'][@Name='QueryStatus']")
            $queryType = 0
            if (!$typeField -or ![Int32]::TryParse($typeField.InnerText.Trim(), [ref]$queryType)) {
                throw 'The DNS query completion event did not include a valid query type.'
            }
            $queryTypeKey = [string]$queryType
            if (!$completedCounts.ContainsKey($queryTypeKey)) { $completedCounts[$queryTypeKey] = 0 }
            $completedCounts[$queryTypeKey]++
            $status = if ($statusField) { $statusField.InnerText.Trim() } else { '' }
            $completedStatuses += $status
            # Status 87 is an invalid-parameter completion, not a policy denial. The no-egress gate is IsNetworkQuery=0 and no DNS response event.
            if ($status -notin @('5', '87')) {
                $unexpectedNetworkEvidence = $true
            }
        }
        else {
            $unexpectedNetworkEvidence = $true
        }
    }

    if ($initiatedCounts.Count -eq 0 -or $completedCounts.Count -eq 0) {
        throw "The ETW trace did not include both DNS query initiation and completion events for $queryName."
    }
    if ($foreignProcessEvents -ne 0 -or $reportedProcessEvents -eq 0) {
        foreach ($eventSummary in $matchingEventSummaries) {
            Add-StepSummary "- $eventSummary"
            $etwOutput += $eventSummary
        }
        throw "The DNS Client ETW trace contains matching query events without an unambiguous AppContainer caller PID $clientProcessId."
    }
    $initiatedQueryCount = ($initiatedCounts.Values | Measure-Object -Sum).Sum
    if ($networkQueryObservationCount -ne $initiatedQueryCount) {
        throw "The DNS Client ETW trace did not confirm that every matching query initiation stayed outside the network path."
    }
    if ((Compare-Object @($initiatedCounts.Keys | Sort-Object) @($completedCounts.Keys | Sort-Object)).Count -ne 0) {
        throw 'The DNS Client ETW trace contains an initiation without a completion or a completion without an initiation.'
    }
    foreach ($queryType in $initiatedCounts.Keys) {
        if ($initiatedCounts[$queryType] -ne $completedCounts[$queryType]) {
            throw "The DNS Client ETW trace has unmatched query type $queryType events. Initiated=$($initiatedCounts[$queryType]), completed=$($completedCounts[$queryType])."
        }
    }
    if ($unexpectedNetworkEvidence) {
        foreach ($eventSummary in $matchingEventSummaries) {
            Add-StepSummary "- $eventSummary"
            $etwOutput += $eventSummary
        }
        throw "The DNS Client ETW trace recorded a network query, response, or unclassified completion for $queryName. Query statuses=[$($completedStatuses -join ',')]."
    }

    Add-StepSummary "Windows DNS Client ETW recorded $initiatedQueryCount matched local-only query initiation and completion event(s) for AppContainer process $clientProcessId with zero lost trace events."
    Add-StepSummary "- Completion statuses: $($completedStatuses -join ', ') (5=access denied, 87=invalid parameter). Every matching initiation reported IsNetworkQuery=0."
    $etwOutput += "Windows DNS Client ETW matched the AppContainer PID $clientProcessId, paired every query type, and lost no events. Completion statuses: $($completedStatuses -join ',')."
}
catch {
    $caughtFailure = $_.Exception.Message
    if ($failure) { $failure = "$failure $caughtFailure" }
    else { $failure = $caughtFailure }
}
finally {
    if ($traceStarted) {
        & "$env:WINDIR\System32\logman.exe" stop $sessionName -ets | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $stopFailure = "Could not stop the temporary DNS Client ETW session. Exit code $LASTEXITCODE."
            if ($failure) { $failure = "$failure $stopFailure" }
            else { $failure = $stopFailure }
        }
    }

    foreach ($path in @($tracePath, $xmlPath, $summaryPath)) {
        if (Test-Path -LiteralPath $path) {
            try {
                Remove-Item -LiteralPath $path -Force
                if (Test-Path -LiteralPath $path) {
                    throw 'The file still exists after removal.'
                }
            }
            catch {
                $cleanupFailure = "Could not remove the temporary DNS Client trace file $path. $($_.Exception.Message)"
                if ($failure) { $failure = "$failure $cleanupFailure" }
                else { $failure = $cleanupFailure }
            }
        }
    }
}

$proofOutput | ForEach-Object { Write-Output $_ }
$etwOutput | ForEach-Object { Write-Output $_ }
if ($failure) {
    throw $failure
}

Write-Output 'CLAUDEENV_DNS_ETW_PASS'
