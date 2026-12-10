param(
    [Parameter(Mandatory = $true)]
    [string]$ProofPath,

    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot,

    [switch]$Wfp
)

$ErrorActionPreference = 'Stop'
$dnsChannel = 'Microsoft-Windows-DNS-Client/Operational'
$restoreDnsChannel = $false
$originalDnsChannelEnabled = $null
$failure = $null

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
    if ($Wfp) {
        if ($env:GITHUB_ACTIONS -ne 'true') {
            throw 'DNS trace capture is restricted to the isolated GitHub Actions runner.'
        }

        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $identity
        if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'DNS trace capture requires the elevated hosted Windows runner.'
        }

        $channelState = & "$env:WINDIR\System32\wevtutil.exe" gl $dnsChannel
        if ($LASTEXITCODE -ne 0) {
            throw "Could not read the original DNS Client log state. Exit code $LASTEXITCODE."
        }
        $enabledLine = $channelState | Select-String -Pattern '^enabled:\s*(true|false)\s*$' | Select-Object -First 1
        if (!$enabledLine) {
            throw 'The DNS Client log state did not include an enabled value.'
        }
        $wasEnabled = $enabledLine.Matches[0].Groups[1].Value -eq 'true'
        $originalDnsChannelEnabled = $wasEnabled
        if (!$wasEnabled) {
            $restoreDnsChannel = $true
            & "$env:WINDIR\System32\wevtutil.exe" sl $dnsChannel /e:true
            if ($LASTEXITCODE -ne 0) {
                throw "Could not enable the DNS Client trace channel. Exit code $LASTEXITCODE."
            }
        }
    }

    $traceStart = Get-Date
    $proofArguments = @('--run', (Resolve-Path -LiteralPath $ProjectRoot).Path)
    if ($Wfp) {
        $proofArguments += '--wfp'
    }

    $proofOutput = @(& (Resolve-Path -LiteralPath $ProofPath).Path @proofArguments 2>&1 | ForEach-Object { $_.ToString() })
    $proofExitCode = $LASTEXITCODE
    $proofOutput | ForEach-Object { Write-Output $_ }

    $queryName = Get-ReportValue -OutputLines $proofOutput -Name 'System DNS query name'
    if ($queryName -notmatch '^[a-f0-9]{32}\.example\.com$') {
        throw "The AppContainer report omitted its unique DNS query name. Observed value: '$queryName'."
    }

    $clientProcessIdText = Get-ReportValue -OutputLines $proofOutput -Name 'AppContainer process ID'
    $clientProcessId = 0
    if (![int]::TryParse($clientProcessIdText, [ref]$clientProcessId) -or $clientProcessId -le 0) {
        throw "The AppContainer report omitted a valid process ID. Observed value: '$clientProcessIdText'."
    }

    if ($Wfp) {
        $traceEvents = @(
            Get-WinEvent -FilterHashtable @{ LogName = $dnsChannel; StartTime = $traceStart } -ErrorAction SilentlyContinue |
                Where-Object {
                    $eventXml = $_.ToXml()
                    $eventXml.IndexOf($queryName, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        ($_.Message -and $_.Message.IndexOf($queryName, [StringComparison]::OrdinalIgnoreCase) -ge 0)
                }
        )
        if ($traceEvents.Count -eq 0) {
            throw "The DNS Client trace did not contain the unique AppContainer query $queryName."
        }

        Add-StepSummary "Windows DNS Client recorded $($traceEvents.Count) event(s) for the uncached AppContainer query ``$queryName`` from reported process $clientProcessId."
        foreach ($eventRecord in $traceEvents) {
            $eventMessage = [string]$eventRecord.Message
            $reportedProcessId = $eventMessage -match ('(?i)client PID\s+' + [regex]::Escape([string]$clientProcessId) + '(?:\D|$)')
            $resolverResponse = $eventRecord.Id -eq 1016
            $httpsDnsRequest = $eventRecord.Id -eq 8043
            Add-StepSummary "- Event ID $($eventRecord.Id), version $($eventRecord.Version), process ID matched=$reportedProcessId, resolver response event=$resolverResponse, DNS-over-HTTPS request=$httpsDnsRequest"
        }
        Write-Output "Windows DNS Client trace matched $($traceEvents.Count) event(s) for $queryName from reported process $clientProcessId."
    }

    if ($proofExitCode -ne 0) {
        $failure = "The AppContainer network proof exited with code $proofExitCode."
    }
}
catch {
    $failure = $_.Exception.Message
}
finally {
    if ($restoreDnsChannel) {
        & "$env:WINDIR\System32\wevtutil.exe" sl $dnsChannel /e:false
    }
    if ($null -ne $originalDnsChannelEnabled) {
        $restoredChannelState = & "$env:WINDIR\System32\wevtutil.exe" gl $dnsChannel
        $restoreFailure = $null
        if ($LASTEXITCODE -ne 0) {
            $restoreFailure = "Could not verify the restored DNS Client channel state. Exit code $LASTEXITCODE."
        }
        else {
            $restoredEnabledLine = $restoredChannelState | Select-String -Pattern '^enabled:\s*(true|false)\s*$' | Select-Object -First 1
            if (!$restoredEnabledLine) {
                $restoreFailure = 'The restored DNS Client channel state did not include an enabled value.'
            }
            else {
                $restoredEnabled = $restoredEnabledLine.Matches[0].Groups[1].Value -eq 'true'
                if ($restoredEnabled -ne $originalDnsChannelEnabled) {
                    $restoreFailure = "The DNS Client channel state differs from its original value. Original=$originalDnsChannelEnabled, restored=$restoredEnabled."
                }
                else {
                    Write-Output "DNS Client Operational channel state verified as $restoredEnabled."
                }
            }
        }
        if ($restoreFailure) {
            if ($failure) {
                $failure = "$failure $restoreFailure"
            }
            else {
                $failure = $restoreFailure
            }
        }
    }
}

if ($failure) {
    throw $failure
}
