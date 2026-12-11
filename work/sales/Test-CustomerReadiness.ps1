[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Socks5Url,
    [string]$ClaudePath,
    [string]$ClaudeDesktopPath,
    [string]$ExpectedPublisherThumbprint,
    [switch]$SkipNetworkProbe,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Name, [bool]$Passed, [string]$Detail, [ValidateSet('environment','network','package','application')][string]$Category)
    $results.Add([pscustomobject]@{
        name = $Name
        category = $Category
        passed = $Passed
        detail = $Detail
    })
}

function Get-RedactedSocks5 {
    param([System.Uri]$Uri)
    $hostText = $Uri.DnsSafeHost
    if ($hostText.Contains(':') -and !$hostText.StartsWith('[')) { $hostText = "[$hostText]" }
    return "socks5://$hostText`:$($Uri.Port)"
}

function Test-TcpEndpoint {
    param([string]$HostName, [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        if (!$task.Wait(5000)) { return $false }
        return $client.Connected
    }
    catch { return $false }
    finally { $client.Dispose() }
}

try {
    $endpoint = [System.Uri]$Socks5Url
    $validScheme = $endpoint.Scheme -ieq 'socks5'
    $validHost = ![string]::IsNullOrWhiteSpace($endpoint.DnsSafeHost)
    $validPort = $endpoint.Port -ge 1 -and $endpoint.Port -le 65535
    $validPath = [string]::IsNullOrEmpty($endpoint.AbsolutePath) -or $endpoint.AbsolutePath -eq '/'
    $validQuery = [string]::IsNullOrEmpty($endpoint.Query) -and [string]::IsNullOrEmpty($endpoint.Fragment)
    $redactedEndpoint = if ($validScheme -and $validHost -and $validPort) { Get-RedactedSocks5 $endpoint } else { 'invalid SOCKS5 address' }
    Add-Check 'SOCKS5 syntax' ($validScheme -and $validHost -and $validPort -and $validPath -and $validQuery) $redactedEndpoint 'network'
}
catch {
    $endpoint = $null
    Add-Check 'SOCKS5 syntax' $false 'invalid SOCKS5 address' 'network'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
Add-Check 'Administrator token' $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) 'UAC elevation is required for service installation and WFP policy' 'environment'
Add-Check 'Windows x64' ([Environment]::Is64BitOperatingSystem) ([Environment]::OSVersion.VersionString) 'environment'

$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$installRoot = Join-Path $programFiles 'ClaudeEnv'
$requiredFiles = @(
    (Join-Path $installRoot 'ClaudeEnvProtectionSetup.exe'),
    (Join-Path $installRoot 'ClaudeEnvProtection.exe'),
    (Join-Path $installRoot 'ClaudeEnvBroker.exe'),
    (Join-Path $installRoot 'ClaudeEnvAdapter.exe'),
    (Join-Path $installRoot 'ClaudeEnvBroker.sha256'),
    (Join-Path $installRoot 'ClaudeEnvAdapter.sha256')
)
foreach ($path in $requiredFiles) {
    Add-Check ("Package file: " + [IO.Path]::GetFileName($path)) (Test-Path -LiteralPath $path -PathType Leaf) $path 'package'
}

foreach ($path in @($requiredFiles[0], $requiredFiles[1], $requiredFiles[2], $requiredFiles[3])) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        $signed = $signature.Status -eq 'Valid' -and $signature.SignatureType -eq 'Authenticode'
        if ($ExpectedPublisherThumbprint) {
            $signed = $signed -and $signature.SignerCertificate.Thumbprint -eq $ExpectedPublisherThumbprint
        }
        $detail = if ($signature.Status -eq 'Valid') { $signature.SignerCertificate.Subject } else { [string]$signature.Status }
        Add-Check ("Authenticode: " + [IO.Path]::GetFileName($path)) $signed $detail 'package'
    }
}

$service = Get-Service -Name 'ClaudeEnvProtection' -ErrorAction SilentlyContinue
$serviceDetail = if ($service) { [string]$service.Status } else { 'service is not installed' }
Add-Check 'Protection service' ($null -ne $service -and $service.Status -eq 'Running') $serviceDetail 'package'

if ($ClaudePath) {
    $claudeExists = Test-Path -LiteralPath $ClaudePath -PathType Leaf
    $claudeName = $claudeExists -and [IO.Path]::GetFileName($ClaudePath) -ieq 'claude.exe'
    Add-Check 'Claude Code executable' ($claudeExists -and $claudeName) $ClaudePath 'application'
}

if ($ClaudeDesktopPath) {
    $desktopExists = Test-Path -LiteralPath $ClaudeDesktopPath -PathType Leaf
    $desktopName = $desktopExists -and [IO.Path]::GetFileName($ClaudeDesktopPath) -ieq 'Claude.exe'
    Add-Check 'Claude Desktop executable' ($desktopExists -and $desktopName) $ClaudeDesktopPath 'application'
}

if ($endpoint -and $endpoint.Scheme -ieq 'socks5' -and !$SkipNetworkProbe) {
    $reachable = Test-TcpEndpoint $endpoint.DnsSafeHost $endpoint.Port
    Add-Check 'SOCKS5 TCP reachability' $reachable (Get-RedactedSocks5 $endpoint) 'network'
}
elseif ($SkipNetworkProbe) {
    Add-Check 'SOCKS5 TCP reachability' $true 'skipped by operator' 'network'
}

$failed = @($results | Where-Object { !$_.passed })
$payload = [pscustomobject]@{
    ready = $failed.Count -eq 0
    checkedAtUtc = [DateTime]::UtcNow.ToString('o')
    checks = @($results.ToArray())
}
if ($Json) {
    $payload | ConvertTo-Json -Depth 4
}
else {
    $results | Format-Table -AutoSize
    if ($payload.ready) { Write-Output 'ClaudeEnv customer readiness: PASS' }
    else { Write-Output ("ClaudeEnv customer readiness: FAIL (" + $failed.Count + ' checks)') }
}
if (!$payload.ready) { exit 2 }
exit 0
