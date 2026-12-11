[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PackageDirectory,
    [string]$ExpectedPublisherThumbprint,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Name, [bool]$Passed, [string]$Detail, [ValidateSet('package','signature')][string]$Category)
    $results.Add([pscustomobject]@{ name = $Name; category = $Category; passed = $Passed; detail = $Detail })
}

if (!(Test-Path -LiteralPath $PackageDirectory -PathType Container)) {
    throw "Package directory does not exist: $PackageDirectory"
}
$root = (Resolve-Path -LiteralPath $PackageDirectory).Path
$manifestPath = Join-Path $root 'package.json'
$hashPath = Join-Path $root 'SHA256SUMS.txt'
foreach ($required in @('package.json', 'SHA256SUMS.txt', 'INSTALL.md', 'Install-ClaudeEnv.cmd', 'Restore-ClaudeEnv.cmd')) {
    Add-Check "Package file: $required" (Test-Path -LiteralPath (Join-Path $root $required) -PathType Leaf) (Join-Path $root $required) 'package'
}

$manifest = $null
if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json }
    catch { Add-Check 'package.json parse' $false $_.Exception.Message 'package' }
}

$manifestFiles = @()
if ($manifest) {
    $manifestFiles = @($manifest.files | ForEach-Object { [string]$_ })
    Add-Check 'package.json file list' ($manifestFiles.Count -ge 9) ("$($manifestFiles.Count) files listed") 'package'
    foreach ($name in $manifestFiles) {
        $safeName = [IO.Path]::GetFileName($name)
        Add-Check "Manifest file: $safeName" ($safeName -eq $name -and (Test-Path -LiteralPath (Join-Path $root $name) -PathType Leaf)) $name 'package'
    }
}

$hashes = @{}
if (Test-Path -LiteralPath $hashPath -PathType Leaf) {
    foreach ($line in Get-Content -LiteralPath $hashPath) {
        if ($line -notmatch '^([0-9a-fA-F]{64})  (.+)$') {
            Add-Check 'SHA256SUMS format' $false $line 'package'
            continue
        }
        $hashes[$Matches[2]] = $Matches[1].ToLowerInvariant()
    }
    Add-Check 'SHA256SUMS file list' ($hashes.Count -eq $manifestFiles.Count) ("$($hashes.Count) hashes for $($manifestFiles.Count) files") 'package'
    foreach ($name in $manifestFiles) {
        $path = Join-Path $root $name
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = if ($hashes.ContainsKey($name)) { $hashes[$name] } else { '' }
        Add-Check "SHA256: $name" ($actual -eq $expected) $actual 'package'
    }
}

if ($ExpectedPublisherThumbprint) {
    foreach ($name in @('ClaudeEnv-Windows.exe', 'ClaudeEnvProtection.exe', 'ClaudeEnvProtectionSetup.exe', 'ClaudeEnvBroker.exe', 'ClaudeEnvAdapter.exe')) {
        $path = Join-Path $root $name
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        $passed = $signature.Status -eq 'Valid' -and $signature.SignatureType -eq 'Authenticode' -and
            $signature.SignerCertificate.Thumbprint -eq $ExpectedPublisherThumbprint
        Add-Check "Authenticode: $name" $passed ([string]$signature.Status) 'signature'
    }
}

$failed = @($results | Where-Object { !$_.passed })
$payload = [pscustomobject]@{ ready = $failed.Count -eq 0; checks = @($results.ToArray()) }
if ($Json) { $payload | ConvertTo-Json -Depth 5 }
else {
    $results | Format-Table -AutoSize
    if ($payload.ready) { Write-Output 'ClaudeEnv customer package: PASS' }
    else { Write-Output ("ClaudeEnv customer package: FAIL (" + $failed.Count + ' checks)') }
}
if (!$payload.ready) { exit 2 }
exit 0
