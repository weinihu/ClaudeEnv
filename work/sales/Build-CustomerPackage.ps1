[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][uri]$LicenseUrl,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$PublisherThumbprint,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'customer-package')
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

if (Test-Path -LiteralPath $OutputDirectory) {
    throw "The output directory already exists. Choose an empty destination: $OutputDirectory"
}
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null

$client = Join-Path $OutputDirectory 'ClaudeEnv-Windows.exe'
$service = Join-Path $OutputDirectory 'ClaudeEnvProtection.exe'
$setup = Join-Path $OutputDirectory 'ClaudeEnvProtectionSetup.exe'
$broker = Join-Path $OutputDirectory 'ClaudeEnvBroker.exe'
$adapter = Join-Path $OutputDirectory 'ClaudeEnvAdapter.exe'

$buildArguments = @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'build.ps1'),
    '-LicenseUrl', $LicenseUrl.AbsoluteUri, '-PrivateRuntime',
    '-Output', $client,
    '-ProtectionServiceOutput', $service,
    '-ProtectionSetupOutput', $setup,
    '-ProtectionBrokerOutput', $broker,
    '-ProtectionAdapterOutput', $adapter,
    '-ProtectionPublisherThumbprint', $PublisherThumbprint
)
& powershell.exe @buildArguments
if ($LASTEXITCODE -ne 0) { throw "Customer package build failed with exit code $LASTEXITCODE." }

$files = @($client, $service, $setup, $broker, $adapter)
foreach ($file in $files) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Customer package file was not produced: $file" }
}

$installInstructions = @'
# ClaudeEnv Windows customer package

1. Run `Install-ClaudeEnv.cmd` and approve the UAC prompt.
2. In `ClaudeEnv-Windows.exe`, activate the customer card, enter the SOCKS5 endpoint, and use the protected Claude launch action. The package includes its own Mihomo runtime.
3. Close the ClaudeEnv client. From the same Windows account, run `Restore-ClaudeEnv.cmd` and approve the UAC prompt. The restore recovers the user's saved proxy environment before removing the service. It clears saved ClaudeEnv proxy and launch settings and keeps the card activation.

The package build checks the signatures. The setup helper checks the embedded service, broker, and adapter against their SHA-256 manifests before installing them.
'@
Set-Content -LiteralPath (Join-Path $OutputDirectory 'INSTALL.md') -Value $installInstructions -Encoding UTF8

$installScript = @'
@echo off
setlocal DisableDelayedExpansion
set "CLAUDEENV_SETUP=%~dp0ClaudeEnvProtectionSetup.exe"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath $env:CLAUDEENV_SETUP -ArgumentList 'install-protection-service' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
if errorlevel 1 exit /b %errorlevel%
start "ClaudeEnv" "%~dp0ClaudeEnv-Windows.exe"
'@
Set-Content -LiteralPath (Join-Path $OutputDirectory 'Install-ClaudeEnv.cmd') -Value $installScript -Encoding ASCII

$restoreScript = @'
@echo off
setlocal DisableDelayedExpansion
start "ClaudeEnv restore" /wait "%~dp0ClaudeEnv-Windows.exe" --restore-user-environment
if errorlevel 1 exit /b %errorlevel%
set "CLAUDEENV_SETUP=%~dp0ClaudeEnvProtectionSetup.exe"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath $env:CLAUDEENV_SETUP -ArgumentList 'remove-protection-service' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
exit /b %errorlevel%
'@
Set-Content -LiteralPath (Join-Path $OutputDirectory 'Restore-ClaudeEnv.cmd') -Value $restoreScript -Encoding ASCII

$notices = Join-Path $PSScriptRoot '..\..\THIRD_PARTY_NOTICES.md'
if (!(Test-Path -LiteralPath $notices -PathType Leaf)) {
    throw "The customer package requires THIRD_PARTY_NOTICES.md: $notices"
}
Copy-Item -LiteralPath $notices -Destination $OutputDirectory

$packageFiles = @(Get-ChildItem -LiteralPath $OutputDirectory -File |
    Where-Object { $_.Name -notin @('SHA256SUMS.txt', 'package.json') } |
    Sort-Object Name)
$hashLines = foreach ($file in $packageFiles) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($file.Name)"
}
[IO.File]::WriteAllLines((Join-Path $OutputDirectory 'SHA256SUMS.txt'), $hashLines, [Text.Encoding]::ASCII)

$manifest = [ordered]@{
    package = 'ClaudeEnv Windows customer package'
    licenseOrigin = $LicenseUrl.GetLeftPart([UriPartial]::Authority) + '/'
    publisherThumbprint = $PublisherThumbprint.ToUpperInvariant()
    files = @($packageFiles | ForEach-Object Name)
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'package.json') -Encoding UTF8

$archive = Join-Path (Split-Path -Parent $OutputDirectory) ((Split-Path -Leaf $OutputDirectory) + '.zip')
if (Test-Path -LiteralPath $archive) { throw "The archive already exists: $archive" }
Compress-Archive -Path (Join-Path $OutputDirectory '*') -DestinationPath $archive -CompressionLevel Optimal
Get-Item -LiteralPath $archive
