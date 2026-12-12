[CmdletBinding()]
param(
    [switch]$DownloadRuntime
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$library = Join-Path $root 'lib'

$requiredFiles = @(
    'YamlDotNet.dll', 'YamlDotNet-license.txt', 'NetworkSettings-logo.png', 'NetworkSettings.ico',
    'Mihomo.cs', 'ProxyChain.cs', 'SecureDnsProxy.cs', 'BrowserSettings.cs', 'BrowserProbe.cs', 'BrowserProbe.js'
)
foreach ($fileName in $requiredFiles) {
    if (!(Test-Path -LiteralPath (Join-Path $library $fileName))) {
        throw "Required source asset is missing: $fileName"
    }
}

$yamlDotNetHash = (Get-FileHash -LiteralPath (Join-Path $library 'YamlDotNet.dll') -Algorithm SHA256).Hash
if ($yamlDotNetHash -ne '9172F0758ED76963E0EDE3B5CA9A1FB5B82F64C7E7A92CB3A6DE39EFA933A668') {
    throw 'The vendored YamlDotNet assembly hash does not match the reviewed source binary.'
}

if (!(Test-Path -LiteralPath (Join-Path $root 'runtime\LICENSE.txt'))) {
    $licenseSource = Join-Path $repository 'work\sales\runtime\LICENSE.txt'
    if (!(Test-Path -LiteralPath $licenseSource)) {
        throw 'The pinned Mihomo GPL-3.0 license text is missing.'
    }
    Copy-Item -LiteralPath $licenseSource -Destination (Join-Path $root 'runtime\LICENSE.txt')
}

if (!(Test-Path -LiteralPath (Join-Path $root 'node-v24.16.0-LICENSE.txt'))) {
    throw 'The pinned Node.js license file is missing.'
}

$versionFile = Join-Path $root 'node-version.txt'
[IO.File]::WriteAllText($versionFile, '24.16.0' + [Environment]::NewLine, [Text.Encoding]::ASCII)

if ($DownloadRuntime) {
    & (Join-Path $root 'Get-MihomoRuntime.ps1')
}

Write-Host "Prepared source assets under $root"
