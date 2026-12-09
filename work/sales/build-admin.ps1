param(
    [Parameter(Mandatory = $true)][string]$NodeLicense,
    [string]$Output = (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'outputs\NetworkSettings-LicenseServer.exe'),
    [string]$TestsOutput
)
$ErrorActionPreference = 'Stop'
$node = (Get-Command node.exe).Source
$nodeHash = (Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash
if ($nodeHash -ne 'B3094D0B49F9AD602262A9921551737BB97637C05DD357A06AE98188D7290AA3') {
    throw 'Expected official Node.js 24.16.0 Windows x64 executable.'
}
$NodeLicense = (Resolve-Path -LiteralPath $NodeLicense).Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$repositoryAssets = Join-Path $PSScriptRoot 'lib'
foreach ($assetName in @('NetworkSettings.ico', 'NetworkSettings-logo.png')) {
    if (!(Test-Path -LiteralPath (Join-Path $repositoryAssets $assetName))) {
        throw "Required repository asset is missing: $assetName"
    }
}
$runtime = Join-Path $PSScriptRoot 'admin-node.exe.gz'
if (!(Test-Path -LiteralPath $runtime)) {
    $inputStream = [IO.File]::OpenRead($node)
    $outputStream = [IO.File]::Create($runtime)
    try {
        $compressor = [IO.Compression.GZipStream]::new($outputStream, [IO.Compression.CompressionLevel]::Optimal)
        try { $inputStream.CopyTo($compressor) } finally { $compressor.Dispose() }
    } finally { $inputStream.Dispose(); $outputStream.Dispose() }
}
$common = @('/nologo','/codepage:65001','/optimize+','/platform:x64','/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll','/r:System.Web.Extensions.dll', '/r:System.IO.Compression.dll', '/r:System.Security.dll',
    "/win32icon:$repositoryAssets\NetworkSettings.ico", "/resource:$repositoryAssets\NetworkSettings-logo.png,logo",
    "/resource:$runtime,node.exe.gz", "/resource:$NodeLicense,node-license.txt")
foreach ($asset in @('admin-worker.mjs','license.mjs','policy.json')) {
    $common += "/resource:$PSScriptRoot\$asset,$asset"
}
$sources = @("$PSScriptRoot\AdminRuntime.cs","$PSScriptRoot\AdminWindow.cs","$PSScriptRoot\DesktopTheme.cs")
& $compiler @common /target:winexe "/out:$Output" @sources
if ($LASTEXITCODE -ne 0) { throw 'Server EXE compilation failed.' }
if ($TestsOutput) {
    & $compiler @common /main:AdminTests "/out:$TestsOutput" @sources "$PSScriptRoot\AdminTests.cs"
    if ($LASTEXITCODE -ne 0) { throw 'Server test compilation failed.' }
}
Get-Item -LiteralPath $Output
