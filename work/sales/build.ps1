[CmdletBinding(DefaultParameterSetName = 'Production')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Production')]
    [uri]$LicenseUrl,
    [Parameter(Mandatory = $true, ParameterSetName = 'Demo')]
    [switch]$LocalDemo,
    [Parameter(Mandatory = $true, ParameterSetName = 'StandaloneTrial')]
    [switch]$StandaloneTrial,
    [ValidateRange(1, 65535)]
    [int]$DemoPort = 9356,
    [string]$Output = (Join-Path $PSScriptRoot 'NetworkSettings-Claude-Sales.exe'),
    [string]$TestsOutput,
    [switch]$PrivateRuntimePreview
)
$ErrorActionPreference = 'Stop'
if ($PrivateRuntimePreview -and (!$PSBoundParameters.ContainsKey('Output') -or $PSCmdlet.ParameterSetName -eq 'Production')) {
    throw 'The internal private runtime preview requires an explicit output path and -StandaloneTrial or -LocalDemo.'
}
if ($LocalDemo) { $LicenseUrl = [uri]"http://127.0.0.1:$DemoPort/" }
if (!$StandaloneTrial -and (!$LicenseUrl.IsAbsoluteUri -or (!$LocalDemo -and ($LicenseUrl.Scheme -ne 'https' -or $LicenseUrl.IsLoopback)) -or
    $LicenseUrl.AbsolutePath -ne '/' -or $LicenseUrl.UserInfo -or $LicenseUrl.Fragment -or $LicenseUrl.Query)) {
    throw 'Use an HTTPS origin, or explicitly select -StandaloneTrial or -LocalDemo.'
}
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path $compiler)) { throw 'The .NET Framework 4.8 compiler is required.' }
$root = $PSScriptRoot
$lib = Join-Path $root 'lib'
if (!(Test-Path $lib)) { $lib = Split-Path -Parent $root }
$logo = Join-Path $lib 'NetworkSettings-logo.png'
$originFile = $null
try {
    $shared = @('/nologo', '/codepage:65001', '/optimize+', '/r:System.Web.Extensions.dll',
        '/r:System.Security.dll', '/r:System.Windows.Forms.dll', '/r:System.Drawing.dll', '/r:System.Management.dll', '/r:System.IO.Compression.dll', '/r:Microsoft.VisualBasic.dll', "/r:$lib\YamlDotNet.dll",
        "/resource:$lib\YamlDotNet.dll,YamlDotNet.dll",
        "/resource:$lib\YamlDotNet-license.txt,YamlDotNet-LICENSE.txt",
        "/resource:$logo,NetworkSettings-logo.png", "/win32icon:$lib\NetworkSettings.ico")
    if ($StandaloneTrial) {
        $shared += "/resource:$root\policy.json,trial-policy"
    } else {
        $originFile = [IO.Path]::GetTempFileName()
        [IO.File]::WriteAllText($originFile, $LicenseUrl.AbsoluteUri, [Text.Encoding]::ASCII)
        $shared += "/resource:$originFile,license-origin"
        if ($LocalDemo) { $shared += "/resource:$originFile,local-demo" }
    }
    if ($PrivateRuntimePreview) {
        $previewRuntime = Join-Path $root 'runtime\mihomo-windows-amd64-compatible-v1.19.34.zip'
        $previewLicense = Join-Path $root 'runtime\LICENSE.txt'
        if (!(Test-Path -LiteralPath $previewRuntime) -or !(Test-Path -LiteralPath $previewLicense)) {
            throw 'The compatible pinned Mihomo archive and license are required for the private runtime preview.'
        }
        $shared += @('/define:PRIVATE_RUNTIME_PREVIEW', '/platform:x64',
            "/resource:$previewRuntime,private-mihomo.zip", "/resource:$previewLicense,private-mihomo-LICENSE.txt")
    }
    $sources = @("$root\LicenseClient.cs", "$root\ClaudeProxyEnvironment.cs", "$root\ClashVergeLauncher.cs", "$root\CommercialRouting.cs", "$root\SalesWindow.cs", "$root\GuardedSession.cs",
        "$root\PrivateMihomoRuntime.cs", "$root\ManagedProcessJob.cs", "$root\ManagedClaudeSession.cs", "$root\ClaudeCodeLauncher.cs",
        "$root\DesktopTheme.cs", "$root\StaticProxyCheck.cs", "$root\ClaudeCleanup.cs", "$root\RunActivityView.cs", "$root\ProtectedHostProtocol.cs", "$root\AdapterTunnelProtocol.cs", "$root\ProtectedHttpConnectAdapter.cs", "$root\WindowsWfpPolicySession.cs",
        "$root\ProtectionPipeServer.cs", "$root\ProtectionPipePeerIdentity.cs", "$root\ProtectionPipeAuthenticator.cs",
        "$root\ProtectionHostMessage.cs", "$root\ProtectionDisconnectCoordinator.cs",
        "$lib\Mihomo.cs", "$lib\ProxyChain.cs", "$lib\SecureDnsProxy.cs", "$lib\BrowserSettings.cs")
    & $compiler @shared /target:winexe "/out:$Output" @sources
    if ($LASTEXITCODE -ne 0) { throw 'Client compilation failed.' }
    if ($TestsOutput) {
        $mihomoRuntime = Join-Path $root 'runtime\mihomo-windows-amd64-v1.19.34.zip'
        $mihomoLicense = Join-Path $root 'runtime\LICENSE.txt'
        if (!(Test-Path -LiteralPath $mihomoRuntime) -or !(Test-Path -LiteralPath $mihomoLicense)) {
            throw 'The pinned Mihomo runtime archive and license are required for the standalone-core test.'
        }
        $testShared = @($shared) + @(
            "/resource:$mihomoRuntime,mihomo-runtime.zip", "/resource:$mihomoLicense,mihomo-runtime-LICENSE.txt")
        & $compiler @testShared '/define:PROTECTION_SERVICE_INSTALL_TESTS' /main:SalesTests "/out:$TestsOutput" @sources "$root\SalesTests.cs" "$root\ManagedClaudeSessionTests.cs" "$root\WindowsWfpPolicySessionTests.cs" "$root\ProtectionControlTests.cs" "$root\ProtectionServiceInstallTests.cs" "$lib\BrowserProbe.cs"
        if ($LASTEXITCODE -ne 0) { throw 'Test compilation failed.' }
    }
} finally {
    if ($originFile) { Remove-Item -LiteralPath $originFile -ErrorAction SilentlyContinue }
}
Get-Item -LiteralPath $Output
