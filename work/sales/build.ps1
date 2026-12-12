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
    [string]$ProtectionServiceOutput,
    [string]$ProtectionSetupOutput,
    [string]$ProtectionBrokerOutput,
    [string]$ProtectionAdapterOutput,
    [string]$ProtectionPublisherThumbprint,
    [Parameter(ParameterSetName = 'Production')]
    [switch]$PrivateRuntime,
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
$protectionStaging = $null
$runtimeStaging = $null
try {
    $protectionSources = @("$root\ProtectionServicePackage.cs", "$root\ProtectionServiceInstaller.cs",
        "$root\ProtectionServiceFileStore.cs", "$root\WindowsProtectionServiceOperations.cs",
        "$root\AdapterTunnelProtocol.cs", "$root\ProtectedHttpConnectAdapter.cs", "$root\ProtectionRelayTunnel.cs")
    $protectionServiceSources = @($protectionSources) + @(
        "$root\WindowsWfpPolicySession.cs", "$root\ProtectionSessionJournal.cs",
        "$root\ProtectionSessionJournalStore.cs", "$root\ProtectionServiceRecoveryCoordinator.cs",
        "$root\WindowsAppContainerProfileRecovery.cs", "$root\ProtectionService.cs",
        "$root\ProtectedHostProtocol.cs", "$root\ProtectionPipeServer.cs",
        "$root\ProtectionPipePeerIdentity.cs", "$root\ProtectionPipeAuthenticator.cs",
        "$root\ProtectionHostMessage.cs", "$root\ProtectionDisconnectCoordinator.cs",
        "$root\ProtectionServiceRunCoordinator.cs",
        "$root\ProtectionServiceRunHandler.cs", "$root\ProtectionServiceSessionHost.cs", "$root\ProtectionBrokerLaunch.cs", "$root\ProtectionAppContainerLaunch.cs", "$root\ProtectionBrokerChildOrchestration.cs", "$root\ProtectionBrokerSessionAdapter.cs", "$root\ProtectionBrokerMessage.cs", "$root\ProtectionAppContainerProfile.cs", "$root\ProtectionProductionBrokerSession.cs", "$root\ProtectionRuntimePackage.cs", "$root\ProtectionServiceControlServer.cs")

    function Build-ProtectionServiceImage {
        param([Parameter(Mandatory = $true)][string]$ServiceOutputPath)

        $serviceArguments = @('/nologo', '/codepage:65001', '/optimize+', '/platform:x64', '/target:exe',
            '/r:System.Core.dll', '/r:System.Security.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll',
            '/main:ProtectionServiceExecutable', "/out:$ServiceOutputPath")
        & $compiler @serviceArguments @protectionServiceSources
        if ($LASTEXITCODE -ne 0) { throw 'ClaudeEnv protection service compilation failed.' }
    }

    function Build-ProtectionRuntimeImages {
        param([Parameter(Mandatory = $true)][string]$BrokerPath, [Parameter(Mandatory = $true)][string]$AdapterPath)
        $runtimeArguments = @('/nologo', '/codepage:65001', '/optimize+', '/platform:x64', '/target:exe',
            '/r:System.Core.dll', '/r:System.Security.dll', '/r:System.Web.Extensions.dll')
        $brokerSources = @(
            "$root\AdapterTunnelProtocol.cs", "$root\ProtectedHttpConnectAdapter.cs", "$root\ProtectionRelayTunnel.cs",
            "$root\ProtectionDuplexStream.cs", "$root\ProtectedHostProtocol.cs", "$root\ProtectionPipePeerIdentity.cs",
            "$root\ProtectionPipeAuthenticator.cs", "$root\ProtectionHostMessage.cs", "$root\ProtectionDisconnectCoordinator.cs",
            "$root\ProtectionServiceRunCoordinator.cs", "$root\ProtectionServiceRunHandler.cs", "$root\ProtectionBrokerMessage.cs",
            "$root\ProtectionBrokerLaunch.cs", "$root\ProtectionAppContainerLaunch.cs", "$root\ProtectionBrokerChildOrchestration.cs",
            "$root\ClaudeEnvBroker.cs")
        & $compiler @runtimeArguments /main:ClaudeEnvBrokerExecutable "/out:$BrokerPath" $brokerSources
        if ($LASTEXITCODE -ne 0) { throw 'ClaudeEnv broker compilation failed.' }
        & $compiler @runtimeArguments /main:ClaudeEnvAdapterExecutable "/out:$AdapterPath" "$root\AdapterTunnelProtocol.cs" "$root\ProtectedHttpConnectAdapter.cs" "$root\ClaudeEnvAdapter.cs"
        if ($LASTEXITCODE -ne 0) { throw 'ClaudeEnv adapter compilation failed.' }
    }

    $publisher = $null
    if ($ProtectionSetupOutput) {
        if ($ProtectionPublisherThumbprint -notmatch '\A[0-9a-fA-F]{40}\z') {
            throw 'Supply the expected Authenticode publisher certificate thumbprint with -ProtectionPublisherThumbprint.'
        }
        $publisher = Get-ChildItem Cert:\CurrentUser\My,Cert:\LocalMachine\My -CodeSigningCert |
            Where-Object { $_.Thumbprint -eq $ProtectionPublisherThumbprint -and $_.HasPrivateKey } |
            Select-Object -First 1
        if (!$publisher) { throw 'The expected publisher certificate with private key is required to sign the protection service, broker, adapter, and setup helper.' }
    }

    if ($ProtectionBrokerOutput -or $ProtectionAdapterOutput -or $ProtectionSetupOutput) {
        $runtimeStaging = Join-Path ([IO.Path]::GetTempPath()) ('claudeenv-runtime-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $runtimeStaging | Out-Null
        $stagedBroker = Join-Path $runtimeStaging 'ClaudeEnvBroker.exe'
        $stagedAdapter = Join-Path $runtimeStaging 'ClaudeEnvAdapter.exe'
        Build-ProtectionRuntimeImages -BrokerPath $stagedBroker -AdapterPath $stagedAdapter
        if ($ProtectionSetupOutput) {
            foreach ($runtimeImage in @($stagedBroker, $stagedAdapter)) {
                Set-AuthenticodeSignature -FilePath $runtimeImage -Certificate $publisher -HashAlgorithm SHA256 | Out-Null
                $runtimeSignature = Get-AuthenticodeSignature -LiteralPath $runtimeImage
                if ($runtimeSignature.Status -ne 'Valid' -or $runtimeSignature.SignatureType -ne 'Authenticode' -or
                    $runtimeSignature.SignerCertificate.Thumbprint -ne $ProtectionPublisherThumbprint) {
                    throw "The protected runtime image requires a valid embedded Authenticode signature from the expected publisher: $runtimeImage"
                }
            }
        }
        if ($ProtectionBrokerOutput) { Copy-Item -LiteralPath $stagedBroker -Destination $ProtectionBrokerOutput }
        if ($ProtectionAdapterOutput) { Copy-Item -LiteralPath $stagedAdapter -Destination $ProtectionAdapterOutput }
    }

    if ($ProtectionSetupOutput) {
        $protectionStaging = Join-Path ([IO.Path]::GetTempPath()) ('claudeenv-protection-' + [Guid]::NewGuid().ToString('N'))
        $stagedService = Join-Path $protectionStaging 'ClaudeEnvProtection.exe'
        $stagedDigest = Join-Path $protectionStaging 'ClaudeEnvProtection.sha256'
        $stagedSetup = Join-Path $protectionStaging 'ClaudeEnvProtectionSetup.exe'
        New-Item -ItemType Directory -Path $protectionStaging | Out-Null
        Build-ProtectionServiceImage -ServiceOutputPath $stagedService
        Set-AuthenticodeSignature -FilePath $stagedService -Certificate $publisher -HashAlgorithm SHA256 | Out-Null
        $signature = Get-AuthenticodeSignature -LiteralPath $stagedService
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            $signature.SignerCertificate.Thumbprint -ne $ProtectionPublisherThumbprint) {
            throw 'The protection service requires a valid embedded Authenticode signature from the expected publisher.'
        }
        $digest = (Get-FileHash -LiteralPath $stagedService -Algorithm SHA256).Hash
        if ($digest -notmatch '\A[0-9a-fA-F]{64}\z') {
            throw 'The protection service image SHA-256 does not match the package manifest.'
        }
        [IO.File]::WriteAllText($stagedDigest, $digest + "`n", [Text.Encoding]::ASCII)
        $brokerDigest = (Get-FileHash -LiteralPath $stagedBroker -Algorithm SHA256).Hash
        $adapterDigest = (Get-FileHash -LiteralPath $stagedAdapter -Algorithm SHA256).Hash
        $brokerDigestFile = Join-Path $protectionStaging 'ClaudeEnvBroker.sha256'
        $adapterDigestFile = Join-Path $protectionStaging 'ClaudeEnvAdapter.sha256'
        [IO.File]::WriteAllText($brokerDigestFile, $brokerDigest + "`n", [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($adapterDigestFile, $adapterDigest + "`n", [Text.Encoding]::ASCII)
        & $compiler /nologo /codepage:65001 /optimize+ /platform:x64 /target:exe /main:ProtectionServiceSetup "/out:$stagedSetup" @protectionSources "$root\ProtectionRuntimePackage.cs" "$root\ProtectionServiceSetup.cs" "/resource:$stagedService,protection-service.exe" "/resource:$stagedDigest,protection-service.sha256" "/resource:$stagedBroker,broker-runtime.exe" "/resource:$stagedAdapter,adapter-runtime.exe" "/resource:$brokerDigestFile,broker-runtime.sha256" "/resource:$adapterDigestFile,adapter-runtime.sha256"
        if ($LASTEXITCODE -ne 0) { throw 'Protection setup helper compilation failed.' }
        Set-AuthenticodeSignature -FilePath $stagedSetup -Certificate $publisher -HashAlgorithm SHA256 | Out-Null
        $setupSignature = Get-AuthenticodeSignature -LiteralPath $stagedSetup
        if ($setupSignature.Status -ne 'Valid' -or $setupSignature.SignatureType -ne 'Authenticode' -or
            $setupSignature.SignerCertificate.Thumbprint -ne $ProtectionPublisherThumbprint) {
            throw 'The protection setup helper requires a valid embedded Authenticode signature from the expected publisher.'
        }
        if ($ProtectionServiceOutput) { Copy-Item -LiteralPath $stagedService -Destination $ProtectionServiceOutput }
        Copy-Item -LiteralPath $stagedSetup -Destination $ProtectionSetupOutput
    }
    elseif ($ProtectionServiceOutput) {
        Build-ProtectionServiceImage -ServiceOutputPath $ProtectionServiceOutput
    }

    $shared = @('/nologo', '/codepage:65001', '/optimize+', '/r:System.Web.Extensions.dll',
        '/r:System.Security.dll', '/r:System.Windows.Forms.dll', '/r:System.Drawing.dll', '/r:System.Management.dll', '/r:System.IO.Compression.dll', '/r:Microsoft.VisualBasic.dll', "/r:$lib\YamlDotNet.dll",
        "/resource:$lib\YamlDotNet.dll,YamlDotNet.dll",
        "/resource:$lib\YamlDotNet-license.txt,YamlDotNet-LICENSE.txt",
        "/resource:$logo,NetworkSettings-logo.png", "/resource:$lib\BrowserProbe.js,BrowserProbe.js",
        "/win32icon:$lib\NetworkSettings.ico")
    if ($StandaloneTrial) {
        $shared += "/resource:$root\policy.json,trial-policy"
    } else {
        $originFile = [IO.Path]::GetTempFileName()
        [IO.File]::WriteAllText($originFile, $LicenseUrl.AbsoluteUri, [Text.Encoding]::ASCII)
        $shared += "/resource:$originFile,license-origin"
        if ($LocalDemo) { $shared += "/resource:$originFile,local-demo" }
    }
    if ($PrivateRuntime -or $PrivateRuntimePreview) {
        $runtimeArchive = Join-Path $root 'runtime\mihomo-windows-amd64-compatible-v1.19.34.zip'
        $runtimeLicense = Join-Path $root 'runtime\LICENSE.txt'
        if (!(Test-Path -LiteralPath $runtimeArchive -PathType Leaf) -or !(Test-Path -LiteralPath $runtimeLicense -PathType Leaf)) {
            throw 'Run Prepare-Source.ps1 -DownloadRuntime to prepare the pinned Mihomo runtime and license.'
        }
        $expectedRuntimeHash = 'CD6738D4648CC1A5F48049A1343B697AB510889D648F045C5C780FC1AB443A79'
        if ((Get-FileHash -LiteralPath $runtimeArchive -Algorithm SHA256).Hash -ne $expectedRuntimeHash) {
            throw 'The bundled Mihomo runtime does not match the pinned SHA-256.'
        }
        $shared += @('/platform:x64', "/resource:$runtimeArchive,private-mihomo.zip",
            "/resource:$runtimeLicense,private-mihomo-LICENSE.txt")
        if ($PrivateRuntimePreview) { $shared += '/define:PRIVATE_RUNTIME_PREVIEW' }
        else { $shared += '/define:PRIVATE_RUNTIME' }
    }
    if ($ProtectionSetupOutput) {
        $shared += @("/resource:$stagedService,protection-service.exe", "/resource:$stagedDigest,protection-service.sha256")
    }
    $sources = @("$root\LicenseClient.cs", "$root\ClaudeProxyEnvironment.cs", "$root\ClashVergeLauncher.cs", "$root\CommercialRouting.cs", "$root\SalesWindow.cs", "$root\GuardedSession.cs",
        "$root\PrivateMihomoRuntime.cs", "$root\ManagedProcessJob.cs", "$root\ManagedClaudeSession.cs", "$root\ClaudeCodeLauncher.cs", "$root\ClaudeDesktopLauncher.cs",
        "$root\DesktopTheme.cs", "$root\StaticProxyCheck.cs", "$root\ClaudeCleanup.cs", "$root\RunActivityView.cs", "$root\ProtectedHostProtocol.cs", "$root\WindowsWfpPolicySession.cs",
        "$root\ProtectionPipeServer.cs", "$root\ProtectionPipePeerIdentity.cs", "$root\ProtectionPipeAuthenticator.cs",
        "$root\ProtectionHostMessage.cs", "$root\ProtectionHostClient.cs", "$root\ProtectedClaudeLauncher.cs", "$root\ProtectionServiceDeployment.cs", "$root\ProtectionDisconnectCoordinator.cs", "$root\ProtectionServiceRunCoordinator.cs",
        "$root\ProtectionSessionJournal.cs", "$root\ProtectionSessionJournalStore.cs", "$root\ProtectionServiceRecoveryCoordinator.cs",
        "$root\WindowsAppContainerProfileRecovery.cs",
        "$lib\Mihomo.cs", "$lib\ProxyChain.cs", "$lib\SecureDnsProxy.cs", "$lib\BrowserSettings.cs", "$lib\BrowserProbe.cs")
    $sources += $protectionSources
    & $compiler @shared /target:winexe "/out:$Output" @sources
    if ($LASTEXITCODE -ne 0) { throw 'Client compilation failed.' }
    if ($ProtectionSetupOutput) {
        Set-AuthenticodeSignature -FilePath $Output -Certificate $publisher -HashAlgorithm SHA256 | Out-Null
        $clientSignature = Get-AuthenticodeSignature -LiteralPath $Output
        if ($clientSignature.Status -ne 'Valid' -or $clientSignature.SignatureType -ne 'Authenticode' -or
            $clientSignature.SignerCertificate.Thumbprint -ne $ProtectionPublisherThumbprint) {
            throw 'The customer client requires a valid embedded Authenticode signature from the expected publisher.'
        }
    }
    if ($TestsOutput) {
        $mihomoRuntime = Join-Path $root 'runtime\mihomo-windows-amd64-v1.19.34.zip'
        $mihomoLicense = Join-Path $root 'runtime\LICENSE.txt'
        if (!(Test-Path -LiteralPath $mihomoRuntime) -or !(Test-Path -LiteralPath $mihomoLicense)) {
            throw 'The pinned Mihomo runtime archive and license are required for the standalone-core test.'
        }
        $testShared = @($shared) + @('/r:System.ServiceProcess.dll',
            "/resource:$mihomoRuntime,mihomo-runtime.zip", "/resource:$mihomoLicense,mihomo-runtime-LICENSE.txt")
        & $compiler @testShared '/define:PROTECTION_SERVICE_INSTALL_TESTS' /main:SalesTests "/out:$TestsOutput" @sources "$root\ProtectionService.cs" "$root\ProtectionServiceRunHandler.cs" "$root\ProtectionServiceSessionHost.cs" "$root\ProtectionBrokerLaunch.cs" "$root\ProtectionAppContainerLaunch.cs" "$root\ProtectionBrokerChildOrchestration.cs" "$root\ProtectionBrokerSessionAdapter.cs" "$root\ProtectionBrokerMessage.cs" "$root\ProtectionAppContainerProfile.cs" "$root\ProtectionProductionBrokerSession.cs" "$root\ProtectionRuntimePackage.cs" "$root\ProtectionServiceControlServer.cs" "$root\SalesTests.cs" "$root\ManagedClaudeSessionTests.cs" "$root\WindowsWfpPolicySessionTests.cs" "$root\ProtectionControlTests.cs" "$root\ProtectionServiceInstallTests.cs" "$root\ProtectionServiceLifecycleTests.cs" "$root\ProtectionServiceRecoveryTests.cs" "$root\ProtectionServiceHostTests.cs" "$root\ProtectionRelayTunnelTests.cs" "$root\ProtectionServiceControlTests.cs" "$root\ProtectionServiceRunTests.cs" "$root\ProtectionServiceRuntimeTests.cs" "$root\ProtectionBrokerLaunchTests.cs" "$root\ProtectionAppContainerLaunchTests.cs" "$root\ProtectionBrokerChildOrchestrationTests.cs" "$root\ProtectionBrokerSessionAdapterTests.cs" "$root\ProtectedClaudeLauncherTests.cs" "$root\ClaudeDesktopLauncherTests.cs" "$root\ProtectionServiceDeploymentTests.cs"
        if ($LASTEXITCODE -ne 0) { throw 'Test compilation failed.' }
    }
} finally {
    if ($originFile) { Remove-Item -LiteralPath $originFile -ErrorAction SilentlyContinue }
    if ($protectionStaging) {
        Remove-Item -LiteralPath $stagedService,$stagedDigest,$stagedSetup,$brokerDigestFile,$adapterDigestFile -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $protectionStaging -ErrorAction SilentlyContinue
    }
    if ($runtimeStaging) { Remove-Item -LiteralPath $runtimeStaging -Recurse -Force -ErrorAction SilentlyContinue }
}
Get-Item -LiteralPath $Output
