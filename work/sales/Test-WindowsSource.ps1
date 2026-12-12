[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('claudeenv-acceptance-' + [Guid]::NewGuid().ToString('N'))
$node = (Get-Command node.exe -ErrorAction Stop).Source
$nodeVersion = (& $node --version).Trim()
if ($nodeVersion -ne 'v24.16.0') {
    throw "Node.js 24.16.0 is required. Found $nodeVersion."
}

New-Item -ItemType Directory -Path $testRoot | Out-Null

function Invoke-CheckedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE."
    }
}

try {
    & (Join-Path $root 'Prepare-Source.ps1') -DownloadRuntime

    foreach ($scriptPath in @((Join-Path $root 'Test-CustomerReadiness.ps1'), (Join-Path $root 'Build-CustomerPackage.ps1'), (Join-Path $root 'Test-CustomerPackage.ps1'))) {
        [void][scriptblock]::Create([IO.File]::ReadAllText($scriptPath))
    }
    Write-Host 'Customer deployment script syntax=PASS'

    $productionClient = Join-Path $testRoot 'ClaudeEnv-ProductionBuildFixture.exe'
    $licenseOrigin = 'https://license.example.invalid/'
    Invoke-CheckedProcess -Executable 'powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'build.ps1'),
        '-LicenseUrl', $licenseOrigin, '-PrivateRuntime', '-Output', $productionClient
    )
    $clientImage = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($productionClient))
    $clientResources = $clientImage.GetManifestResourceNames()
    foreach ($resource in @('license-origin', 'private-mihomo.zip', 'private-mihomo-LICENSE.txt')) {
        if ($resource -notin $clientResources) { throw "Production client resource is missing: $resource" }
    }
    if ('trial-policy' -in $clientResources -or 'local-demo' -in $clientResources) {
        throw 'Production client contains test authorization resources.'
    }
    $originReader = [IO.StreamReader]::new($clientImage.GetManifestResourceStream('license-origin'))
    try {
        if ($originReader.ReadToEnd() -cne $licenseOrigin) { throw 'Production authorization origin differs from the requested HTTPS origin.' }
    }
    finally { $originReader.Dispose() }
    Write-Host 'Production private runtime build fixture=PASS'

    $packageFixture = Join-Path $testRoot 'customer-package-fixture'
    New-Item -ItemType Directory -Path $packageFixture | Out-Null
    $packageFixtureFiles = @(
        'ClaudeEnv-Windows.exe', 'ClaudeEnvProtection.exe', 'ClaudeEnvProtectionSetup.exe',
        'ClaudeEnvBroker.exe', 'ClaudeEnvAdapter.exe', 'INSTALL.md',
        'Install-ClaudeEnv.cmd', 'Restore-ClaudeEnv.cmd', 'THIRD_PARTY_NOTICES.md'
    )
    foreach ($fileName in $packageFixtureFiles) {
        [IO.File]::WriteAllText((Join-Path $packageFixture $fileName), "fixture-$fileName")
    }
    $fixtureHashes = foreach ($fileName in $packageFixtureFiles) {
        $digest = (Get-FileHash -LiteralPath (Join-Path $packageFixture $fileName) -Algorithm SHA256).Hash.ToLowerInvariant()
        "$digest  $fileName"
    }
    [IO.File]::WriteAllLines((Join-Path $packageFixture 'SHA256SUMS.txt'), $fixtureHashes, [Text.Encoding]::ASCII)
    $fixtureManifest = [ordered]@{ package = 'ClaudeEnv package fixture'; files = $packageFixtureFiles }
    $fixtureManifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $packageFixture 'package.json') -Encoding UTF8
    Invoke-CheckedProcess -Executable 'powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'Test-CustomerPackage.ps1'),
        '-PackageDirectory', $packageFixture
    )
    [IO.File]::WriteAllText((Join-Path $packageFixture 'unexpected.bin'), 'unexpected package file')
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Test-CustomerPackage.ps1') -PackageDirectory $packageFixture -Json | Out-Null
    if ($LASTEXITCODE -ne 2) { throw "Customer package tamper fixture returned unexpected exit code $LASTEXITCODE." }
    Write-Host 'Customer package integrity fixture=PASS'

    $nodeTests = Get-ChildItem -LiteralPath $root -File -Filter '*.test.mjs' |
        ForEach-Object { $_.FullName }
    Invoke-CheckedProcess -Executable $node -Arguments (@('--test') + $nodeTests)

    $activationScript = Join-Path $root 'client-activation.integration.mjs'
    $activationScriptText = [IO.File]::ReadAllText($activationScript)
    if (!$activationScriptText.Contains('client.stdin.write(issued.card') -or
        !$activationScriptText.Contains('Displayed client ID does not match the database')) {
        throw 'The local UI activation integration checks are missing.'
    }

    $clientPreview = Join-Path $testRoot 'ClaudeEnv-Preview.exe'
    $clientTests = Join-Path $testRoot 'ClaudeEnv-ClientTests.exe'
    $protectionServicePreview = Join-Path $testRoot 'ClaudeEnvProtection.exe'
    $protectionBrokerPreview = Join-Path $testRoot 'ClaudeEnvBroker.exe'
    $protectionAdapterPreview = Join-Path $testRoot 'ClaudeEnvAdapter.exe'
    Invoke-CheckedProcess -Executable 'powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'build.ps1'),
        '-StandaloneTrial', '-PrivateRuntimePreview', '-Output', $clientPreview, '-TestsOutput', $clientTests,
         '-ProtectionServiceOutput', $protectionServicePreview,
         '-ProtectionBrokerOutput', $protectionBrokerPreview,
         '-ProtectionAdapterOutput', $protectionAdapterPreview
    )
    if (!(Test-Path -LiteralPath $protectionServicePreview -PathType Leaf)) {
        throw 'The ClaudeEnv protection service executable was not built as a complete Windows service image.'
    }
    foreach ($runtimeImage in @($protectionBrokerPreview, $protectionAdapterPreview)) {
        if (!(Test-Path -LiteralPath $runtimeImage -PathType Leaf)) {
            throw "The protected runtime image was not built: $runtimeImage"
        }
    }

    foreach ($mode in @('--protected-host-protocol', '--adapter-tunnel-protocol', '--protected-relay-tunnel', '--protection-service-control', '--protection-service-run', '--protection-service-runtime', '--protection-broker-launch', '--protection-appcontainer-launch', '--protection-broker-orchestration', '--protection-broker-session-adapter', '--protection-service-deployment', '--protected-claude-launch', '--protected-connect-parser',
            '--protected-connect-listener', '--protected-wfp-policy', '--protected-control-pipe', '--protection-service-install',
            '--protection-service-lifecycle', '--protection-service-recovery')) {
        Write-Host "Running Windows client fixture $mode"
        Invoke-CheckedProcess -Executable $clientTests -Arguments @($mode)
    }
    Write-Host 'Running Windows browser probe fixture'
    Invoke-CheckedProcess -Executable $clientTests -Arguments @('--browser-probe-fixture')
    Write-Host 'Running Windows service image fixture'
    Invoke-CheckedProcess -Executable $clientTests -Arguments @('--protection-service-host', $protectionServicePreview)

    $policy = Join-Path $root 'policy.json'
    foreach ($mode in @('', 'standalone-core', 'private-runtime', 'managed-claude')) {
        $arguments = @($policy)
        if ($mode) { $arguments += $mode }
        Write-Host "Running Windows client mode $mode"
        Invoke-CheckedProcess -Executable $clientTests -Arguments $arguments
    }

    Write-Host 'Running Windows client mode isolated-registry-environment'
    Invoke-CheckedProcess -Executable $clientTests -Arguments @('--windows-registry-proxy-environment')

    if (Get-Command claude.exe -ErrorAction SilentlyContinue) {
        Write-Host 'Running Windows client mode native-claude-version'
        Invoke-CheckedProcess -Executable $clientTests -Arguments @($policy, 'native-claude-version')
    }
    else {
        Write-Host 'CLAUDE_NATIVE_VERSION=SKIPPED (Claude Code is not installed on this test runner)'
    }

    $nodeLicense = Join-Path $root 'node-v24.16.0-LICENSE.txt'
    $licenseServer = Join-Path $testRoot 'ClaudeEnv-LicenseServer.exe'
    $adminTests = Join-Path $testRoot 'ClaudeEnv-AdminTests.exe'
    Invoke-CheckedProcess -Executable 'powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'build-admin.ps1'),
        '-NodeLicense', $nodeLicense, '-Output', $licenseServer, '-TestsOutput', $adminTests
    )

    $adminTestData = Join-Path $testRoot 'admin-test'
    Invoke-CheckedProcess -Executable $adminTests -Arguments @($adminTestData)

    if (Get-Command signtool.exe -ErrorAction SilentlyContinue) {
        $signature = Get-AuthenticodeSignature -LiteralPath $licenseServer
        if ($signature.Status -ne 'Valid') {
            throw 'The temporary license server build has an invalid Authenticode signature.'
        }
    }

    $portProbe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $portProbe.Start()
    $demoPort = $portProbe.LocalEndpoint.Port
    $portProbe.Stop()

    $demoTests = Join-Path $testRoot 'ClaudeEnv-DemoClientTests.exe'
    Invoke-CheckedProcess -Executable 'powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'build.ps1'),
        '-LocalDemo', '-DemoPort', $demoPort, '-Output', (Join-Path $testRoot 'ClaudeEnv-Demo.exe'),
        '-TestsOutput', $demoTests
    )

    $activationRoot = Join-Path $testRoot 'activation'
    New-Item -ItemType Directory -Path $activationRoot | Out-Null
    foreach ($fileName in @('admin-worker.mjs', 'license.mjs', 'policy.json', 'client-activation.integration.mjs')) {
        Copy-Item -LiteralPath (Join-Path $root $fileName) -Destination $activationRoot
    }
    Copy-Item -LiteralPath $demoTests -Destination (Join-Path $activationRoot 'client-activation-tests.exe')
    Invoke-CheckedProcess -Executable $node -Arguments @(
        (Join-Path $activationRoot 'client-activation.integration.mjs'), [string]$demoPort
    )

    Write-Host 'Windows source verification passed.'
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
