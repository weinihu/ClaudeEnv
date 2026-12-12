$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:CLAUDEENV_GITHUB_RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This fixture uses a temporary trusted signing certificate in a disposable GitHub-hosted Windows VM.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The VM must run with an administrator token to install the protection service.'
}
$serviceName = 'ClaudeEnvProtection'
$installRoot = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'ClaudeEnv'
if ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $installRoot)) {
    throw 'The VM already has ClaudeEnv system files or a service.'
}

$fixtureName = 'ClaudeEnv package fixture ' + [Guid]::NewGuid().ToString('N')
$fixtureRoot = Join-Path $env:RUNNER_TEMP $fixtureName
$packagePath = Join-Path $fixtureRoot 'Customer package'
$expandedPath = Join-Path $fixtureRoot "Client's package"
$setup = Join-Path $expandedPath 'ClaudeEnvProtectionSetup.exe'
$certificate = $null
$attemptedInstall = $false
function Invoke-CheckedSetup([string]$Action) {
    & $setup $Action
    if ($LASTEXITCODE -ne 0) { throw "Setup $Action failed with exit code $LASTEXITCODE." }
}

New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
try {
    $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$fixtureName" `
        -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1)
    $rootStore = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
    try {
        $rootStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $rootStore.Add($certificate)
    }
    finally { $rootStore.Dispose() }

    & (Join-Path $PSScriptRoot 'Build-CustomerPackage.ps1') -LicenseUrl 'https://license.example.invalid/' `
        -PublisherThumbprint $certificate.Thumbprint -OutputDirectory $packagePath
    Expand-Archive -LiteralPath (Join-Path $fixtureRoot 'Customer package.zip') -DestinationPath $expandedPath
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-CustomerPackage.ps1') `
        -PackageDirectory $expandedPath -ExpectedPublisherThumbprint $certificate.Thumbprint
    if ($LASTEXITCODE -ne 0) { throw 'The extracted package failed signature or integrity verification.' }

    $attemptedInstall = $true
    Invoke-CheckedSetup 'install-protection-service'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-CustomerReadiness.ps1') `
        -Socks5Url 'socks5://127.0.0.1:1080' -ExpectedPublisherThumbprint $certificate.Thumbprint -SkipNetworkProbe
    if ($LASTEXITCODE -ne 0) { throw 'The installed protection service did not pass readiness checks.' }

    Stop-Service -Name $serviceName
    Invoke-CheckedSetup 'install-protection-service'
    $clientPath = Join-Path $expandedPath 'ClaudeEnv-Windows.exe'
    $client = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($clientPath))
    $verifier = $client.GetType('ProtectionServiceDeployment', $true).GetMethod('RequireRunningProcess',
        [Reflection.BindingFlags]'NonPublic, Static', $null, [Type[]]@(), $null)
    if ([int]$verifier.Invoke($null, @()) -le 0) { throw 'The customer client did not identify the installed service.' }

    foreach ($attempt in 1, 2) {
        & (Join-Path $expandedPath 'Restore-ClaudeEnv.cmd')
        if ($LASTEXITCODE -ne 0) { throw "The packaged restore entry failed on attempt $attempt." }
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            throw 'The restore entry left the protection service installed.'
        }
        foreach ($name in @('ClaudeEnvProtection.exe', 'ClaudeEnvBroker.exe', 'ClaudeEnvAdapter.exe', 'ClaudeEnvBroker.sha256', 'ClaudeEnvAdapter.sha256')) {
            if (Test-Path -LiteralPath (Join-Path $installRoot $name)) { throw "The restore entry left $name installed." }
        }
    }
    $attemptedInstall = $false
    Write-Output 'WINDOWS_SIGNED_CUSTOMER_PACKAGE_INSTALL_AND_RESTORE=PASS'
}
finally {
    try {
        if ($attemptedInstall) { Invoke-CheckedSetup 'remove-protection-service' }
    }
    finally {
        if ($certificate) {
            Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($certificate.Thumbprint)" -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey
            $certificate.Dispose()
        }
    }
}
