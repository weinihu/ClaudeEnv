$ErrorActionPreference = 'Stop'

$runtimeDirectory = Join-Path $PSScriptRoot 'runtime'
New-Item -ItemType Directory -Path $runtimeDirectory -Force | Out-Null

$assets = @(
    @{
        Name = 'mihomo-windows-amd64-v1.19.34.zip'
        Uri = 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v1.19.34.zip'
        Sha256 = 'F6B855DE8722781CAEA62686F0301F89625FC558D48C1103FFDD98DAD7F7F488'
    },
    @{
        Name = 'mihomo-windows-amd64-compatible-v1.19.34.zip'
        Uri = 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-compatible-v1.19.34.zip'
        Sha256 = 'CD6738D4648CC1A5F48049A1343B697AB510889D648F045C5C780FC1AB443A79'
    }
)

foreach ($asset in $assets) {
    $destination = Join-Path $runtimeDirectory $asset.Name
    $matches = (Test-Path -LiteralPath $destination) -and
        ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -eq $asset.Sha256)
    if ($matches) {
        Write-Host "$($asset.Name): verified"
        continue
    }

    $temporary = "$destination.download"
    try {
        Invoke-WebRequest -Uri $asset.Uri -OutFile $temporary -UseBasicParsing
        $actualHash = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash
        if ($actualHash -ne $asset.Sha256) {
            throw "SHA-256 verification failed for $($asset.Name)."
        }
        Move-Item -LiteralPath $temporary -Destination $destination -Force
        Write-Host "$($asset.Name): downloaded and verified"
    }
    finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary -Force
        }
    }
}
