$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$node = (Get-Command node -ErrorAction Stop).Source
$version = [int]((& $node -p "process.versions.node.split('.')[0]").Trim())
if ($version -lt 24) { throw 'Node.js 24 or later is required.' }
$project = Split-Path (Split-Path $root -Parent) -Parent
$delivery = Join-Path $project 'outputs'
$databaseFolder = Join-Path $env:LOCALAPPDATA 'NetworkSettings-Claude-Sales'
$database = Join-Path $databaseFolder 'local-demo.sqlite'
$admin = Join-Path $root 'manage.mjs'
$client = Join-Path $delivery 'NetworkSettings-Claude-Client-v2.4.exe'
if (!(Test-Path -LiteralPath $client)) { throw 'Build outputs\NetworkSettings-Claude-Client-v2.4.exe first.' }
New-Item -ItemType Directory -Force -Path $databaseFolder | Out-Null
& $node $admin issue $database 'local demo'
if ($LASTEXITCODE -ne 0) { throw 'Unable to issue a local demo card.' }
Write-Host 'Open outputs\NetworkSettings-Claude-Client-v2.4.exe and enter the CARD above.'
Write-Host 'Keep this window open during the demo. Press Ctrl+C to stop the server.'
& $node $admin serve $database 9356
exit $LASTEXITCODE
