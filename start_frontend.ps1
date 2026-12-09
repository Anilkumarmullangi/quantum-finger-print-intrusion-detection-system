param([int]$Port=5173,[int]$BackendPort=8000)
$ErrorActionPreference='Stop'
Push-Location (Join-Path $PSScriptRoot frontend)
try {
    if (!(Get-Command node -ErrorAction SilentlyContinue)) {throw 'Install Node.js first.'}
    if (!(Test-Path 'node_modules/vite/bin/vite.js')) {throw 'Run npm ci inside frontend first.'}
    $env:QFIDS_BACKEND_PORT="$BackendPort"
    node node_modules/vite/bin/vite.js --host 127.0.0.1 --port $Port --strictPort
    exit $LASTEXITCODE
} finally { Pop-Location }
