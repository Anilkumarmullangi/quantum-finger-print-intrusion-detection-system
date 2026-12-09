param([int]$Port=8000)
$ErrorActionPreference='Stop'
Push-Location (Join-Path $PSScriptRoot backend)
try {
    $python = '.\venv\Scripts\python.exe'
    if (!(Test-Path $python)) { throw 'Create backend\venv using INSTALLATION.md first.' }
    & $python -B -c 'import fastapi, uvicorn, cryptography, sklearn, scipy, multipart'
    if ($LASTEXITCODE) { throw 'Install backend requirements in the project virtual environment.' }
    if (!$env:QFIDS_OPERATOR_KEY) {
        $env:QFIDS_OPERATOR_KEY=[Net.NetworkCredential]::new('',(Read-Host 'Existing operator password or new bootstrap key (24+ characters)' -AsSecureString)).Password
    }
    if ($env:QFIDS_OPERATOR_KEY.Length -lt 24) {throw 'Operator bootstrap key requires 24 characters.'}
    & $python -m uvicorn main:app --host 127.0.0.1 --port $Port
    exit $LASTEXITCODE
} finally { Pop-Location }
