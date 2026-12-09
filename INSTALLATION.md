# Windows installation

Use Python 3.12, Node.js 24 with npm, and Windows PowerShell. From a fresh checkout run:

~~~powershell
Set-Location 'C:\Users\mulla\Downloads\Quantum-Fingerprint-Intrusion-Detection'
py -3.12 -m venv backend\venv
.\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt httpx
Push-Location frontend
npm ci
Pop-Location
~~~

For an existing installation reuse the project virtual environment. Start the backend in the first terminal. At the prompt enter a secret of at least 24 characters for first startup, or use the existing operator credential.

~~~powershell
Set-Location 'C:\Users\mulla\Downloads\Quantum-Fingerprint-Intrusion-Detection\backend'
$env:QFIDS_OPERATOR_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Operator key' -AsSecureString)).Password
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
~~~

In a second terminal start the dashboard and open the address printed by Vite.

~~~powershell
Set-Location 'C:\Users\mulla\Downloads\Quantum-Fingerprint-Intrusion-Detection\frontend'
npm run dev -- --host 127.0.0.1
~~~

Port 5173 is the default. Keep both terminals open. Stop each with Ctrl+C. The operator password verifier and incident history survive restart. See [operator storage and recovery](OPERATOR_GUIDE.md).

## Local release startup

From the repository root run `.\start_backend.ps1` and `.\start_frontend.ps1` in separate PowerShell terminals. Use Ctrl+C to stop each. See [mentor demonstration](MENTOR_DEMO_READINESS.md).
