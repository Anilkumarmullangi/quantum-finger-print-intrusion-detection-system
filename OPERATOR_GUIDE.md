# Local operator workspace
From the backend folder, use PowerShell to choose a secret of at least 24 characters, then launch the localhost service in the same shell:

~~~powershell
$env:QFIDS_OPERATOR_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Operator key' -AsSecureString)).Password
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
~~~

Open the Vite dashboard and sign in with that key. Use the same hostname for the dashboard and backend demo console so the browser can use the same session cookie. Unset or short keys disable operator login. A session lasts one hour or until logout or restart. This phase supplies a single local operator role. Customer portal routes keep their existing separate identity model.

Incident Management shows source mode, timestamp, score-based severity, response steps and investigation status. High severity starts at 0.85; other confirmed incidents are medium. Stop channel pauses the application monitor; reset the channel to resume. Diversion and blocking target controlled simulation identities in the three IPv4 documentation ranges. Diversion removes an existing test block and directs subsequent demo requests to local decoy responses. Raising an alert writes an operations event. The application keeps incident and audit history in process memory. The audit retains the most recent 1,000 entries; restarting clears them. Use localhost for this HTTP-only demo.
