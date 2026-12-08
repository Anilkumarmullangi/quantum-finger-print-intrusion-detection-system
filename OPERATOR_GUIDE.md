# Local operator workspace
From the backend folder, use PowerShell to choose a secret of at least 24 characters, then launch the localhost service in the same shell:

~~~powershell
$env:QFIDS_OPERATOR_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Operator key' -AsSecureString)).Password
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
~~~

Open the Vite dashboard and sign in with that key. Use the same hostname for the dashboard and backend demo console so the browser can use the same session cookie. On first startup the key initializes the SQLite operator password. Later startups authenticate against its stored salted scrypt verifier. Changing the bootstrap environment variable does not change that password. Sessions expire after one hour or on logout and can survive a backend restart. This phase supplies a single local operator role. Customer portal routes keep their existing separate identity model.

Incident Management shows source mode, timestamp, score-based severity, response steps and investigation status. High severity starts at 0.85; other confirmed incidents are medium. Stop channel pauses the application monitor; reset the channel to resume. Diversion and blocking target controlled simulation identities in the three IPv4 documentation ranges. Diversion removes an existing test block and directs subsequent demo requests to local decoy responses. Raising an alert writes an operations event. SQLite stores incidents, detection events, monitoring source and pause settings, experiment reports and audit rows. The audit API displays the newest 1,000 records. Full reset intentionally clears incident and event history. Use localhost for this HTTP-only demo.

## Local storage and recovery
The default Windows database is %LOCALAPPDATA%\QFIDS\workspace.sqlite3. QFIDS_DB_PATH overrides the location. Stop the backend before copying the database and any adjacent WAL/SHM files for backup. Access to this directory should be limited to the current Windows user. Reports and operational metadata in SQLite are plaintext; password verifiers use unique salts and scrypt, and session tokens are stored as SHA-256 digests.

Register local customer accounts in /portal with an email and a password of at least 12 characters. Channels are assigned transactionally. Operator and customer sessions have separate role checks. Public demo tokens and email-only local login were retired. Firebase customer authentication remains available with an explicitly configured backend and matching client project. Existing Firestore accounts stay in that provider.

Dataset & Experiments > Saved experiments loads previous reports. Restart closes interrupted automatic response sequences and preserves their recorded steps. Dataset, CICIDS and BB84 source selections can resume. Capture, uploaded PCAP and external randomness require explicit reselection after restart. Previously volatile process history cannot be reconstructed.
