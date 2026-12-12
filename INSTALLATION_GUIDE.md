# Install and start on Windows

Use the [fresh-clone instructions](INSTALLATION.md) for Python 3.12, the backend virtual environment and frontend dependencies. Open two PowerShell terminals at the repository root. In the first, run:

~~~powershell
$env:QFIDS_DB_PATH = Join-Path $env:LOCALAPPDATA ("QFIDS\viva-" + [guid]::NewGuid() + ".sqlite3")
.\start_backend.ps1
~~~

In the second run `.\start_frontend.ps1` and open `http://127.0.0.1:5173`. The first launcher prompts for the operator key. For a restart, reuse the first terminal and rerun only the launcher.

## Optional Windows capture

The validation machine returned service error 1060 and Scapy reported no provider. To enable capture with the machine owner's approval, open the official download page and manually run its signed installer. Follow the installer's reboot instructions. [Npcap installation guide](https://npcap.com/guide/npcap-users-guide.html)

~~~powershell
Start-Process 'https://npcap.com/#download'
# After manual installation, from the repository root:
sc.exe query npcap
.\backend\venv\Scripts\python.exe -B -c "from scapy.all import conf; print('Capture provider loaded:', conf.use_pcap)"
~~~

Restart the backend. In Live Monitoring choose channel A, select the authorized loopback adapter if it is listed, confirm permission and start capture. With the backend running, issue ordinary local requests:

~~~powershell
1..40 | ForEach-Object { Invoke-RestMethod 'http://127.0.0.1:8000/' | Out-Null; Start-Sleep -Milliseconds 250 }
~~~

Check the capture packet count, channel source, changing samples and a filled fingerprint window. Record the interface, timestamps and observations before claiming an end-to-end pass. Stop capture using the dashboard. If no eligible loopback adapter appears, verify permission and select only an interface you are authorized to monitor.
