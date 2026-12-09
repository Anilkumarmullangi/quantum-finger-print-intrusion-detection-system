# A 13-minute viva demonstration

## Before the panel arrives

Use the integrated checkout below. Install once using [the installation guide](../INSTALLATION.md). In terminal A create a fresh, isolated demo database path for this rehearsal. Keep terminal A open through the restart; its environment holds the database path and bootstrap credential.

~~~powershell
Set-Location 'C:\Users\mulla\Downloads\Quantum-Fingerprint-Intrusion-Detection\backend'
$env:QFIDS_DB_PATH = Join-Path $env:LOCALAPPDATA ("QFIDS\viva-" + [guid]::NewGuid() + ".sqlite3")
$env:QFIDS_OPERATOR_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Choose a demo key of at least 24 characters' -AsSecureString)).Password
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
~~~

In terminal B:

~~~powershell
Set-Location 'C:\Users\mulla\Downloads\Quantum-Fingerprint-Intrusion-Detection\frontend'
npm run dev -- --host 127.0.0.1
~~~

Open the 127.0.0.1 address printed by Vite. Use a third PowerShell terminal C for the local scenario. Its session cookie is independent of the browser login.

## Rehearsal clock

| Time | Action | What to say or verify |
|---|---|---|
| 0:00–1:00 | Introduce the problem | “A channel may deviate from its usual behaviour before we know the cause. We study those deviations.” |
| 1:00–2:00 | Show the architecture diagram | Follow one sample through a window, forest, backend message and dashboard. |
| 2:00–3:00 | Sign in through the browser | Show Stream live, four channel traces and the simulated source labels. Wait for channel A to report ACTIVE before submitting the scenario. |
| 3:00–4:00 | Use terminal C commands below | Explain that replace changes a local software generator. The documentation-range IP identifies the scenario. |
| 4:00–5:15 | Open Fingerprint Analysis and Live Monitoring | Read the actual score, threshold and feature departures; a rolling window needs observations. |
| 5:15–6:30 | Open Incident Management | Find the 192.0.2.8 incident, write down its ID and choose Mark investigated. Show its recorded action. |
| 6:30–7:45 | In terminal A press Ctrl+C, wait for shutdown, rerun only the Uvicorn line | Wait for reconnection, reopen the same ID and verify the investigation. Starting a new database would invalidate this demonstration. |
| 7:45–9:00 | Dataset & Experiments, bundled sample, seed 42 | Read actual counts. Expected on the recorded software stack: 420 train, 810 test, 630 TP, 11 FP. Explain 11/180 benign flows flagged. |
| 9:00–10:45 | Quantum Security → BB84 experiment | Use seed 42, 1000 pulses, noise 0.015. Compare interception 0 and 1. Read errors/revealed directly. Optional: export and reopen using the same separate passphrase of at least 12 characters. |
| 10:45–12:00 | Set channel A to BB84 mode, then open the HQNN panel | Enter a harmless message such as “viva demo”. Show ciphertext and recovered text, then enable the tamper checkbox and show rejection. Explain that each encryption starts a private simulated exchange. The separate seeded BB84 report supplies statistics only. |
| 12:00–13:00 | Close with the measured trade-off | The combined BB84 rule missed more positive batches than the forest. Hardware capture and an independent network dataset are next validation steps. |

## Terminal C, local controlled anomaly

~~~powershell
$base = 'http://127.0.0.1:8000'
$key = [System.Net.NetworkCredential]::new('', (Read-Host 'Same demo operator key' -AsSecureString)).Password
Invoke-RestMethod "$base/api/operator/login" -Method Post -ContentType 'application/json' -Body (@{key=$key} | ConvertTo-Json) -SessionVariable demo
Remove-Variable key
Invoke-RestMethod "$base/api/attack" -Method Post -WebSession $demo -ContentType 'application/json' -Body (@{channel_id='ch-a';attack_type='replace';attacker_ip='192.0.2.8'} | ConvertTo-Json)
~~~

If an incident takes time, inspect the channel’s state and live score. A request acknowledgement alone proves only that the scenario was submitted. A 401 means sign in again. A disconnected dashboard warrants checking the backend terminal and Vite proxy. If capture is unavailable, show the capability status. Keep saved benchmark results clearly labelled when using them as a fallback.
