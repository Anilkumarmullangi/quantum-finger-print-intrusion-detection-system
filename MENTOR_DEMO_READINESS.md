# Mentor rehearsal

Use [the 13-minute script](VIVA_PREPARATION/DEMONSTRATION_SCRIPT.md). It covers introduction and architecture (2 minutes), login and four traces (1), local anomaly and fingerprint (2), investigation and restart (3), reconstructed dataset (1), simulated BB84 and HQNN (3), and limitations (1). After a successful HQNN decryption, select **Tamper ciphertext before decrypt** and show the rejection. Live capture is optional.

From the project root use two Windows PowerShell terminals. In the backend terminal select a dedicated persistent demo database. For a clean first rehearsal choose an unused filename. Keep that filename for the restart.

~~~powershell
$env:QFIDS_DB_PATH = Join-Path $env:LOCALAPPDATA 'QFIDS\mentor-demo.sqlite3'
.\start_backend.ps1
~~~

In the frontend terminal:

~~~powershell
.\start_frontend.ps1
~~~

Open http://127.0.0.1:5173. Wait until channel A is ACTIVE before submitting the controlled scenario. A visible trace alone does not guarantee readiness. Use Ctrl+C in the backend terminal and rerun the same launcher there to show recovery. Stop both terminals with Ctrl+C. The operator dashboard works with installed local dependencies. The separate customer portal references CDN scripts and may need internet access.
