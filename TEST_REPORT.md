# Phase 8 verification — 9 December 2026

The production frontend built with Vite 5.4.21 (53 modules). The final unittest run passed six tests in 30.708 seconds, including a headless Microsoft Edge workflow. The integration server used a temporary SQLite database, a temporary operator credential, a loopback port and the production frontend bundle on the same origin. Firebase was disabled for this local scenario.

| Check | Observed result |
|---|---|
| Statistical fingerprint and detector | Flat windows produced finite features; a shifted seeded fixture triggered ATTACK; invalid samples cleared the rolling window. |
| Dataset processing | Bundled reconstructed sample produced repeatable results, held-out confusion counts reconciled and invalid schema was rejected. |
| BB84 and HQNN | Ideal-channel simulation matched its expected error-rate bounds; inadequate samples returned no estimate. Circuit reference output, cipher round-trip, tamper and wrong-key checks passed. |
| API, WebSocket and authentication | Anonymous incident access and invalid login were denied. Operator login succeeded, the socket supplied initialization and four simulated channels, and logout revoked access. |
| Incident and frontend | The simulator generated a controlled anomaly. Edge signed in, rendered live channels, displayed the incident and marked it investigated. |
| Persistence and replay | A fresh backend process reopened the same temporary database. The reviewed incident, detection event and dataset replay selection were recovered. |
| Real capture | Hardware discovery reported no usable Windows capture provider. The unavailable-state assertion passed. Live packet acquisition and stop on a physical interface remain untested. |

The first integration run encountered a stale client connection during restart. The final harness requests graceful server shutdown, waits for exit, and tolerates transient transport failures only during its bounded startup probe.

## Repeat on Windows

From the repository root, with the project dependencies installed:

~~~powershell
Push-Location frontend
npm run build
Pop-Location
Push-Location backend
$env:QFIDS_EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
.\venv\Scripts\python.exe -B -m unittest discover -s tests -v
Pop-Location
~~~

The suite uses httpx and websockets.sync in the backend environment and Node with global WebSocket support for the browser driver. Set QFIDS_EDGE to the installed Edge executable to include the browser check. Omitting it skips that portion. The simulated scenario changes only test state and uses a reserved documentation address.
