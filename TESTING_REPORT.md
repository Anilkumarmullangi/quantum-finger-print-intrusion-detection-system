# December 2026 Windows verification

Branch `final-mentor-release`, base `d671d3b`, with local changes. The original 23 backend tests passed. After the changes all 27 passed in 72.453 seconds, including the Edge workflow. Vite built 53 modules. The separate launcher rehearsal exercised both PowerShell scripts, Vite proxying and recovery after restarting the backend. Test databases were isolated from the demo database.

| Check | Observation |
|---|---|
| Streaming | Four simulated channels became active. Changing each channel individually preserved the other three modes. An overfull subscriber queue now signals reconnection. Deliberately slowing a real browser until its queue filled was outside the automated check. |
| Incidents | Four concurrent local replace scenarios produced incidents. Client-observed time to first seeing each incident was A 6.06 s, B 6.00 s, C 5.97 s and D 5.94 s. This was one run with polling. The termination and recovery check returned the selected channel to ACTIVE. |
| Access | Operator login/logout, expired operator session, rejection of customer credentials on an operator route, SQLite customer registration/login/logout and session restoration across restart were exercised. |
| Responses | Edge verified investigation, block, cancelled unblock, confirmed unblock and already-unblocked feedback. Backend tests checked persistence and recovery of stale block status. The standalone attacker console HTML loaded. The simulated challenge/response accepted a valid response and rejected a simulated MITM response. |
| Quantum | A fresh 4096-pulse private exchange supplies unrevealed agreeing bits. The code rejects QBER above 11% and too few usable bits. HKDF-SHA256 produces 32 bytes. Tests checked scope, expiry, logout, restart, wrong key and altered ciphertext. Monitoring and the reproducible BB84 experiment remain separate. |
| Live packets | Scapy imported, Windows service query returned 1060 and Scapy reported no active pcap provider. Live packet delivery remains unverified. |

## Offline flow evaluation

Seed 42, scikit-learn 1.9.1, sample SHA-256 `a3ebeea285e1feb0498ca0b626fe96405d7fe967e36872f1233d55753dddc4e5`. The evaluator checks seven measurements and distinct feature vectors, then trains a 120-tree Isolation Forest with contamination 0.04 on 420 benign flows. Test data contains the other 180 benign flows and 630 labelled attack flows. No rows were rejected. The evaluator applies no separate scaler.

| TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | False-positive rate | False-negative rate |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 630 | 11 | 169 | 0 | 98.64% | 98.28% | 100% | 99.13% | 6.11% | 0% |

The bundled reconstructed sample was the only corpus evaluated here. A rolling-window live detector and a per-flow offline evaluator have different inputs and thresholds. Only the latter produced this confusion matrix.

## Reproduce from the repository root

~~~powershell
Push-Location frontend
npm run build
Pop-Location
Push-Location backend
$env:QFIDS_EDGE = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$env:QFIDS_DB_PATH = Join-Path $env:TEMP ("qfids-test-" + [guid]::NewGuid() + ".sqlite3")
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
.\venv\Scripts\python.exe -B tests\rehearse_windows.py
Pop-Location
~~~

The suite printed the missing capture-provider warning and asyncio slow-task diagnostics. Optional Firebase and external randomness services were outside this run. See the [known issues](LIMITATIONS_AND_FUTURE_SCOPE.md) and [demo and release checklist](VIVA_PREPARATION.md).
