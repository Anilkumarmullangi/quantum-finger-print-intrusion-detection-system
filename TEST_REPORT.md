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

## Phase 9 verification

The production build compiled 53 modules. All six tests passed in 31.290 seconds, including the Edge incident investigation workflow and restart check. Scapy reported that the Windows capture provider was unavailable. The offline evaluation completed five flow runs and 1,080 simulated BB84 test batches.

## BB84 and HQNN integration verification

Final full unittest run with Edge enabled: 14 passed in 35.305 seconds, 0 failed, 0 skipped. Vite compiled 53 modules successfully. All HQNN encryption route round trips were exercised through HTTP. The Edge test exercised the existing operator investigation workflow.

| Test | Result |
|---|---|
| `test_bb84_keys.KeyTests.test_only_unrevealed_agreeing_bits` | Passed |
| `test_bb84_keys.KeyTests.test_insufficient_and_unavailable_material` | Passed |
| `test_bb84_keys.KeyTests.test_high_qber_aborts` | Passed |
| `test_bb84_keys.KeyTests.test_fresh_material_despite_same_monitor_seed` | Passed |
| `test_bb84_keys.KeyTests.test_hkdf_provenance_wrong_key_and_tamper` | Passed |
| `test_bb84_keys.KeyTests.test_expiry_capacity_and_binding` | Passed |
| `test_bb84_keys.KeyTests.test_active_adapter_without_private_bits_rejects_request` | Passed |
| `test_components.ComponentTests.test_window_features` | Passed |
| `test_components.ComponentTests.test_detector` | Passed |
| `test_components.ComponentTests.test_bb84` | Passed |
| `test_components.ComponentTests.test_hqnn` | Passed |
| `test_components.ComponentTests.test_dataset` | Passed |
| `test_workspace.WorkspaceTests.test_bb84_encryption_routes` | Passed |
| `test_workspace.WorkspaceTests.test_workflow` | Passed |

The active-source rejection test invokes the HTTP handler with a real adapter configured to reveal all sifted bits. Authenticated loopback tests exercise the basic, deep and rotating routes. The tests cover software simulation; live Windows capture remained unavailable.

## Final integrated release

The final production build compiled 53 modules in 1.06 seconds. All 15 unittests passed in 50.752 seconds, zero failures or skips. The suite includes the 14 named integration checks above and test_portal_role_and_reports. It now checks eight browser views, customer-role denial, HTTP dataset and BB84 results, valid operator-session recovery and HQNN exchange invalidation across restart.

The first independent launcher rehearsal submitted its scenario during warmup and received HTTP 400. A subsequent Edge run timed out waiting for traces. The completed repeat launched Uvicorn and Vite in fresh PowerShell processes with isolated data, waited for ACTIVE, signed in through Edge, navigated all eight views, verified a scored incident and investigation, exercised dataset and quantum routes, rejected a modified packet and recovered the incident after backend restart. Treat readiness as an observed state. The AES helper independently accepted a valid export and rejected a wrong password and altered ciphertext. The browser file picker and clean-machine dependency installation were outside this run.
