# A source tour you can give at the keyboard

| Stop | Open or search | What to point at |
|---|---|---|
| 1 | frontend/src/main.jsx → components/OperatorWorkspace.jsx → App.jsx | Login gate mounts the eight-page dashboard. Find pages, ready and modeNames. |
| 2 | backend/main.py → backend/qfids/api/server.py | App entry point, lifespan, operator_guard and ws_stream. Show where a session and a local origin are checked. |
| 3 | backend/qfids/core/manager.py, switch_mode, _retrain_detector_bulk, tick | Follow one source, its baseline and a channel snapshot. Compare the distinct capture and BB84 adapters. |
| 4 | detector.py, extract_features, _fit, push, _classify | Show the seven named features, median/spread calibration and threshold comparisons. |
| 5 | manager.py, ChannelManager._tick; response.py, ResponseEngine | Find the two separate conditions for a detection log and a response incident. |
| 6 | frontend/src/hooks/useLiveStream.js and components/IncidentActions.jsx | Follow WebSocket tick → UI state, and operator click → HTTP POST. |
| 7 | storage.py, initialize, save, history; server.py, incident_action | Show the uniqueness constraint and why the same incident can be recovered after restart. |
| 8 | flow_evaluation.py, evaluate; research/evaluate.py | Identify training rows and excluded test records. Show the independent repeated-run script. |
| 9 | bb84.py, run_window; hqnn.py, hqnn_forward, _keystream_block; frontend/src/lib/quantumReport.js | Follow one QBER numerator and denominator, then explain the two separate cipher paths. |
| 10 | backend/tests/test_workspace.py, browser.mjs and research/results.json | Distinguish a test assertion, a raw observation and a conclusion. |

## Maintenance checks

From the repository root run the production build and isolated tests. The browser test uses the installed Edge executable and the built frontend. Update QFIDS_EDGE if Edge is elsewhere.

~~~powershell
Push-Location frontend
npm run build
Pop-Location
Push-Location backend
$env:QFIDS_EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
.\venv\Scripts\python.exe -B -m unittest discover -s tests -v
Pop-Location
~~~

For a metric change, compare the saved seed, sample hash, confusion counts and package versions before interpreting it. For an API change, inspect its handler and body model, dashboard caller, access guard and tests together. For restart problems, verify that both processes used the same QFIDS_DB_PATH.
