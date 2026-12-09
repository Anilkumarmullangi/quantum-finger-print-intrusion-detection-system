# Module map

Paths starting with core/ refer to backend/qfids/core/. UI components are under frontend/src/components/. Read each row from input through computation to the receiving module.

| Responsibility | Files | Input and internal work | Output and consumer |
|---|---|---|---|
| Operator UI | frontend/src/main.jsx, OperatorWorkspace.jsx, frontend/src/App.jsx | Check session, submit operator key, mount workspace, select page and channel | Overview, monitoring, investigations and experiment controls |
| UI transport | frontend/src/hooks/useLiveStream.js, frontend/src/lib/api.js, frontend/vite.config.js | Proxy relative URLs; consume socket messages, refresh incident list, reconnect | React channel snapshots, global totals, logs and incidents |
| Core service | backend/main.py, backend/qfids/api/server.py, core/manager.py | Validate HTTP requests; lifespan starts manager; tick channels, dispatch response, publish | JSON responses, WebSocket stream, records |
| Simulation and replay | core/noise.py, dataset_source.py, cicids_source.py | Generate controlled samples or load labelled JSON, reduce source measurements to scalar | Channel tick input and source information |
| Monitoring hardware | core/capture_hardware.py, pcap_source.py, pcap_file_source.py, CapturePanel.jsx | Discover capture capability, select interface or load saved capture; summarize packet timing | Health, counts and timing observations; capture depends on provider |
| External randomness | core/anu_qrng_source.py | Request external entropy subject to availability | Source samples and health; verify provenance at runtime |
| Fingerprint and detection | core/detector.py, ChannelDetail.jsx | Clean baseline windows fit forest; current window produces seven features and score | Classification and feature departures to manager and UI |
| Offline dataset | core/flow_evaluation.py, backend/tools/convert_cicids.py, DatasetExperiment.jsx | Converter prepares replay data; evaluator separately validates uploaded/bundled CSV, partitions rows, fits and predicts | Counts, metrics, provenance and hash; saved experiment |
| Response and investigation | core/manager.py, response.py, blocklist.py, attackers.py, IncidentList.jsx, IncidentActions.jsx | Threshold and scenario state trigger incident; timers update steps; operator may investigate | Incident, audit and monitor records; application-level response state |
| Deception and analysis | core/quantum_honeypot.py, intelligence.py, defenses.py, HoneypotPanel.jsx, IntelligencePanel.jsx | Demo identities and channel state feed decoy responses, explanations, correlation and educational defense checks | Local decoy output and analytical views; example terminal is illustrative |
| Persistence | core/storage.py, SavedExperiments.jsx | Serialize records as JSON; upsert by kind/key or append; query newest first | Saved reports, history and restored monitor settings |
| Identity | core/operator_access.py, storage.py, customers.py, firebase_store.py, OperatorWorkspace.jsx | Check local origin, role and session; verify password; optional Firebase client integration | Operator cookie, scoped customer identity and authorization decisions |
| BB84 | core/bb84.py, bb84_source.py, QuantumExperiment.jsx | Simulate preparation, optional interception, loss, measurement and sifting | Sample QBER for monitoring or a seeded experiment report |
| HQNN | core/hqnn.py, HQNNPanel.jsx | Key-derived angles and nonce/counter inputs drive state-vector circuit; generate bytes and authenticate ciphertext | Educational encryption packet, verified plaintext or integrity failure |
| Encrypted report | frontend/src/lib/quantumReport.js, QuantumExperiment.jsx | Encode BB84 report, derive AES key from export password, encrypt; validate when reopened | Downloadable envelope or authenticated, validated report |
| Research and tests | research/evaluate.py, research/report.ps1, backend/tests | Run repeated seeded comparisons; exercise isolated service, browser and restart | Raw JSON, figures, measured metrics and test outcomes |

The operator dashboard, customer-portal/index.html and attacker-console/index.html have different roles. The scenario console is a project demonstration client. Use the local simulation for the viva.
