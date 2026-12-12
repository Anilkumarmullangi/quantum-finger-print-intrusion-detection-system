# System architecture
On Windows, [start_backend.ps1](start_backend.ps1) starts Uvicorn on loopback using `main:app`. The `backend/main.py` entry point re-exports the FastAPI application in `backend/qfids/api/server.py`. [start_frontend.ps1](start_frontend.ps1) starts Vite in a separate terminal. The FastAPI lifespan initializes SQLite, restores saved incidents, recent events and supported monitoring settings, then starts `ChannelManager`. Each of four channels owns a sample source, a rolling window, a detector and response state.

## Data path
A source emits a scalar per tick. The detector extracts mean, variance, standard deviation, skewness, kurtosis, range and interquartile range over 30 samples. Each channel trains an Isolation Forest on non-overlapping baseline windows. It rescales the raw score and assigns SAFE, SUSPICIOUS or ATTACK. The score is not a probability.

Simulated mode generates noise. Dataset mode replays modeled photon counts. CICIDS mode combines rates, flags, packet size and direction into one scalar. PCAP mode uses Scapy in a background thread to measure arrival timing. Offline replay reads a capture with rdpcap. ANU mode consumes randomness through an external service. BB84 mode simulates basis selection, sifting and sampled bit errors, producing one QBER value per batch. An incident can require both an anomalous score and QBER above 0.11.

## Clients and response
React receives init, tick, log and incident_step messages through /ws and polls /api/incidents. Vite proxies `/api`, `/ws` and `/honeypot` to the backend on `127.0.0.1:8000` by default. To use port 8001, start the backend with `.\start_backend.ps1 -Port 8001` and the frontend with `.\start_frontend.ps1 -BackendPort 8001`. ChannelCard and ChannelDetail display telemetry. IncidentList, EventLog, BlockList, AttackersPanel, HoneypotPanel, HQNNPanel and IntelligencePanel present specialized views. The backend separately serves /portal and /attacker.

The response engine schedules channel termination, reauthentication, honeypot activation and incident closure. Its controls update application state. The blocklist middleware applies to honeypot routes. The HQNN module simulates a four-qubit circuit for an experimental keystream. Firebase optionally backs customer identity and profiles. Live windows and WebSocket connections live in process memory. SQLite stores operator and customer credentials for local accounts, session digests, incidents, audit events, saved experiments and selected monitoring settings. React fetches saved records through authenticated HTTP endpoints.


## HTTP and WebSocket entry points
- `@app.post("/api/operator/login")`
- `@app.get("/api/operator/session")`
- `@app.post("/api/operator/logout")`
- `@app.get("/api/operator/audit")`
- `@app.post("/api/incidents/{incident_id}/action")`
- `@app.get("/")`
- `@app.get("/portal")`
- `@app.get("/api/channels")`
- `@app.get("/api/incidents")`
- `@app.get("/api/blocklist")`
- `@app.post("/api/blocklist/remove")`
- `@app.post("/api/attack")`
- `@app.get("/api/log/download")`
- `@app.post("/api/reset/{channel_id}")`
- `@app.post("/api/reset")`
- `@app.post("/api/mode/{channel_id}")`
- `@app.post("/api/mode")`
- `@app.get("/api/capture")`
- `@app.post("/api/capture/{channel_id}")`
- `@app.get("/api/sources/health")`
- `@app.post("/api/bb84/eve/{channel_id}")`
- `@app.post("/api/pcap/upload/{channel_id}")`
- `@app.post("/api/hqnn/encrypt")`
- `@app.post("/api/hqnn/decrypt")`
- `@app.get("/api/hqnn/stats")`
- `@app.get("/api/hqnn/self-test")`
- `@app.post("/api/hqnn/deep-encrypt")`
- `@app.post("/api/hqnn/deep-decrypt")`
- `@app.get("/api/hqnn/depth-report")`
- `@app.get("/api/hqnn/avalanche")`
- `@app.get("/api/hqnn/deep-self-test")`
- `@app.get("/honeypot/serve")`
- `@app.get("/api/honeypot/quantum-decoy")`
- `@app.get("/api/honeypot/entropy-stats")`
- `@app.post("/api/honeypot/deception/serve")`
- `@app.get("/api/honeypot/deception/intel/{attacker_ip}")`
- `@app.get("/api/honeypot/deception/overview")`
- `@app.get("/api/honeypot/environment")`
- `@app.get("/api/honeypot/deception/walkthrough")`
- `@app.get("/api/hqnn/rotation-stats")`
- `@app.post("/api/hqnn/rotate-key")`
- `@app.post("/api/hqnn/encrypt-rotating")`
- `@app.post("/api/hqnn/decrypt-rotating")`
- `@app.get("/api/intelligence/correlation")`
- `@app.get("/api/intelligence/hardening")`
- `@app.post("/api/intelligence/run-hardening")`
- `@app.get("/api/intelligence/mitre")`
- `@app.get("/api/intelligence/posture/{channel_id}")`
- `@app.get("/api/intelligence/explain/{channel_id}")`
- `@app.get("/api/intelligence/snapshot")`
- `@app.get("/api/defenses/overview")`
- `@app.get("/api/defenses/self-test")`
- `@app.post("/api/defenses/decoy-state")`
- `@app.post("/api/defenses/authenticate")`
- `@app.get("/api/channels/{channel_id}")`
- `@app.get("/api/portal/config")`
- `@app.get("/api/portal/plans")`
- `@app.post("/api/portal/login")`
- `@app.post("/api/portal/logout")`
- `@app.get("/api/portal/available-channels")`
- `@app.post("/api/portal/register")`
- `@app.get("/api/operator/history/{kind}")`
- `@app.get("/api/portal/me")`
- `@app.get("/api/portal/channels")`
- `@app.get("/api/portal/channels/{channel_id}")`
- `@app.get("/api/portal/summary")`
- `@app.get("/api/attacker/whoami")`
- `@app.get("/api/attacker/status")`
- `@app.post("/api/attacker/honeypot-explore")`
- `@app.get("/api/attackers")`
- `@app.get("/attacker")`
- `@app.websocket("/ws")`
- `@app.post("/api/datasets/evaluate")`
- `@app.post("/api/quantum/experiment")`

## Streaming and experiment data flow

~~~mermaid
flowchart LR
  Channel[Channel sample] --> Window[Rolling window]
  Window --> Features[Statistical fingerprint]
  Features --> Forest[Channel detector]
  Forest --> Manager[Channel manager]
  Manager --> WS[WebSocket]
  WS --> UI[React dashboard]
  Manager --> DB[(SQLite events and incidents)]
  CSV[Labelled CSV] --> Split[Deduplicate and split]
  Split --> Evaluation[Offline flow evaluation]
  Evaluation --> DB
~~~

FastAPI starts the channel tick task during lifespan startup. Shutdown cancels and awaits that task before closing capture sources. A subscriber that exceeds its queue capacity gets a reconnect signal; a new connection receives initial state. The offline evaluator stores its report independently of channel monitoring.
