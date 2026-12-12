# Channel D live detection stability

## Evidence and scope

The operator previously observed Channel D on Wi-Fi in PCAP mode with 146,489 accepted packets, 13,471 channel samples and a populated SAFE fingerprint. This is operator-provided evidence. This phase exercised synthetic Scapy packets, the real detector, authenticated FastAPI, WebSocket delivery and the built React interface. No physical interface was opened during these tests.

## Capture to classification

1. The authenticated local capture endpoint resolves a selected Windows interface index to its Scapy device. Channel D opens an Npcap layer-2 socket with no BPF filter and promiscuous mode disabled. A background thread calls Scapy sniff with a 0.4-second timeout. The callback accepts IPv4/IPv6, records source metadata and packet size, and timestamps receipt with the host clock.
2. The source retains 256 packet records and 32 inter-arrival intervals, capping long intervals at five seconds. Before four intervals, its scalar is zero. The first complete 32-interval buffer supplies the median timing reference. Subsequent scalars combine relative mean timing departure and jitter. Packet timestamps measure Python callback arrival and include scheduling effects.
3. The manager targets five ticks per second. A change in packet count permits one observation. Bursts between ticks produce one timing statistic. The source now reads count, last callback time and timing statistic under the same lock. No additional packets means no new detector input.
4. Live enrolment takes ten disjoint windows of 30 observations. Fresh enrolment progress is derived from actual samples. A short activation countdown follows model fitting. The 30-observation scoring window must also fill. Source restart and channel reset retrain the model in memory. SQLite does not preserve an enrolled forest across backend restarts.
5. The forest uses 120 trees. Higher anomaly scores mean greater departure from the reference. The training median maps to zero, and the lower bound is the median minus the larger of four standard deviations or 0.1. Scores are clipped to [0,1]. The default thresholds are 0.45 for SUSPICIOUS and 0.65 for ATTACK. SAFE means below the configured warning threshold for this fingerprint. The adaptive accumulator consumes new scored observations; the public classification uses the detector thresholds. The baseline integrity guard compares configured fingerprint mean/std to its committed reference. It does not independently validate the cleanliness of live traffic.
6. WebSocket tick messages feed React's telemetry hook; monitoring, overview, detail and fingerprint views consume the snapshot. Live classification alone does not create an attributed incident or block a host.

## Reproduction and fix

Before edits, a deterministic Channel D replay with 350 observations produced this sequence across an idle tick, a new packet and another idle tick:

| Tick | Status | Visible features | Samples seen |
|---|---|---:|---:|
| Idle | AWAITING_PACKETS | 0 | 350 |
| Packet | SAFE | 7 | 351 |
| Idle | AWAITING_PACKETS | 0 | 351 |

The early return in Channel.tick constructed a zero-score, empty-feature snapshot. The forest still held its last classification. WebSocket delivery and React faithfully displayed the replacement. REST detail could simultaneously show the cached classification.

PCAP snapshots now carry a separate capture_status and scored_at (epoch seconds of the last accepted packet contributing to the scored observation). RECEIVING describes recent traffic. AWAITING_PACKETS applies before the first packet or after one second without a new qualifying packet tick. CAPTURE_ERROR takes precedence immediately on a source failure. A quiet or failed source keeps the last classification, features and timestamp together. The dashboard labels when those features were last scored. No threshold was lowered. The one-second interval is a display decision, not a detection window.

## Session restoration

Operator authentication uses the HttpOnly, SameSite Strict qfids_operator cookie and a one-hour SQLite expiry. Polling does not renew it. A public route can return 200 while an operator route returns 401. A new database, changed hostname, expired session or logout can all affect restoration.

A separate Edge reproduction injected one HTTP 503 into the session check after a successful authenticated refresh. The old workspace displayed the sign-in form because it treated every non-success response as signed out. The fix waits for the initial check, handles 401 as signed out, shows retry feedback for temporary failures and discards superseded checks. The server continues enforcing authorization for each request. The original operator 401 has no matching request trace; its specific cause remains undetermined. No evidence linked it to PCAP scoring.

## Numerical and reliability checks

The ordered fingerprint is mean, population variance, population standard deviation, skewness, excess kurtosis, peak-to-peak range and interquartile range. Short finite windows keep the existing seven-zero helper result; the detector waits for 30 before classification. Previously a short NaN input also returned zeros, and finite extreme inputs could return infinite variance and NaN moments. Non-finite values are now checked before short-window handling. Very large windows use scaled moment calculations; unrepresentable variance is rejected explicitly. Tests cover constant and reference vectors, empty and insufficient inputs, NaN/infinity, representable and unrepresentable extremes, and threshold boundaries.

## Test and performance evidence

| Run | Result |
|---|---|
| Pre-fix session reproduction | 1 selected integration test errored as expected: after a valid refresh, the injected 503 displayed Operator sign-in. |
| Focused capture/feature suite | 8 passed, 0 failed, 0 skipped in 29.308 s. |
| Final full regression | 37 passed, 0 failed, 0 skipped in 209.977 s. The eight focused tests are included. Edge exercised the capture fingerprint, operator refresh/transient failure and existing incident and honeypot workflows. Three consecutive quiet WebSocket ticks preserved the same score, feature vector, timestamp and counts. |
| Production build | Passed, 54 modules. |
| Callback-only microbenchmark | 20,000 preconstructed local Scapy packets in 6.03 wall seconds, 2.73 process CPU seconds, approximately 3,318 packets/s. Excludes driver I/O and parsing raw bytes into Scapy objects. |
| Combined regression fixture | 10,000 callbacks and 1,000 channel ticks; 367 packets/s and 36.7 ticks/s, 13.61 CPU seconds, 20,131,278 peak traced bytes including mock instrumentation. These are accelerated processing rates. |
| One-hour virtual-time soak | 18,000 scheduled ticks, 28,800 packets in bursts, 3,600 genuine observations (one per simulated second). Elapsed 152.10 wall seconds, 57.17 process CPU seconds. Python traced memory was 545,456 bytes at halfway, 641,378 at the end and 709,965 at peak. Buffer bounds and all seven features held. This finite run cannot establish a leak-free overnight deployment. |

The combined and callback-only measurements use different workloads; some processes ran concurrently. They are local benchmark observations, not Wi-Fi line-rate or detector accuracy claims.

Packet history (256), interval history (32), detector window (30), channel history (120), event deque (200) and per-subscriber queue (200) have explicit limits. In-memory incidents and durable SQLite history have no equivalent retention policy. Synthetic shutdown verified the reader thread exited and closed its socket; physical Npcap shutdown under adapter removal remains a manual check. Memory measurements cover Python allocations and omit driver buffers and full-process RSS.

## Files changed in this phase

- Backend: `backend/qfids/core/pcap_source.py`, `backend/qfids/core/manager.py`, `backend/qfids/core/detector.py`, `backend/qfids/api/server.py`.
- Interface: `frontend/src/App.jsx`, `frontend/src/components/CaptureObservation.jsx`, `ChannelCard.jsx`, `ChannelDetail.jsx` and `OperatorWorkspace.jsx` in the components directory.
- Verification: `backend/tests/test_live_stability.py`, `backend/tests/replay_capture_soak.py`, `backend/tests/serve_fixture.py`, `backend/tests/test_workspace.py`, `backend/tests/browser.mjs` and this report.

## Reproduce from the repository root

~~~powershell
Push-Location frontend
npm.cmd run build
Pop-Location
Push-Location backend
$env:QFIDS_EDGE = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$env:QFIDS_HONEYPOT_OFFLINE = '1'
$env:QFIDS_DB_PATH = Join-Path $env:TEMP ("qfids-phase2-" + [guid]::NewGuid() + ".sqlite3")
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_live_stability.py" -v
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
.\venv\Scripts\python.exe -B -c "import runpy; runpy.run_path('tests/replay_capture_soak.py',run_name='__main__')"
Pop-Location
git diff --check
~~~

## Manual Wi-Fi acceptance

Use a dedicated demonstration database. Sign in at the same loopback hostname throughout. In Live Monitoring select Channel D, choose the current Wi-Fi interface matching the Npcap GUID and confirm permission. Record interface, packet count and timestamp. Use ordinary authorized Wi-Fi traffic until the channel reaches ACTIVE and seven features appear. Record the last-scored time and score. During a quiet period check whether the packet count actually stops; background Wi-Fi traffic may continue. While the count stays unchanged, the last score and timestamp should stay fixed and the capture indicator should eventually show Awaiting packets. Resume ordinary traffic and verify that the next scored window advances the time. Refresh with a valid operator session. Stop capture, confirm simulation resumes, then start a fresh capture and verify it enrols again. Actual overnight driver behavior, physical adapter interruptions and detection accuracy on independent traffic remain unverified.
