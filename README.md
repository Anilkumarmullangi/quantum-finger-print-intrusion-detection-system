# Quantum Fingerprint Intrusion Detection System (QF-IDS)

![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688)
![React](https://img.shields.io/badge/Frontend-React%2018-087EA4)
![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57)
![Research scope](https://img.shields.io/badge/Scope-Research%20prototype-475569)

QF-IDS is a Windows-first research prototype for monitoring four software channels, detecting deviations from clean baselines, and investigating incidents in a local operator workspace. It pairs a classical Isolation Forest with simulated BB84 experiments so the same dashboard can show both statistical fingerprints and quantum bit error rates.

**Verified release baseline** · [`final-mentor-release` at `5f93b70`](https://github.com/Anilkumarmullangi/quantum-finger-print-intrusion-detection-system/commit/5f93b70) · [13-minute mentor demo](VIVA_PREPARATION/DEMONSTRATION_SCRIPT.md) · [Test report](TEST_REPORT.md)

## Contents

- [Project overview](#project-overview) · [Problem statement](#problem-statement) · [Project objectives](#project-objectives) · [Key features](#key-features)
- [System architecture](#system-architecture) · [Architecture diagram](#architecture-diagram) · [Technology stack](#technology-stack) · [Project directory structure](#project-directory-structure)
- [How the system works](#how-the-system-works) · [Quantum fingerprint detection methodology](#quantum-fingerprint-detection-methodology) · [BB84 simulation](#bb84-quantum-key-distribution-simulation) · [HQNN integration](#hqnn-integration-and-encryption-workflow)
- [Dataset evaluation](#dataset-evaluation) · [Incident response](#intrusion-detection-and-incident-response) · [Authentication and database](#authentication-and-database) · [Dashboard](#frontend-dashboard-overview) · [Screenshots](#screenshots)
- [Installation](#installation-and-prerequisites) · [Backend setup](#backend-setup) · [Frontend setup](#frontend-setup) · [Run](#running-the-application) · [Access](#accessing-the-dashboard)
- [API documentation](#api-documentation) · [WebSocket monitoring](#websocket-monitoring) · [Testing](#testing-and-verification) · [Results](#experimental-results)
- [Security](#security-considerations) · [Limitations](#known-limitations) · [Future enhancements](#future-enhancements) · [Viva resources](#viva-and-documentation-resources)
- [Contributing](#contributing) · [Author](#author) · [License](#license)

## Project overview

The operator console streams channel observations, fingerprint features and anomaly scores. It provides incident investigation, reproducible dataset and BB84 experiments, an experimental HQNN cipher, and browser-side encrypted BB84 report export. An optional customer portal uses separate account access.

## Problem statement

A fixed boundary on one measurement can miss changes in a channel's distribution. Variability, asymmetry or extreme observations can shift even when the mean stays nearly constant. In simulated BB84, both ordinary noise and interception can raise the observed error rate. QF-IDS makes these ambiguities visible through baseline-relative scoring and separate experimental results.

## Project objectives

- Learn clean channel fingerprints and expose the observations behind each score.
- Trace a controlled anomaly from detection through investigation and restart recovery.
- Compare detection rules with repeatable experiments and report false positives and missed runs.
- Demonstrate simulated BB84 key provenance and distinguish it from report encryption.

## Key features

| Capability | Scope |
| --- | --- |
| Four-channel monitoring | Simulated signals, reconstructed flow and photon replay, simulated BB84, imported PCAP, optional live capture and external randomness adapters |
| Fingerprint detection | Rolling features, per-channel Isolation Forest, configurable thresholds and feature-departure summaries |
| Incident workflow | Review scores and history, mark an incident investigated, and inspect local response actions and audit records |
| Research workspace | CSV evaluation, seeded BB84 experiments, saved reports and encrypted BB84 report export |
| Experimental encryption | Basic, rotating and deep HQNN workflows with server-side session-bound simulated BB84 keys |

## System architecture

Vite serves the React workspace and forwards API and WebSocket traffic to FastAPI. The channel manager owns live source and detector state. SQLite stores local accounts, session digests and durable records. Offline CSV evaluation has its own model and data split. The BB84 experiment reports statistics, while the HQNN service requests a fresh private exchange through the active channel's BB84 adapter. [Architecture walkthrough](SYSTEM_ARCHITECTURE.md)

## Architecture diagram

```mermaid
flowchart LR
    UI["React operator dashboard"] --> Proxy["Vite proxy"]
    Proxy -->|"HTTP and WebSocket"| API["FastAPI"]
    API --> Auth["Operator and customer authorisation"]
    Auth --> DB[("SQLite")]
    API --> Manager["Four-channel manager"]
    Sources["Simulation, replay and capture adapters"] --> Manager
    BB84["BB84 software simulator"] -->|"QBER observations"| Manager
    Manager --> Fingerprint["Rolling fingerprint processor"]
    Fingerprint --> Forest["Per-channel Isolation Forest"]
    Forest -->|"Scores and status"| Manager
    Manager --> Response["Incident response"]
    Manager -->|"Telemetry and events"| API
    Response -->|"Incident records"| DB
    API --> Eval["Offline CSV evaluation"]
    Eval -->|"Experiment reports"| DB
    API --> BB84
    BB84 -->|"Private sifted bits"| KDF["HKDF-SHA256 and session key store"]
    KDF --> HQNN["Experimental HQNN cipher"]
    HQNN -->|"Ciphertext or verified plaintext"| API
    UI --> Export["Browser AES-256-GCM report export"]
```

## Technology stack

| Layer | Implementation |
| --- | --- |
| Interface | React 18, JavaScript, CSS and Vite 5 |
| Service | Python 3.12 on the verified release environment, FastAPI, Uvicorn and Pydantic |
| Detection and simulation | scikit-learn, NumPy and SciPy |
| Persistence | SQLite with WAL; optional Firebase integration for customer accounts |
| Cryptographic primitives | Python cryptography for HKDF-SHA256; browser Web Crypto for AES-256-GCM export |
| Verification | Python unittest, HTTPX, WebSocket client and headless Microsoft Edge |

## Project directory structure

```text
backend/
  main.py              FastAPI entry point
  qfids/api/           Routes, guards and WebSocket stream
  qfids/core/          Sources, detector, response, storage and quantum simulations
  data/                Reconstructed flow and modeled photon samples
  tests/               Unit, API, Edge and Windows launcher verification
frontend/src/          React views, telemetry hook and browser report encryption
customer-portal/       Separate customer-facing HTML client
research/              Evaluation script, measured JSON and report chart
docs/images/           Current dashboard screenshots
archive/upstream/
  screenshots/         Original interface captures
  documentation/       Original presentation and code guide
  tools/               Historical standalone utility
VIVA_PREPARATION/      Architecture, algorithms and mentor walkthrough
start_backend.ps1      Windows loopback API launcher
start_frontend.ps1     Windows Vite launcher
```

## How the system works

1. Start the local services and sign in. Wait for the channel to reach `ACTIVE` before running a controlled scenario.
2. A source produces scalar observations. The detector updates the rolling window and scores its fingerprint against a clean baseline.
3. The channel manager streams current scores and records relevant detection transitions. An incident follows when response conditions are met.
4. The operator investigates the incident. The record can be reopened after restart against the same database.

## Quantum fingerprint detection methodology

The fingerprint is a classical vector of seven statistics from the latest 30 observations. It contains mean, variance, standard deviation, skewness, excess kurtosis, peak-to-peak range and interquartile range. Training uses disjoint clean windows. The application fits a 120-tree Isolation Forest per channel and scales scores using their training median and spread. The defaults are 0.45 for `SUSPICIOUS` and 0.65 for `ATTACK`. The scale describes deviation from baseline. The input can be simulated BB84 QBER, a replay-derived intensity or another supported source. [Fingerprint method](FINGERPRINT_DETECTION.md)

## BB84 quantum key distribution simulation

The simulator chooses Alice's bits and bases and Bob's measurement bases. It models interception, loss, detector efficiency, dark counts and misalignment. Detected positions with matching bases are sifted. Sampled disagreements divided by the number of revealed positions give QBER. The experiment screen reports counts and QBER for a chosen seed, pulse count, noise level and interception fraction. Alice, Bob and the channel all run in software. [BB84 explanation](VIVA_PREPARATION/QUANTUM_MODULE_EXPLANATION.md)

## HQNN integration and encryption workflow

HQNN encryption requests a fresh 4,096-pulse simulated exchange through an active BB84 source. The simulator discards revealed positions and keeps unrevealed positions where both simulated parties agree. The API rejects insufficient material or sampled QBER above 11%. HKDF-SHA256 derives a 256-bit key that drives the experimental four-qubit NumPy circuit and authenticated cipher. Opaque handles identify exchanges scoped to one operator session. In-memory keys expire after ten minutes and are invalidated on logout or restart.

BB84 report export runs separately in the browser. PBKDF2-SHA256 derives an AES-256-GCM key from the export passphrase using 600,000 iterations and a fresh salt. The browser also generates a fresh IV, and authentication must succeed before the report is reopened. [Quantum modules and encryption](VIVA_PREPARATION/QUANTUM_MODULE_EXPLANATION.md)

## Dataset evaluation

The bundled CSV is a **reconstructed CICIDS-2017-format sample**, with 600 benign and 630 labelled attack flows. The evaluator also accepts a compatible CSV upload. It validates measurements and labels, removes duplicate feature tuples and rejects conflicting labels. Each seeded run fits on 420 benign flows and tests on the remaining 180 benign flows plus all 630 attack flows. The five runs reuse those attack rows. [Data provenance](backend/data/cicids2017/README.md) · [Evaluation protocol](METHODOLOGY.md)

## Intrusion detection and incident response

New suspicious or attack score transitions can produce detection events. Incident creation has additional response conditions and can use scenario metadata. Use **Incident Management** to inspect scores and response steps, then mark the incident investigated. Block and divert actions target controlled simulated identities and operate within the application. [Operator guide](OPERATOR_GUIDE.md)

## Authentication and database

Operator login uses a one-hour HttpOnly, SameSite Strict session cookie. SQLite stores salted scrypt password verifiers, session token digests, incidents, audit records, experiment reports and supported monitoring settings. The default Windows database is `%LOCALAPPDATA%\QFIDS\workspace.sqlite3`. Set `QFIDS_DB_PATH` before startup to select a separate demonstration database. A valid operator session and saved records can survive restart against the same file. [Database design](VIVA_PREPARATION/DATABASE_DESIGN.md)

## Frontend dashboard overview

| View | What to inspect |
| --- | --- |
| Overview | Channel traces, source modes, incident counts and stream status |
| Live Monitoring | Source controls, capture availability, channel detail and operational log |
| Fingerprint Analysis | Rolling statistics, anomaly score, thresholds and feature departures |
| Threat Detection | Threat and blocklist views, correlations and illustrative posture scores |
| Incident Management | Incident timeline, investigation, audit and decoy views |
| Quantum Security | BB84 experiment, encrypted report export and HQNN circuit demonstration |
| Dataset & Experiments | CSV evaluation, saved results and replay controls |
| System Settings | Theme and workspace reset controls |

[Archived upstream materials](archive/README.md)

## Screenshots

These captures show the local operator workspace. BB84 and HQNN run as software simulations. Neither uses physical quantum hardware.

### Dashboard overview

The dashboard shows four simulated channel traces, all marked `SAFE` in this capture, with no active incidents or application blocks.

![Overview with four simulated channel traces](docs/images/overview.png)

### Live monitoring during a simulated attack

Channel A shows the attack state after a controlled anomaly was introduced into the local simulator.

![Live Monitoring showing Channel A during a simulated attack](docs/images/live-monitoring-attack.png)

### HQNN verified decryption

The experimental four-qubit circuit encrypts a demo message. The interface marks decryption as verified after the authentication check succeeds and displays the recovered plaintext.

![HQNN experimental cipher showing ciphertext and verified recovered plaintext](docs/images/hqnn-encryption-decryption.png)

### BB84 experiment

With seed 42, 1,000 simulated pulses, a bit-flip probability of 0.015 and full interception, the simulator reports **24.22% sampled QBER** from 39 disagreements among 161 revealed bits.

![BB84 experiment showing simulated pulse counts and 24.22% sampled QBER](docs/images/bb84-experiment.png)

### Dataset evaluation

This seed-42 run used the **bundled reconstructed CICIDS-format sample**. The dashboard reports 420 training flows and 810 held-out flows, with 98.6% accuracy, 98.3% precision, 100.0% recall and 99.1% F1. These results describe the bundled sample. Evaluation on the original CICIDS-2017 dataset remains unverified.

![Offline evaluation results for the bundled reconstructed CICIDS-format sample](docs/images/dataset-evaluation.png)

<details>
<summary>Fingerprint, threat posture, decoy and dataset validation details</summary>

**Fingerprint analysis.** Channel A shows seven rolling statistics, a score of 0.051 and the warning and alert thresholds.

![Fingerprint Analysis showing Channel A's rolling statistics and thresholds](docs/images/fingerprint-analysis.png)

**Threat detection.** The posture cards use demo rules and a fixed drift-health assumption. The displayed grades are illustrative.

![Threat Detection showing illustrative posture grades for four channels](docs/images/threat-detection.png)

**Decoy response.** The route and terminal transcript illustrate an application-level response in a simulated environment.

![Example diversion route and simulated decoy transcript](docs/images/decoy-response-example.png)

**Dataset validation.** The expanded report shows the sample provenance, SHA-256 hash, seed, seven input features and confusion counts. The run recorded 630 true positives, 11 false positives, zero false negatives and 169 true negatives.

![Dataset validation showing provenance, features and confusion counts](docs/images/dataset-validation.png)

</details>

## Installation and prerequisites

Use Git, Windows PowerShell, Python 3.12 with the `py` launcher, and Node.js with npm. The release was verified with Node.js 24. Edge is used for the optional browser test. The normal operator demo uses local dependencies. The separate customer portal references CDN scripts.

```powershell
git clone --branch final-mentor-release https://github.com/Anilkumarmullangi/quantum-finger-print-intrusion-detection-system.git
Set-Location quantum-finger-print-intrusion-detection-system
```

## Backend setup

From the repository root, create a virtual environment on a fresh checkout. Reuse the existing `backend\venv` if already set up.

```powershell
py -3.12 -m venv backend\venv
.\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt httpx
```

## Frontend setup

```powershell
Push-Location frontend
npm ci
Pop-Location
```

## Running the application

Open two PowerShell terminals at the repository root.

**Terminal 1 · backend**

```powershell
.\start_backend.ps1
```

On first startup, enter an operator key of at least 24 characters at the masked prompt. The backend creates the verifier when the selected database has no operator account. With an existing database, sign in with its existing password. Setting a new bootstrap value does not rotate the stored password.

**Terminal 2 · frontend**

```powershell
.\start_frontend.ps1
```

Use **Ctrl+C** in each terminal to stop. For a persistence demonstration, restart the backend against the same `QFIDS_DB_PATH`. [Windows installation](INSTALLATION.md) · [Mentor rehearsal](MENTOR_DEMO_READINESS.md)

## Accessing the dashboard

| Entry point | Local address |
| --- | --- |
| Operator dashboard | [http://127.0.0.1:5173](http://127.0.0.1:5173) |
| FastAPI interactive API | [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) |
| Customer portal | [http://127.0.0.1:8000/portal](http://127.0.0.1:8000/portal) |

If the launcher reports missing Python modules or Vite, repeat the corresponding setup block. If a port is occupied, use `.\start_backend.ps1 -Port 8001` and `.\start_frontend.ps1 -Port 5174 -BackendPort 8001`, then open `http://127.0.0.1:5174`. A live trace can appear before a channel accepts a scenario. Wait for `ACTIVE`. If live capture is unavailable, use simulation or replay for the demonstration.

## API documentation

These routes are representative. Operator routes use the operator session cookie. The portal checks its own customer identity.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/operator/login` | Authenticate and issue an operator session cookie |
| GET | `/api/operator/session` | Confirm operator access |
| GET | `/api/channels` | Read channel snapshots and scores |
| GET | `/api/incidents` | Retrieve incidents |
| POST | `/api/incidents/{incident_id}/action` | Apply an investigation or response action |
| GET | `/api/capture` | List interfaces and provider status |
| POST | `/api/datasets/evaluate` | Evaluate the bundled sample or a multipart CSV |
| POST | `/api/quantum/experiment` | Run a seeded BB84 simulation |
| POST | `/api/hqnn/encrypt-rotating` and `/api/hqnn/decrypt-rotating` | Run the dashboard’s experimental cipher workflow |

[Full API and request models](VIVA_PREPARATION/API_DOCUMENTATION.md)

## WebSocket monitoring

The dashboard opens `/ws` through the same origin. The backend checks the operator session and origin. An `init` message provides buffered history, `tick` carries channel and global state, and `log` and `incident_step` report changes. The client attempts reconnection after 1.5 seconds and can retain the last snapshot while offline.

## Testing and verification

The release report records **15 tests passed, zero failures or skips** in 50.752 seconds and a successful Vite production build of 53 modules. Edge exercised eight navigation views and a simulated incident investigation. The Windows launcher rehearsal also exercised restart recovery and HQNN exchange invalidation. Node Web Crypto verified the AES helper round trip and rejection of a wrong password and modified ciphertext. [Test report](TEST_REPORT.md)

Run from the repository root after installation.

```powershell
Push-Location frontend
npm run build
Pop-Location

Push-Location backend
$env:QFIDS_EDGE = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
.\venv\Scripts\python.exe -B -m unittest discover -s tests -v
Pop-Location
```

Set `QFIDS_EDGE` to the installed Edge executable. The browser check runs when this variable is set.

## Experimental results

| Recorded experiment | Accuracy | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Reconstructed flows, seed 42 | 98.64% | 98.28% | 100.00% | 99.13% | 6.11% |
| Simulated BB84, fixed QBER threshold | 75.28% | 96.89% | 65.00% | 77.81% | 4.17% |
| Simulated BB84, Isolation Forest | 81.67% | 100.00% | 72.50% | 84.06% | 0.00% |
| Simulated BB84, both rules required | 68.24% | 100.00% | 52.36% | 68.73% | 0.00% |

Flow accuracy ranged from 98.64% to 99.26% across seeds 42–46 on the reconstructed sample. The BB84 comparison used 1,080 simulated batches. The forest missed 3 of 24 positive runs. Detector processing for the BB84 benchmark took 9.24 ms at the median and 14.94 ms at the 95th percentile. These timings cover detector computation. [Measured results and environment](EXPERIMENT_RESULTS.md) · [Raw observations](research/results.json)

![Measured precision, recall, F1 and false-positive rate for three simulated BB84 detector rules](research/bb84.png)

## Security considerations

Run the demo on loopback. The service uses local HTTP and SQLite holds plaintext operational records. HQNN is an experimental cipher using software-derived keys. The AES export authenticates and encrypts the downloaded BB84 report. Keep operator credentials, service-account files, private captures and SQLite copies out of commits. [Release security audit](FINAL_SECURITY_AUDIT.md)

## Known limitations

- Live Windows packet acquisition was unverified because Scapy could not load a capture provider.
- The evaluated flow data is reconstructed. Performance on independent capture days or devices remains unmeasured.
- BB84 and HQNN use software simulation. Physical quantum key distribution and end-to-end alert latency remain unverified.
- Edge exercised selected workflows. The AES file-picker interaction and clean Windows dependency installation were outside the release test.

[Hardware notes](HARDWARE_COMPATIBILITY.md) · [Known limitations](KNOWN_LIMITATIONS.md)

## Future enhancements

- Evaluate authentic CICIDS-2017 flows and report performance on independent capture-day holdouts.
- Verify Windows capture startup, packet and byte counts, and shutdown with an available provider.
- Measure end-to-end alert latency and expand browser coverage of report export and import.

## Viva and documentation resources

| Topic | Resource |
| --- | --- |
| Rehearsal | [13-minute demonstration](VIVA_PREPARATION/DEMONSTRATION_SCRIPT.md) |
| Architecture and modules | [Module map](VIVA_PREPARATION/MODULE_EXPLANATION.md) · [Code walkthrough](VIVA_PREPARATION/CODE_WALKTHROUGH.md) |
| Study preparation | [Algorithms](VIVA_PREPARATION/ALGORITHM_EXPLANATION.md) · [63 viva questions](VIVA_PREPARATION/VIVA_QUESTIONS_AND_ANSWERS.md) |
| Research and release evidence | [References](REFERENCES.md) · [Verification checklist](FINAL_VERIFICATION_CHECKLIST.md) · [Release report](FINAL_RELEASE_REPORT.md) |

## Contributing

Open a focused issue or pull request against the release branch. Include your Windows, Python and Node versions, the selected source mode, and observed versus expected behaviour. For changes to evaluation, include the dataset provenance and seed. Use simulated inputs or sanitized fixtures in public reports. [GitHub issues](https://github.com/Anilkumarmullangi/quantum-finger-print-intrusion-detection-system/issues)

## Author

**Release maintainer** · [Anil Kumar Mullangi](https://github.com/Anilkumarmullangi)

**Upstream author** · Dhanik G K. This repository builds on the upstream monitoring, detector and quantum-demo foundations. Its subsequent phase work includes the operator dashboard redesign, dataset evaluation, persistent investigation workflow, Windows launchers, BB84–HQNN key integration and regression tests. [Upstream repository](https://github.com/dhanikgk/Quantum-Fingerprint-Intrusion-Detection) · [Branch history](FINAL_GIT_INTEGRATION_REPORT.md)

## License

The upstream README states that the original project is MIT-licensed. The verified release tree contains no standalone license file. Confirm the applicable license text and copyright notice with upstream before redistribution. [Upstream license statement](https://github.com/dhanikgk/Quantum-Fingerprint-Intrusion-Detection#license)

## Mentor verification

See the [Windows verification report](TESTING_REPORT.md), [five- and ten-minute demo scripts](VIVA_PREPARATION.md) and [live capture prerequisites](INSTALLATION_GUIDE.md).
