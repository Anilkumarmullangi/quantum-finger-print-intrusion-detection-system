# Phase 1 honeypot and attacker console verification

Windows working tree on `final-mentor-release`, base `d671d3b`. Tests used loopback HTTP, synthetic documentation-range addresses, temporary SQLite databases and disposable Edge profiles.

## What happens during a simulation

1. The operator signs in and opens `/attacker` on the same host. The console calls `POST /api/attack`. An accepted first submission on a simulated channel records the attempt, creates an in-memory profile and marks the simulated source DIVERTED. This occurs on successful submission and can precede detector classification.
2. A repeat submission for a diverted source serves the synthetic entry banner. Once a scored scenario produces an incident, the response engine can independently block the source. To demonstrate exploration after that response, wait for the incident to close and use its operator **divert** action. That deliberately reopens the exercise with a fresh profile.
3. `POST /api/attacker/honeypot-explore` maps a fixed command vocabulary to banner, services, filesystem, database and credentials. `DeceptionEngine.serve_tier` uses fabricated templates and generated values. Paths are display strings, tables are synthetic counts and credential values carry the `sk_decoy_` prefix. Command text has no shell, filesystem or database execution path.
4. Each accepted interaction records the session ID, tier and interaction number in the SQLite operator audit. The fourth **distinct** tier returns the final decoy payload and a heuristic profile, writes the application block and closes exploration. Repeated visits count as interactions. The entry banner participates in the same threshold.
5. The console polls `GET /api/attacker/status`. SQLite blocks and audit rows survive a backend restart. Active profiles, tier counters and registry attempt details are process-local. An operator can remove a block through the existing unblock action. A new diversion starts a new profile.

## Verification evidence

| Check | Result |
|---|---|
| Backend regression | 28 passed, 0 failed, 0 skipped in 131.038 seconds. Edge checks run inside two of these tests. |
| Production build | Vite built 53 modules and emitted a standalone local attacker console. |
| Integration | Tested first submission, repeat diversion, banner, all four exploration areas, duplicate tiers, both paths to the four-tier threshold, repeated denial and a rejected repeat simulation. |
| Access and recovery | Checked anonymous denial, invalid identity, missing fields, invalid command, absence of an active session, blocked preview, restart with a persistent block, audit history and a new session after unblock. |
| Edge | Real console rendered service records, filenames, synthetic credentials and database rows. An unknown typed command showed feedback. The test observed classification, locked controls, operator unblock, recovery and a new simulated launch. The existing dashboard incident regression also passed. |

## Fixes and files

- `backend/qfids/api/server.py` reconciles status with persistent blocks, validates exploration eligibility, protects operator previews, records tier activity and applies the same profiling rule to console commands and return visits through the banner.
- `backend/qfids/core/quantum_honeypot.py` starts fresh profiles with independent identifiers and supports local entropy during offline tests.
- `attacker-console/index.html` handles session errors and lockout recovery and identifies application-level blocking.
- `frontend/vite.config.js` packages the existing console with installed React libraries. FastAPI prefers this built file. The original HTML remains the fallback.
- `backend/tests/test_workspace.py` and `backend/tests/browser.mjs` contain the new HTTP, restart and Edge checks.

## Reproduce on Windows

Run in a separate PowerShell terminal from the repository root with the existing virtual environment, frontend dependencies and Edge installed:

~~~powershell
Push-Location frontend
npm.cmd run build
Pop-Location
Push-Location backend
$env:QFIDS_HONEYPOT_OFFLINE = '1'
$env:QFIDS_EDGE = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$env:QFIDS_DB_PATH = Join-Path $env:TEMP ("qfids-honeypot-" + [guid]::NewGuid() + ".sqlite3")
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
Pop-Location
git diff --check
~~~

## Boundaries and remaining manual checks

The operator session authorizes the console. A simulated IP is a scenario label shared by trusted operators; it provides no independent user authentication. The lock applies to that simulated source in QF-IDS. Windows Firewall and external machines are outside this workflow. Profiling classifications are rules over the selected tiers and interaction timing. The service uses a single-process in-memory profile store. Concurrent multi-worker operation, abrupt termination partway through an audit write, live external randomness and the CDN fallback were outside this run.

For a mentor rehearsal, build the frontend, sign in at the local dashboard, open `http://127.0.0.1:8000/attacker` on the same host, and use a dedicated demonstration database. Check the four-tier lockout and the matching operator audit on the presentation laptop. The offline tests exercised the local entropy fallback.
