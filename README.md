# QF-IDS student research workspace

QF-IDS monitors four channels, extracts statistical fingerprints and records anomalies for a local operator to investigate. The dashboard identifies the source of each channel. The default demo runs entirely on a laptop. BB84 and the four-qubit HQNN are software experiments.

Start with [Windows installation](INSTALLATION.md) and the [demonstration guide](USER_GUIDE.md). For the report, see [architecture](SYSTEM_ARCHITECTURE.md), [methodology](METHODOLOGY.md), [measurements](EXPERIMENT_RESULTS.md), [verification](TEST_REPORT.md) and [references](REFERENCES.md).

Adapted from Dhanik G K's Quantum Fingerprint Intrusion Detection project. The upstream README identifies the MIT License. Credit the original author and distinguish your team's dashboard, evaluation, persistence and verification work when submitting.

## Local release startup

From the repository root run `.\start_backend.ps1` and `.\start_frontend.ps1` in separate PowerShell terminals. Use Ctrl+C to stop each. See [mentor demonstration](MENTOR_DEMO_READINESS.md).
