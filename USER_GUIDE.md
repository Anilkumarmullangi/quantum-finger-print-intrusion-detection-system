# Local demonstration

1. Start both services using [the installation guide](INSTALLATION.md). Sign in with the local operator key.
2. In Overview wait for **Stream live** and four channels. Check the source label before interpreting a trace. Open Live Monitoring and inspect one channel's recent observations.
3. In Fingerprint Analysis inspect the window statistics. In Threat Detection review the detector state and score. An alert reflects deviation from the channel's baseline.
4. In Incident Management open a recorded simulated incident, inspect its source and response history, then choose **Mark investigated**. Restart the backend and reopen the incident to demonstrate persistence. For a repeatable demonstration that generates its own incident and exercises the browser, run the commands in [the test report](TEST_REPORT.md).
5. Open Dataset & Experiments to evaluate the bundled flow sample, inspect the confusion counts and revisit saved experiments. In Quantum Security examine the BB84 and HQNN simulations. Describe any replay as replay during the viva.

For capture prerequisites see [hardware compatibility](HARDWARE_COMPATIBILITY.md). For local accounts, response actions and storage see [the operator guide](OPERATOR_GUIDE.md).

## Local release startup

From the repository root run `.\start_backend.ps1` and `.\start_frontend.ps1` in separate PowerShell terminals. Use Ctrl+C to stop each. See [mentor demonstration](MENTOR_DEMO_READINESS.md).
