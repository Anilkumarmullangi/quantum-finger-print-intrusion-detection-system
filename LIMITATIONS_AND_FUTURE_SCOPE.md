# Known issues and future validation

| Area | Evidence and remaining work |
|---|---|
| Live capture | Scapy imported but `conf.use_pcap` was false and Windows reported service error 1060. Test an actual packet through the detector after installing Npcap. See the [capture procedure](INSTALLATION_GUIDE.md). |
| Detection | Seed-42 metrics describe the bundled reconstructed sample. Repeat with independently sourced, time-separated and host-separated flows before making deployment claims. Measure wall-clock detection delay across repeated scenarios. |
| Quantum demonstration | Alice's private bits come from the OS-backed secrets generator. Bases and channel physics are simulated. The server sees both peers and compares unrevealed bits. HKDF output length alone gives no measured entropy guarantee. |
| Access and blocking | The local operator service uses a one-hour SQLite session. Application blocklist actions operate within QF-IDS. The optional Firebase provider requires separate credentials and an independent integration test. |
| Reproducibility | Backend requirements specify lower bounds. Record the working environment before changing package versions. The installed Windows environment was exercised; a clean-machine install remains a separate check. |

See the [existing limitations](KNOWN_LIMITATIONS.md) for the wider design constraints.
