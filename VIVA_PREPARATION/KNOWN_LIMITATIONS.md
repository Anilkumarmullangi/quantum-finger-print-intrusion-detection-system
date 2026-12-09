# Claim register for the examiner

| Status | Evidence and boundary |
|---|---|
| Implemented and exercised | Six repository tests passed in 28.645 seconds during handover. Edge signed in, viewed live traces and the recorded simulated incident, and marked it investigated. A restarted backend recovered persistent state. |
| Implemented and exercised independently | Node Web Crypto executed the actual quantumReport.js helper. Correct passphrase recovered the report; wrong passphrase and modified ciphertext were rejected. The browser download and file-picker interaction was not part of that check. |
| Simulated | BB84 events and HQNN amplitudes are software calculations. The honeypot terminal transcript is illustrative. Controlled scenario addresses and local response actions describe application state. |
| Hardware-dependent | Scapy requires an available Windows packet-capture provider, suitable interface and sufficient access. The test reported provider unavailable. Live packet acquisition on this machine remains unverified. |
| Evaluated offline | The bundled reconstructed flow sample and seeded simulated BB84 batches support the published measurements. No independent site, day or device split was evaluated. |
| Unverified | Physical QKD, end-to-end optical key distribution, operating-system firewall protection, production-scale throughput and end-to-end alert latency have no demonstration evidence here. Optional external services were outside the local acceptance test. |

## HQNN key provenance

Each encryption uses the active channel’s BB84 adapter for a fresh 4,096-pulse simulation. The server excludes revealed and disagreeing bits, rejects sampled QBER above 11% or insufficient material, and derives a key with HKDF-SHA256. Only the authenticated operator session can retrieve its exchange for decryption. Keys expire after ten minutes and are discarded on logout or restart. Comparing Alice and Bob inside one simulator is an educational shortcut, not a reconciliation protocol.

## Other boundaries

Incident creation can depend on scenario metadata in addition to the score. Models can mistake ordinary drift for an intrusion. Imported-PCAP and external-randomness baselines have additional comparability limits. SQLite records contain plaintext operational data; localhost HTTP is the intended deployment. Browser simulation checks do not certify cryptographic security. Before a broader claim, evaluate independent labelled captures, measure false alerts over time, test end-to-end latency and validate deployment access controls.
