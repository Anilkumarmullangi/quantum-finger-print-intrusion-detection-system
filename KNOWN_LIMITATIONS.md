# Known limitations
- Simulated BB84 error rates depend on channel noise and finite sample size. Elevated QBER indicates disturbance and cannot identify its cause by itself.
- Built-in detector and encryption examples provide functional checks. They establish neither accuracy on independent captures nor cryptographic security. Key rotation can use classical randomness.
- Generated CICIDS-format samples and modeled photon counts cannot support claims about performance on original network captures or laboratory optical measurements.
- In PCAP mode the detector starts from synthetic baseline samples. A busy source or recent source is an attribution heuristic. Network-wide blocking and traffic rerouting have not been established.
- Default demo identity and unauthenticated operator routes limit shared deployment. Restarting the process discards in-memory records. Firebase availability and tenant isolation require separate verification.
- The current build and Python checks leave browser interaction, reconnect handling, live capture, cloud persistence, sustained load and detection latency unmeasured.
- Preserve the upstream author's credit. The README claims MIT licensing. A standalone license file was not found in the tracked inventory. Verify upstream notices before distributing a derivative.
