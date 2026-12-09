# Viva practice — 63 questions

## Basic project questions

**1. What question does QF-IDS answer?**  
Does this channel's recent activity differ enough from its clean baseline to warrant investigation?

**2. What does a channel represent?**  
One monitored logical stream with its own source, detector and response state.

**3. Why have four channels?**  
They let the demo show independent sources and states side by side on one machine.

**4. What is a fingerprint here?**  
Seven statistics describing a recent window of scalar observations.

**5. What does the operator see first?**  
A login form, followed by the workspace and channel snapshots once the service streams them.

**6. How would you summarize your engineering work?**  
Demonstrate the integrated monitoring, investigation, persistence and evaluation workflow; attribute inherited code and identify your own documented changes.

**7. Examiner follow-up: Where is the quantum advantage?**  
The study did not measure one. The anomaly classifier is classical; the quantum protocols are simulated experiments.

## Cybersecurity questions

**8. What is an intrusion detection system?**  
It flags observations consistent with suspicious activity for investigation.

**9. Can a warning identify a person?**  
No. It reflects a channel deviation; a scenario address is assigned metadata.

**10. What does the block action affect?**  
Local application handling for a controlled scenario identity. It does not install a Windows firewall rule.

**11. Why restrict demo addresses?**  
Documentation-range identities keep the local response demonstration distinct from external hosts.

**12. Why separate investigation from detection?**  
The detector reports a numerical change. An operator records a decision about an incident.

**13. What protects a downloaded BB84 report?**  
Browser AES-256-GCM provides confidentiality and integrity under a passphrase-derived key.

**14. Examiner follow-up: Does export encrypt the database?**  
No. The browser encrypts a separate downloadable copy; SQLite operational records remain plaintext.

## Machine learning questions

**15. Why Isolation Forest?**  
It can learn typical clean behaviour without requiring labelled examples of every incident type.

**16. How does isolation work?**  
Random splits partition features. Points isolated in shorter paths tend to be unusual.

**17. Which seven statistics are used?**  
Mean, variance, standard deviation, skewness, excess kurtosis, range and interquartile range.

**18. Why use a moving window?**  
It captures changes in distribution that a single sample cannot describe.

**19. Why train on disjoint windows?**  
It reduces near-duplicate training vectors that would arise from overlapping observations.

**20. How do warning and attack differ?**  
Defaults are 0.45 and 0.65 on the calibrated channel score; the application allows configuration.

**21. Examiner follow-up: Is 0.85 an 85% probability of attack?**  
No. It reports a clipped deviation from the distribution of training scores.

## Quantum computing questions

**22. How is a qubit simulated here?**  
The HQNN uses complex amplitudes; the BB84 module samples preparation and measurement outcomes numerically.

**23. How many amplitudes for four qubits?**  
Sixteen, one per computational basis state.

**24. What does a rotation gate do?**  
It changes amplitudes or relative phases according to an angle.

**25. What does CNOT do?**  
It flips the target qubit conditional on the control being one on a computational basis component.

**26. What does a Z expectation measure?**  
The probability of observing zero minus the probability of observing one.

**27. Is a quantum processor required?**  
No. These calculations run on the host CPU.

**28. Examiner follow-up: Is the random seed a quantum randomness source?**  
No. A seed makes a classical pseudo-random simulation repeatable.

## BB84 questions

**29. What do Alice and Bob choose?**  
Alice chooses a bit and basis. Bob chooses a measurement basis.

**30. What is sifting?**  
Keep detected pulses for which the preparation and measurement bases match.

**31. What does Eve do?**  
For intercepted pulses she measures in a random basis and resends her measured bit in that basis.

**32. How is QBER estimated?**  
Divide disagreements by the number of revealed sifted bits.

**33. Why does ideal full interception give 25% expected error?**  
Half of Eve's bases are wrong; in that case Bob disagrees with Alice half the time.

**34. Why might the UI show an unavailable estimate?**  
Fewer than four sifted detections leaves no sampled QBER under this implementation.

**35. Examiner follow-up: Does high QBER prove interception?**  
No. Noise and finite sampling can also raise QBER, and the simulator does not perform key reconciliation or privacy amplification.

## HQNN questions

**36. What enters the circuit?**  
Four normalized numerical values control four input rotations.

**37. How many layers and angles?**  
Two layers, each with four RY and four RZ angles, for sixteen layer parameters.

**38. How are qubits coupled?**  
Each layer uses a ring of four CNOT gates.

**39. What produces the circuit parameters?**  
The cipher derives them from key material. It does not fit them on attack labels.

**40. How is ciphertext formed?**  
The basic cipher XORs plaintext with nonce-and-counter-dependent keystream bytes derived from the circuit and hash.

**41. How is tampering checked?**  
The basic decryptor verifies HMAC-SHA256 over nonce and ciphertext before recovering plaintext.

**42. Examiner follow-up: Can a channel name reproduce the HQNN key?**  
No. The adapter makes a fresh private exchange and the key derivation uses a random salt. The channel name only identifies the source.

## Database and backend questions

**43. What launches the backend?**  
Uvicorn loads main:app, which exposes the FastAPI application.

**44. What travels over the WebSocket?**  
Initial incidents and logs, channel ticks and totals, log entries and incident-step updates.

**45. Why also use HTTP?**  
Commands, uploads, authentication and historical queries have distinct request/response operations.

**46. What tables exist?**  
accounts, sessions and records. Different record kinds share the records table.

**47. What happens on repeated incident saves?**  
The unique kind/key combination updates the body of the same incident record.

**48. How does local password checking work?**  
A fresh salt and scrypt produce a stored verifier. Login derives again and uses a constant-time comparison.

**49. Examiner follow-up: Can a restarted process recognize a browser session?**  
Yes, if the session digest and unexpired timestamp remain in the same database and the browser sends its cookie.

## Testing and evaluation questions

**50. What did the browser test exercise?**  
Operator sign-in, four live traces, a recorded simulated incident and the investigation action.

**51. How was restart persistence demonstrated?**  
A new service process reopened the same test database and recovered the reviewed incident and monitoring state.

**52. What dataset was measured?**  
The bundled reconstructed CICIDS-format sample with 600 benign and 630 attack flows.

**53. What does recall measure?**  
The fraction of actual positive examples detected, TP/(TP+FN).

**54. What does precision measure?**  
The fraction of positive predictions that are correct, TP/(TP+FP).

**55. Why report false-positive rate as well as accuracy?**  
It exposes how often benign records trigger alarms. Seed 42 flagged 11 of 180 test benign rows.

**56. Examiner follow-up: Why report misses alongside median time to alert?**  
The delay statistic excludes undetected runs. The forest missed three of 24 positive BB84 runs.

## Limitations and future improvements

**57. What would improve external validity?**  
Evaluate separately collected traffic from another day, device or site with independently established labels.

**58. Why avoid quoting flow accuracy for network capture?**  
The offline forest sees seven flow columns; capture mode scores rolling timing fingerprints.

**59. What would validate capture on the demo laptop?**  
A functioning capture provider, selected interface, observed packets during ordinary traffic and a verified stop.

**60. What is the risk of enrolment on contaminated traffic?**  
The baseline can learn abnormal activity as normal, reducing later sensitivity.

**61. What would be needed for secure QKD-derived encryption?**  
An authenticated protocol, reconciled and privacy-amplified keys, explicit key provenance, lifecycle handling and independent security validation.

**62. How would you measure end-to-end latency?**  
Timestamp source observation, classification and browser display for the same event, accounting for clock alignment.

**63. Examiner follow-up: Why did combining rules lower recall?**  
Both rules had to fire on the same batch. This removed forest positives and produced 52.36% recall versus 72.50% for the forest alone.
