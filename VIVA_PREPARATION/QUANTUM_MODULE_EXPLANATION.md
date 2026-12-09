# Three independent mechanisms

## BB84 experiment

Alice chooses a random bit and a Z or X basis. Eve, when enabled for a pulse, measures in a random basis and resends the outcome. Bob chooses a basis. A basis mismatch randomizes the outcome. Loss, detector efficiency, dark counts and misalignment model measurement imperfections. Only received pulses with matching Alice/Bob bases are sifted. A random subset is revealed without replacement. The reported QBER equals disagreements / revealed bits. Fewer than four sifted detections gives no estimate. Remaining sifted material would need reconciliation and privacy amplification before use as an established shared secret.

For full intercept/resend on an ideal channel, Eve guesses the wrong basis with probability ½; Bob then disagrees with Alice with probability ½. Expected sifted QBER = ¼. Finite counts vary and ordinary noise also increases QBER. The interactive endpoint returns counts and settings. It does not hand a reconciled key to the report exporter.

## Four-qubit HQNN

NumPy holds 16 complex amplitudes for |0000⟩ and its possible basis states. Encode four values v using RY(πv). Each of two layers applies four RY gates, four RZ gates and the CNOT ring 0→1→2→3→0. There are 16 layer angles. RY(θ) mixes amplitudes with cos(θ/2) and sin(θ/2); RZ changes their relative phases. For each qubit compute ⟨Z⟩=P(0)−P(1) by summing squared amplitude magnitudes. These are exact simulated expectations.

The basic cipher hashes nonce and block counter into four inputs. Key-derived angles determine the circuit output. Quantize each expectation to floor(255(e+1)/2), mix with hash bytes, then XOR the resulting stream with the plaintext. HMAC-SHA256 checks nonce and ciphertext before decryption. No gradient training occurs in this path. Each encryption uses the active channel’s BB84 adapter for a fresh 4,096-pulse simulation. The server excludes revealed and disagreeing bits, rejects sampled QBER above 11% or insufficient material, and derives a key with HKDF-SHA256. Only the authenticated operator session can retrieve its exchange for decryption. Keys expire after ten minutes and are discarded on logout or restart. Comparing Alice and Bob inside one simulator is an educational shortcut, not a reconciliation protocol. The deep cipher and avalanche experiments are additional educational routines in hqnn.py.

## Browser AES-256-GCM report

seal() serializes the report to UTF-8 JSON. A new 16-byte salt and PBKDF2-HMAC-SHA256 with 600,000 iterations derive a 256-bit key from the export passphrase. AES-GCM uses a fresh 12-byte IV and Web Crypto’s default 128-bit tag. The envelope contains format, salt, IV and authenticated ciphertext bytes encoded for JSON. Salt and IV can be public. GCM needs a unique IV per key. On import, openReport() checks the envelope, authenticates and decrypts, then validates the experiment counts and QBER. The passphrase stays in the client. A lost passphrase prevents reopening that export. Browser export, operator login and the experimental HQNN cipher use independent keys.
