# Phase 0 project audit
Reviewed the Git checkout at aad19a743c6127d6f9dc708714b9ead3eb9b1df1. The phase0-baseline branch records its original tracked contents. The earlier review used a separate download. This checkout contains a Python 3.12 environment, installed frontend packages and a reconstructed CSV alongside the generated JSON.

## Verification
All 27 application Python files parsed. The Vite production build transformed 45 modules. Calling the root handler returned ch-a through ch-d and 48 ticks on a simulated channel completed with a SAFE classification. The HQNN module passed its round trip, tamper and wrong-key examples. All seven defense self-check flags passed. These checks cover individual paths. Browser rendering, HTTP/WebSocket transport, Firebase persistence and live packet capture still need integration checks. No standalone application test suite was found.

## Findings by priority
1. Research validity. In backend/qfids/core/manager.py the CICIDS incident path requires both the true attack flag and a model alert. This suppresses false positives in the incident count. Score every window before comparing predictions with labels.
2. Data provenance. The default JSON has 600 benign and 1,200 generated attack flows. The separate CSV README describes 1,230 reconstructed rows. The loader reads JSON, preferring converted official data when present. Simply copying CSVs as documented does not activate them. Training may pad 600 benign samples with 2,400 synthetic values. Use separate datasets for demonstration and measurement.
3. Access control. Operator controls and the full WebSocket feed lack operator authorization. Legacy portal login accepts email alone. Authentication in Firebase portal routes does not protect the whole API.
4. Integration. The periodic correlation feed checks for Channel.snapshot but the implemented method is _snapshot. The adaptive threshold result is stored while the transition into UNDER_ATTACK still checks the fixed classifier status. Passing module self-checks misses both integration gaps.
5. Reliability. Constant windows can produce undefined skew and kurtosis. The contamination constructor argument is ignored in favor of a literal. The global mode endpoint returns overall success even when a channel reports failure. The UI swallows errors on this path.
6. Documentation. START.md uses incorrect relative paths and channel IDs. The intro animation contains preset health readings. The presentation describes spectral features while the shared detector extracts seven statistical features. Update the README, slides and code guide after behavior is verified.

## Reuse
Keep FastAPI, the channel manager and source adapters, sklearn detector, BB84 simulator, React stream hook and Vite proxy. Preserve the portal and auxiliary demos while improving how the dashboard explains their scope.
