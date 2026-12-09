# Release verification

| Check | Evidence | Status |
|---|---|---|
| Branch coverage | All local phase refs ancestral to release; working changes captured at 278c2b5 | Verified |
| UI and transport | Production Vite build; Edge login, eight navigation headings, four live traces, incident investigation; separate Windows launcher rehearsal through Vite proxy | Verified on this machine |
| Detection and response | Local simulated replacement scenario, incident peak score at least 0.65 and investigated record recovered after restart | Verified |
| Authentication and durability | Customer token denied operator access; expired/invalid key lookups rejected; valid SQLite session survives restart | Verified for tested paths |
| Dataset and BB84 experiment | Authenticated bundled evaluator and seeded experiment; QBER equals errors/revealed | Verified on reconstructed/simulated data |
| HQNN | Three encryption routes, correct/wrong keys, tamper, expiry, logout, restart | Verified in software |
| AES report helper | Node Web Crypto round trip, modified ciphertext rejection and wrong-password rejection | Verified at helper level; file picker not automated |
| Hardware | Scapy installed, Windows provider unavailable; unavailable-state assertion passed | Live interface selection, permissions, start/stop and measured packet/byte counts unverified |
| Independent dataset | Checkout contains reconstructed sample only | Authentic CICIDS-2017 evaluation unavailable |
| Installation | Fresh PowerShell processes with existing venv and npm dependencies | Verified startup; clean Windows installation untested |

The browser checks cover rendering and selected interactions. They do not exercise every control. Optional Firebase and customer portal CDN delivery were outside the offline operator rehearsal.
