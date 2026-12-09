# Evaluation protocol

Run these commands from the repository root in PowerShell. The first command replaces research/results.json with a fresh machine-specific run. The second regenerates the results report and chart.

~~~powershell
.\backend\venv\Scripts\python.exe -B research\evaluate.py
powershell -NoProfile -ExecutionPolicy Bypass -File research\report.ps1
~~~

**Flow classification.** The bundled reconstructed CSV has 600 benign and 630 labelled attack flows. Seven measurements describe duration, forward and backward packet counts, byte and packet rates, and directional mean lengths. The loader validates values, removes duplicate feature tuples and rejects conflicting labels. For each seed from 42 through 46, fit a 120-tree Isolation Forest with contamination 0.04 to 420 benign flows. Test on the remaining 180 benign flows and all 630 attacks. The five runs reuse attack records and cannot establish a confidence interval for unseen networks. Time covers parsing, fitting and prediction in memory.

**BB84 simulation.** Cross 100 and 200 pulses per batch with basis misalignment 0.015 and 0.05. For each configuration generate 900 clean training observations with seed 7. Train on 30 baseline windows of 30 samples. For seeds 101, 202 and 303 warm the rolling detector with 30 clean batches. Then measure 30 valid batches at each interception fraction (0, 0.25 or 1), using seed + 1000. Reuse the same observations across rules. A positive label means interception was enabled. Missing QBER estimates are omitted. Compare fixed QBER above 0.11, the forest ATTACK decision, and their conjunction. Overlapping windows yield correlated observations. The benchmark uses its own baseline size.

**Interpretation.** Precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is their harmonic mean, accuracy is (TP+TN)/total and false-positive rate is FP/(FP+TN). Delay counts valid batches through the first alert, starting at one. Report missed runs separately. Processing time measures the detector call on this CPU. Network transport, packet acquisition, browser rendering and physical hardware latency are outside the measurement. See [hardware inventory](HARDWARE_COMPATIBILITY.md).
