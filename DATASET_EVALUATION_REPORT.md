# Phase 3 dataset evaluation

## Executive summary

On the bundled reconstructed CICIDS-format CSV, seed 42 detected 630/630 labeled attack flows and flagged 11/180 held-out benign flows. On a separate modeled photon series, the rolling detector missed all ten held-out attack windows. These are different inputs, models and units of evaluation. Neither experiment measures accuracy on the user's Wi-Fi. Validation against verified original CICIDS-2017 traffic remains outstanding.

## Dataset inventory

| Repository asset | Provenance and contents | Quality and use |
|---|---|---|
| `backend/data/cicids2017/cicids2017_subset.csv` | Reconstructed CICIDS-format sample, identified in the accompanying README. 1,230 rows, 14 columns including Label, source IP and destination port. | No blank cells, duplicate full rows, duplicate selected vectors or rejected rows. Seven numeric fields enter the offline benchmark. Overall 600 benign / 630 attack. |
| `backend/data/cicids2017_subset.json` | Separate generated schema-compatible flow replay. 1,800 flows, 12 numeric feature fields. BENIGN 600; PortScan, DDoS, SSH-Patator and DoS Hulk 300 each. | Zero missing/nonfinite feature measurements and zero duplicate full feature vectors. The replay loader reserves the first half of unique benign flows for training (300 here) and streams the remaining 1,500. It derives scalar intensity from rates, flags, direction, size and timing. The CSV metrics do not describe this replay. |
| `backend/data/quantum_noise_dataset.json` | Modeled photon-detector series, version 1.1 per metadata. Four ordered 150-sample segments: clean, mitm, clean, replace. One scalar per sample. | Zero missing/nonfinite values. The segments contain 142, 143, 137 and 142 distinct numeric values respectively. Repeated measurements are retained as observations. The first clean segment supplies training; the second clean segment is separate test data. |

`research/results.json` contains prior experimental outputs. The converter can read separately supplied daily CSVs; an installed adapter or a matching schema does not establish original provenance. No external dataset was downloaded. All three input SHA-256 values and the full feature inventory are in [the measured JSON](research/phase3_dataset_results.json).

## Preprocessing, split and leakage audit

The HTTP dataset evaluator and the reproduction script call the same `qfids.core.flow_evaluation.evaluate`. It accepts UTF-8 with optional BOM and falls back to Windows-1252. It resolves named column aliases and normalizes recognized labels after trimming and lowercasing. It counts wrong-width rows, unknown/blank labels and invalid measurements; values must be finite and between zero and 1e30 inclusive. No imputation, separate scaling, oversampling, class weighting or post-test threshold selection is used.

The seven fields are duration, forward packets, backward packets, bytes/s, packets/s, forward mean packet length and backward mean packet length. Labels, identifiers, ports and unused fields never enter the forest. Identical selected feature tuples are counted once; conflicting labels stop evaluation. Two previously silent ambiguities now fail explicitly: two CSV columns mapping to one required field, and identical numeric JSON replay features with conflicting labels.

For each seed, shuffle distinct benign vectors in input order with Python's seeded RNG. Fit on the first floor(70%) of benign vectors, then test the other benign vectors plus every attack vector. Seed 42 has 420 training and 810 held-out rows. One regression inspects the actual matrices passed to fit and scoring and checks that the partitions are disjoint. At least 20 distinct benign examples are required, which guarantees a nonempty benign holdout. Attack-only or empty input cannot fit the model. Benign-only input is valid and undefined rate denominators return JSON null.

**Scope of independence.** A seed-42 source-IP cross-check found 12 distinct train IPs, 13 test IPs and 12 shared IPs. IP is excluded as a feature, but related traffic can still share statistical characteristics. There is no verified capture-day, session or host separation. The five runs reuse all 630 attack rows; they are sensitivity checks, not five independent corpora. The sample is approximately balanced overall but the holdout is 77.78% attacks. A change in prevalence can change accuracy and precision.

## Offline flow model and results

Isolation Forest uses 120 trees, contamination 0.04, all seven features, bootstrap disabled, default auto sample size (256 here) and a fixed random state matching the split seed. The fitted offset comes only from training. A decision value below zero predicts attack; exactly zero predicts benign. Lower values indicate greater anomaly. This binary evaluator has no WARNING class.

**Seed 42 confusion matrix** (rows are actual labels)

| Actual | Predicted benign | Predicted attack |
|---|---:|---:|
| Benign | 169 TN | 11 FP |
| Attack | 0 FN | 630 TP |

| Accuracy | Precision | Recall | Specificity | F1 | False-positive rate | False-negative rate |
|---:|---:|---:|---:|---:|---:|---:|
| 98.64% | 98.28% | 100.00% | 93.89% | 99.13% | 6.11% | 0.00% |

| Actual category | Held out | Predicted attack | Predicted benign |
|---|---:|---:|---:|
| BENIGN | 180 | 11 | 169 |
| DoS Hulk | 180 | 180 | 0 |
| PortScan | 150 | 150 | 0 |
| DoS Slowloris | 120 | 120 | 0 |
| FTP-Patator | 90 | 90 | 0 |
| SSH-Patator | 90 | 90 | 0 |

The model predicts a binary anomaly; the category breakdown groups those predictions by known ground truth. Each of the 11 false positives remains in the denominator. Seed-42 decision values (minimum / median / maximum) were −0.09214 / 0.07766 / 0.14849 for benign flows and −0.20985 / −0.16860 / −0.09892 for attacks. Complete quartiles are in the artifact.

| Seed | Train-fitted offset | TP | FP | TN | FN | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|
| 42 | −0.52861 | 630 | 11 | 169 | 0 | 98.64% |
| 43 | −0.53646 | 630 | 6 | 174 | 0 | 99.26% |
| 44 | −0.54011 | 630 | 8 | 172 | 0 | 99.01% |
| 45 | −0.53880 | 630 | 7 | 173 | 0 | 99.14% |
| 46 | −0.54120 | 630 | 6 | 174 | 0 | 99.26% |

## Separate rolling-fingerprint experiment

The benchmark uses the existing `QFIDSDetector` with seed 42. Five disjoint 30-observation windows from the first modeled clean segment train the baseline. Each held-out segment is evaluated in five disjoint windows; clearing the window at boundaries avoids mixed labels and gives each sample one use. No trailing samples were dropped. This samples the detector at non-overlapping window boundaries; the live application normally scores overlapping windows.

The pre-existing cutoffs are 0.45 for SUSPICIOUS and 0.65 for ATTACK, inclusive. Below 0.45 is SAFE. The 15 test windows all scored SAFE. Median scores were 0.286 for mitm, 0.198 for held-out clean and 0.038 for replace. The largest attack score was 0.378. With ATTACK as positive: TP 0, FP 0, TN 5, FN 10; accuracy 33.33%, precision undefined, recall 0%, specificity 100%, F1 0%, FPR 0%, FNR 100%. Counting SUSPICIOUS as positive also leaves these counts unchanged. Five training windows and one held-out segment per scenario are weak evidence for baseline generalization. The thresholds were preserved.

Live PCAP observes packet arrival timing under hardware and scheduling conditions. A dashboard simulation can also know which synthetic scenario was submitted. Neither source of information was used to label the CSV benchmark.

## Reproduction and verification

Working tree based on `final-mentor-release`. Python 3.12.4, scikit-learn 1.9.1, NumPy 2.5.5, SciPy 1.18.1. Input CSV SHA-256: `a3ebeea285e1feb0498ca0b626fe96405d7fe967e36872f1233d55753dddc4e5`. The recorded benchmark took 0.870 seconds internally, excluding interpreter startup. An independent repeat matched every non-timing JSON field.

From the repository root in PowerShell:

~~~powershell
# Prints a new run to stdout without changing any existing artifact.
.\backend\venv\Scripts\python.exe -B research\evaluate_datasets.py
# Optionally save under a new name. The writer refuses to replace an existing file.
$out = Join-Path $env:TEMP ("qfids-datasets-" + [guid]::NewGuid() + ".json")
.\backend\venv\Scripts\python.exe -B research\evaluate_datasets.py --output $out
Push-Location frontend
npm.cmd run build
Pop-Location
Push-Location backend
$env:QFIDS_EDGE = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$env:QFIDS_HONEYPOT_OFFLINE = '1'
$env:QFIDS_DB_PATH = Join-Path $env:TEMP ("qfids-phase3-"+[guid]::NewGuid()+".sqlite3")
.\venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
Pop-Location
git diff --check
~~~

Full backend regression: **45 passed, 0 failed, 0 skipped in 221.099 seconds**, including eight new dataset tests, the HTTP dataset route and the existing Edge workflows. The production frontend built 54 modules. The original CICIDS-2017 external validation experiment was unavailable and was not counted as an automated test. No test data was used to tune thresholds.

Phase 3 changed `backend/qfids/core/flow_evaluation.py` and `backend/qfids/core/cicids_source.py`. New files are `backend/tests/test_dataset_evaluation.py`, `research/evaluate_datasets.py`, `research/phase3_dataset_results.json` and this report. Existing datasets, saved reports and the demo database were preserved.
