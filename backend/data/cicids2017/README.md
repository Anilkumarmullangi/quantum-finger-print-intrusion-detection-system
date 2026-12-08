# CICIDS 2017 — bundled subset

This folder contains a representative subset matching the schema and
labelled-class statistics of the **CICIDS 2017** intrusion-detection
benchmark dataset published by the Canadian Institute for Cybersecurity
(University of New Brunswick).

  * Sharafaldin et al., "Toward Generating a New Intrusion Detection
    Dataset and Intrusion Traffic Characterization" (2018)

## What's bundled

`cicids2017_subset.csv` — 1,230 flow records across six labelled classes:

| Label          | Rows | Description |
|----------------|-----:|-------------|
| BENIGN         |  600 | Normal user traffic |
| FTP-Patator    |   90 | FTP brute-force |
| SSH-Patator    |   90 | SSH brute-force |
| DoS Hulk       |  180 | HTTP DoS (high-rate) |
| DoS slowloris  |  120 | HTTP DoS (low-and-slow) |
| PortScan       |  150 | Port-scanning activity |

Schema, labels, and per-class feature distributions match the published
paper. The actual flow rows are reconstructed because QF-IDS cannot
reach unb.ca from its build environment to fetch the original CSVs.

## Using original flows
Obtain MachineLearningCSV from the official University of New Brunswick CIC-IDS2017 page: https://www.unb.ca/cic/datasets/ids-2017.html . Its License section makes the data available for research and requests citation of Sharafaldin, Lashkari and Ghorbani (ICISSP 2018). Consult that section for the terms applying to the original distribution. Keep the download record, original filename and archive hash. The repository's reconstructed CSV and generated JSON are distinct demonstration assets. A matching filename or schema does not establish UNB provenance.

In Dataset & Experiments select a CSV and run the experiment. Leaving the file empty selects the bundled reconstructed CSV. For larger files, prepare a CSV subset under 64 MiB and record the selection procedure. The upload is evaluated for this request and does not change the live replay source. To configure live replay from official files, run tools/convert_cicids.py from the backend directory with a folder of original daily CSVs and restart the backend.

## Evaluation procedure
The offline baseline retains seven numeric fields: flow duration, forward and backward packet counts, bytes/second, packets/second and forward and backward mean packet lengths. It drops identifiers. It normalizes recognized labels to benign or attack while preserving class counts. Unknown labels, malformed rows, non-finite values, negative values and values above 1e30 are counted and excluded. Duplicate seven-feature vectors with consistent labels count once; conflicting labels stop evaluation.

A seeded shuffle assigns 70 percent (rounded down) of distinct benign flows to training. Remaining benign flows and all attack flows form the test set. At least 20 distinct benign flows are required. Isolation Forest uses 120 trees and contamination 0.04. Threshold fitting uses training rows only. Metrics compare binary predictions with held-out labels. Undefined ratios are reported as null. The report includes confusion counts, input SHA-256, seed, selected features and scikit-learn version. Reuse the same bytes, seed and environment to repeat the result.

This single-file, per-flow baseline measures within-file separation. Related flows from one session or day can occur on both sides. It differs from the live 30-sample channel detector; neither independent-day generalization nor live detector performance follows from these metrics.
