# Measured results

## Simulated BB84 batches

| Rule | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 | False-positive rate | Runs detected / 24 | Median batches to first alert in detected runs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| threshold | 468 | 15 | 252 | 345 | 75.28% | 96.89% | 65.00% | 77.81% | 4.17% | 24 | 1.0 |
| forest | 522 | 0 | 198 | 360 | 81.67% | 100.00% | 72.50% | 84.06% | 0.00% | 21 | 1 |
| combined | 377 | 0 | 343 | 360 | 68.24% | 100.00% | 52.36% | 68.73% | 0.00% | 21 | 1 |

![Measured BB84 rule performance](../research/bb84.png)

Detector processing took 9.24 ms median and 14.94 ms at the 95th percentile. Wall-clock time to display an incident was not measured.

## Reconstructed flow sample

| Seed | Accuracy | Precision | Recall | F1 | False-positive rate | Rows/second including training |
|---:|---:|---:|---:|---:|---:|---:|
| 42 | 98.64% | 98.28% | 100.00% | 99.13% | 6.11% | 7,556 |
| 43 | 99.26% | 99.06% | 100.00% | 99.53% | 3.33% | 8,254 |
| 44 | 99.01% | 98.75% | 100.00% | 99.37% | 4.44% | 7,368 |
| 45 | 99.14% | 98.90% | 100.00% | 99.45% | 3.89% | 8,408 |
| 46 | 99.26% | 99.06% | 100.00% | 99.53% | 3.33% | 8,580 |

Environment: Windows-11-10.0.22631-SP0, Python 3.12.4, NumPy 2.5.5, SciPy 1.18.1, scikit-learn 1.9.1.

These flow scores apply only to the bundled reconstructed sample. The BB84 forest missed three entire interception runs. Requiring both rules reduced batch recall. See [protocol](../METHODOLOGY.md) and [raw observations](../research/results.json).

## How to defend these numbers

The study fitted on 420 benign flows and evaluated the remaining 180 benign plus 630 attack flows per seed. For BB84 it crossed two pulse counts and two noise levels with three seeds and three interception fractions. Each trial contributed 30 measured batches after clean conditioning. Interception enabled defines a positive batch. Overlapping windows are correlated. The first-alert median excludes undetected runs. The report times detector computation, excluding acquisition, transport and rendering.
