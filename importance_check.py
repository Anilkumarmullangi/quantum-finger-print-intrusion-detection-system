import sys
import json
import numpy as np

sys.path.insert(0, "backend")

from qfids.core.detector import QFIDSDetector, FEATURE_NAMES

with open("backend/data/quantum_noise_dataset.json") as f:
    data = json.load(f)

detector = QFIDSDetector("analysis", baseline_size=5, window_size=30)
detector.bulk_train(np.array(data["segments"][0]["samples"]))

importance = detector._iforest.feature_importances_

print("FEATURE IMPORTANCE")
for name, value in sorted(
    zip(FEATURE_NAMES, importance),
    key=lambda x: x[1],
    reverse=True
):
    print(f"{name}: {value:.4f}")
