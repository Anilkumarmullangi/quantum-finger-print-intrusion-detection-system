import sys
import json
import numpy as np
from collections import Counter

sys.path.insert(0, "backend")

from qfids.core.detector import QFIDSDetector

with open("backend/data/quantum_noise_dataset.json") as f:
    data = json.load(f)

detector = QFIDSDetector(
    "analysis",
    baseline_size=5,
    window_size=30,
    thr_suspicious=0.45,
    thr_attack=0.65
)

clean = data["segments"][0]["samples"]
detector.bulk_train(np.array(clean))

for segment in data["segments"]:
    print("\n" + segment["label"])

    for i in range(0, 150, 30):
        detector.window.clear()

        result = None
        for sample in segment["samples"][i:i+30]:
            result = detector.push(sample)

        if result is not None:
            print(
                f"Window {i//30+1}: "
                f"status={result.status}, "
                f"anomaly_score={result.score:.4f}, "
                f"raw_iforest={result.raw_iforest_score:.4f}"
            )
