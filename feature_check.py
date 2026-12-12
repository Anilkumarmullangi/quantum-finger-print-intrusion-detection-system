import sys
import json
import numpy as np

sys.path.insert(0, "backend")

from qfids.core.detector import extract_features, FEATURE_NAMES

with open("backend/data/quantum_noise_dataset.json") as f:
    data = json.load(f)

for segment in data["segments"]:
    windows = [
        extract_features(np.array(segment["samples"][i:i+30]))
        for i in range(0, 150, 30)
    ]

    x = np.array(windows)

    print("\n" + segment["label"])
    for j, name in enumerate(FEATURE_NAMES):
        print(
            f"{name}: median={np.median(x[:,j]):.4f}, "
            f"min={np.min(x[:,j]):.4f}, max={np.max(x[:,j]):.4f}"
        )
