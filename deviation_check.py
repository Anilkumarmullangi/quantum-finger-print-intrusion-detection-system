import sys
import json
import numpy as np

sys.path.insert(0, "backend")

from qfids.core.detector import QFIDSDetector, FEATURE_NAMES

with open("backend/data/quantum_noise_dataset.json") as f:
    data = json.load(f)

detector = QFIDSDetector("analysis", baseline_size=5, window_size=30)
detector.bulk_train(np.array(data["segments"][0]["samples"]))

print("BASELINE FEATURE CENTER AND SCALE")
for name, center, scale in zip(FEATURE_NAMES, detector.center, detector.scale):
    print(f"{name}: center={center:.4f}, scale={scale:.4f}")

for segment in data["segments"]:
    print("\n" + segment["label"])

    for i in range(0, 150, 30):
        from qfids.core.detector import extract_features
        features = extract_features(np.array(segment["samples"][i:i+30]))
        z = (features - detector.center) / detector.scale

        print(
            f"Window {i//30+1}: "
            f"max_deviation={np.max(np.abs(z)):.3f}, "
            f"mean_deviation={np.mean(np.abs(z)):.3f}"
        )
