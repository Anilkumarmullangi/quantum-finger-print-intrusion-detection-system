import sys
import json
import numpy as np

sys.path.insert(0, "backend")

from qfids.core.detector import QFIDSDetector

with open("backend/data/quantum_noise_dataset.json") as f:
    data = json.load(f)

detector = QFIDSDetector("calibration", baseline_size=5, window_size=30)
detector.bulk_train(np.array(data["segments"][0]["samples"]))

training_scores = detector._iforest.score_samples(
    np.vstack(detector._train_pool)
)

print("Training windows:", len(detector._train_pool))
print("Training score median:", np.median(training_scores))
print("Training score std:", np.std(training_scores))
print("Calibration minimum:", detector._score_min)
print("Calibration maximum:", detector._score_max)
print("Training score range:", np.min(training_scores), "to", np.max(training_scores))
