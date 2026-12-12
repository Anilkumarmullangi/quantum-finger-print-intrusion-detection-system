"""Phase 3 benchmark. Print JSON by default; --output creates a new file only."""
import argparse
import csv
import hashlib
import json
import math
import os
import platform
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

import numpy as np
import scipy
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from qfids.core.detector import QFIDSDetector
from qfids.core.flow_evaluation import SAMPLE, evaluate


def identify(path):
    return {"path":path.relative_to(ROOT).as_posix(), "sha256":hashlib.sha256(path.read_bytes()).hexdigest()}


def photon_trial(segments):
    clean, *held = segments
    assert not clean["is_attack"]
    detector = QFIDSDetector("offline", baseline_size=len(clean["samples"])//30,
                             thr_suspicious=.45, thr_attack=.65)
    detector.bulk_train(np.array(clean["samples"]))
    result = []
    for segment in held:
        samples = segment["samples"]
        statuses = Counter()
        scores = []
        for start in range(0, len(samples)-29, 30):
            detector.window.clear()
            for value in samples[start:start+30]:
                prediction = detector.push(value)
            statuses[prediction.status] += 1
            scores.append(prediction.score)
        result.append({"label":segment["label"], "is_attack":segment["is_attack"],
                       "statuses":statuses, "trailing_samples":len(samples)%30,
                       "score_min_median_max":np.quantile(scores,[0,.5,1]).tolist()})
    return {"seed":42,"training_windows":len(clean["samples"])//30,"training_remainder":len(clean["samples"])%30,
            "warning":.45,"attack":.65,"window":30,"segments":result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    os.environ["QFIDS_SEED"] = "42"
    start = perf_counter()
    data = SAMPLE.parents[1]
    replay_path = data / "cicids2017_subset.json"
    photon_path = data / "quantum_noise_dataset.json"
    replay = json.loads(replay_path.read_bytes())
    flows = replay["flows"]
    columns = replay["metadata"]["feature_columns"]
    segments = json.loads(photon_path.read_bytes())["segments"]
    with SAMPLE.open(encoding="utf-8-sig", newline="") as f:
        header,*rows = csv.reader(f)
    inventory = {
        "csv":dict(identify(SAMPLE),columns=header,rows=len(rows),
                   empty_cells=sum(not v.strip() for row in rows for v in row),
                   duplicate_rows=len(rows)-len(set(map(tuple,rows)))),
        "flow_replay":dict(identify(replay_path),rows=len(flows),fields=columns,
                           labels=Counter(r["label"] for r in flows),
                           missing_or_nonfinite=sum(not isinstance(r["features"].get(k),(int,float))
                                                    or not math.isfinite(r["features"][k]) for r in flows for k in columns),
                           duplicate_vectors=len(flows)-len({tuple(r["features"].get(k) for k in columns) for r in flows})),
        "modeled_photons":dict(identify(photon_path), segments=[
            {"label":s["label"],"count":len(s["samples"]),"distinct_values":len(set(s["samples"])),
             "missing_or_nonfinite":sum(v is None or not math.isfinite(v) for v in s["samples"])} for s in segments])
    }
    runs=[]
    for seed in range(42,47):
        then=perf_counter()
        report=evaluate(SAMPLE.read_bytes(), SAMPLE.name, seed)
        runs.append(dict(report, seconds=perf_counter()-then))
    output={"python":platform.python_version(),"sklearn":sklearn.__version__,"numpy":np.__version__,
            "scipy":scipy.__version__,"inventory":inventory,"flow_runs":runs,
            "photon_replay":photon_trial(segments),"seconds":perf_counter()-start}
    serialized=json.dumps(output,indent=2,allow_nan=False)+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            f.write(serialized)
    else:
        print(serialized,end="")


if __name__=="__main__":
    main()
