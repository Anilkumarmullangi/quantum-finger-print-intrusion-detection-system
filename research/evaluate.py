"""Offline evaluation. Run with the backend virtual environment."""
import json
import os
import platform
import sys
from pathlib import Path
from statistics import median
from time import perf_counter

import numpy as np
import scipy
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"backend"))
from qfids.core.bb84 import BB84Channel
from qfids.core.detector import QFIDSDetector
from qfids.core.flow_evaluation import SAMPLE, evaluate


def observations(seed, count, interception, noise, pulses):
    channel = BB84Channel("study", seed)
    channel.BASIS_MISALIGNMENT = noise
    result = []
    while len(result) < count:
        qber = channel.run_window(pulses, interception).qber
        if qber is not None:
            result.append(qber)
    return result


def metrics(tp, fp, fn, tn):
    def ratio(n,d):
        return n/d if d else None
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,accuracy=ratio(tp+tn,tp+fp+fn+tn),
                precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),
                f1=ratio(2*tp,2*tp+fp+fn),fpr=ratio(fp,fp+tn))


def main():
    os.environ.update(QFIDS_SEED="42",QFIDS_WARN="0.45",QFIDS_ALERT="0.65")
    flows=[]
    for seed in (42,43,44,45,46):
        data=SAMPLE.read_bytes()
        start=perf_counter()
        report=evaluate(data,SAMPLE.name,seed)
        elapsed=perf_counter()-start
        flows.append(dict(report,seconds=elapsed,rows_per_second=(report["training"]+report["testing"])/elapsed,
                          fpr=report["fp"]/(report["fp"]+report["tn"])))
    trials=[]
    scoring=[]
    for pulses in (100,200):
        for noise in (.015,.05):
            model=QFIDSDetector("study",baseline_size=30)
            model.bulk_train(np.asarray(observations(7,900,0,noise,pulses)))
            for seed in (101,202,303):
                for eve in (0,.25,1):
                    model.window.clear()
                    for value in observations(seed,30,0,noise,pulses):
                        model.push(value)
                    values=observations(seed+1000,30,eve,noise,pulses)
                    predictions={name:[] for name in ("threshold","forest","combined")}
                    for q in values:
                        start=perf_counter()
                        classification=model.push(q)
                        scoring.append((perf_counter()-start)*1000)
                        fixed=q>.11
                        forest=classification.status=="ATTACK"
                        for name,flag in zip(predictions,(fixed,forest,fixed and forest)):
                            predictions[name].append(flag)
                    trials.append(dict(pulses=pulses,noise=noise,seed=seed,eve=eve,qber=values,predictions=predictions))
    summary={}
    for name in trials[0]["predictions"]:
        tp=fp=fn=tn=0
        delays=[]
        for trial in trials:
            flags=trial["predictions"][name]
            if trial["eve"]:
                tp+=sum(flags);fn+=len(flags)-sum(flags)
                if any(flags):delays.append(flags.index(True)+1)
            else:
                fp+=sum(flags);tn+=len(flags)-sum(flags)
        summary[name]=dict(metrics(tp,fp,fn,tn),detected_runs=len(delays),positive_runs=24,
                           median_batches_to_alert=median(delays) if delays else None)
    result=dict(environment=dict(python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__,sklearn=sklearn.__version__,platform=platform.platform()),
                flows=flows,trials=trials,summary=summary,median_scoring_ms=median(scoring),p95_scoring_ms=float(np.percentile(scoring,95)))
    (ROOT/"research/results.json").write_text(json.dumps(result,indent=2,allow_nan=False),encoding="utf8")
    print(json.dumps(summary));print("flow accuracy",[round(r["accuracy"],4) for r in flows])
if __name__=="__main__":
    main()
