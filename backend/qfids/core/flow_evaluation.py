"""Offline per-flow benchmark. No changes to live channels or source files."""
import csv
import hashlib
import io
import random
from collections import Counter
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from tools.convert_cicids import FEATURE_VARIANTS, _resolve_columns, _normalise_label, _safe_float

SAMPLE = Path(__file__).resolve().parents[2] / "data/cicids2017/cicids2017_subset.csv"
FEATURES = ("flow_duration_us", "total_fwd_packets", "total_bwd_packets",
            "flow_bytes_per_s", "flow_packets_per_s", "fwd_packet_len_mean",
            "bwd_packet_len_mean")
MAX_BYTES = 64 * 1024 * 1024


def evaluate(raw, filename, seed):
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Select a nonempty CSV up to 64 MiB.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252")
    rows = csv.reader(io.StringIO(text, newline=""), strict=True)
    header = next(rows, [])
    names = [h.strip() for h in header]
    for key, aliases in [("Label", ["Label"])] + [(k, FEATURE_VARIANTS[k]) for k in FEATURES]:
        if sum(names.count(alias) for alias in aliases) > 1:
            raise ValueError(f"Ambiguous columns for {key}")
    columns, label_index = _resolve_columns(header)
    missing = [key for key in FEATURES if key not in columns]
    if missing or label_index is None:
        raise ValueError("Missing columns: " + ", ".join(missing + (["Label"] if label_index is None else [])))
    records = {}
    rejected = Counter()
    for row in rows:
        if len(row) != len(header):
            rejected["wrong column count"] += 1
            continue
        label = _normalise_label(row[label_index].replace("�", "–"))
        if label is None:
            rejected["unknown or blank label"] += 1
            continue
        values = tuple(_safe_float(row[columns[k]]) for k in FEATURES)
        if any(v is None or not 0 <= v <= 1e30 for v in values):
            rejected["invalid measurement"] += 1
            continue
        if values in records:
            if records[values] != label:
                raise ValueError("Identical selected features have conflicting labels. Resolve ambiguity before evaluation.")
            rejected["duplicate"] += 1
            continue
        records[values] = label
    benign = [v for v, (_, attack) in records.items() if not attack]
    if len(benign) < 20:
        raise ValueError("At least 20 distinct valid benign flows are required.")
    random.Random(seed).shuffle(benign)
    training = benign[:int(len(benign)*0.7)]
    train_keys = set(training)
    test = [v for v in records if v not in train_keys]
    model = IsolationForest(n_estimators=120, contamination=0.04, random_state=seed)
    model.fit(training)
    decisions = model.decision_function(test)
    per_class = {}
    counts = Counter()
    for values, decision in zip(test, decisions):
        label, actual = records[values]
        outcome = ("tp" if actual else "fp") if decision < 0 else ("fn" if actual else "tn")
        counts[outcome] += 1
        per_class.setdefault(label, Counter())[outcome] += 1
    tp, fp, fn, tn = (counts[k] for k in ("tp","fp","fn","tn"))
    def ratio(a,b):
        return a/b if b else None
    digest = hashlib.sha256(raw).hexdigest()
    return {"filename":filename,"sha256":digest,"provenance":"Bundled reconstructed sample" if digest == hashlib.sha256(SAMPLE.read_bytes()).hexdigest() else "Uploaded CSV · origin unverified",
            "seed":seed,"sklearn":sklearn.__version__,"features":FEATURES,
            "model":model.get_params(),"offset":float(model.offset_),"per_class":per_class,
            "decision_quantiles":{
                group:dict(zip(("min","p25","median","p75","max"),
                               np.quantile(scores,[0,.25,.5,.75,1]).tolist()))
                for group, scores in (("benign",[s for v,s in zip(test,decisions) if not records[v][1]]),
                                      ("attack",[s for v,s in zip(test,decisions) if records[v][1]]))
                if scores},
            "specificity":ratio(tn,tn+fp),
            "labels":dict(Counter(label for label,_ in records.values())),
            "rejected":dict(rejected),"training":len(training),"testing":len(test),
            "tp":tp,"fp":fp,"fn":fn,"tn":tn,"accuracy":ratio(tp+tn,len(test)),
            "false_positive_rate":ratio(fp,fp+tn),"false_negative_rate":ratio(fn,fn+tp),
            "precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+fn),"f1":ratio(2*tp,2*tp+fp+fn)}
