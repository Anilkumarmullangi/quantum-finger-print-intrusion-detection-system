"""Small parser fixtures exercise error paths; reported metrics use bundled data only."""
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from qfids.core import flow_evaluation as flow
from qfids.core.cicids_source import CICIDSSource


HEADER = ["Flow Duration","Tot Fwd Pkts","Tot Bwd Pkts","Flow Bytes/s","Flow Pkts/s",
          "Fwd Pkt Len Mean","Bwd Pkt Len Mean","Label"]


def row(n, label="BENIGN"):
    return [n,2,1,4,5,6,7,label]


def raw(rows, header=HEADER):
    stream=io.StringIO()
    writer=csv.writer(stream)
    writer.writerow(header)
    writer.writerows(rows)
    return stream.getvalue().encode()


class DatasetEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.benign=[row(i) for i in range(20)]

    def test_invalid_and_empty(self):
        for data in (b"",raw([]),raw(self.benign, HEADER[:-1]),raw(self.benign, HEADER[1:]),
                     raw([row(i,"PortScan") for i in range(20)])):
            with self.assertRaises(ValueError):
                flow.evaluate(data,"invalid.csv",42)
        with self.assertRaises(csv.Error):
            flow.evaluate(raw([])+b'"unclosed',"invalid.csv",42)

    def test_ambiguous_columns(self):
        for duplicate in ("Label","Total Fwd Packets"," Flow Duration "):
            with self.assertRaisesRegex(ValueError,"Ambiguous"):
                flow.evaluate(raw([],HEADER+[duplicate]),"ambiguous.csv",42)

    def test_rejections_and_labels(self):
        rows=self.benign+[row(21,"  pOrTsCaN "),row(21,"PortScan"),row(22,""),row(23,"unknown"),
                          [1],*[row(x) for x in ("", "NaN","inf","-inf",-1,1e31)]]
        result=flow.evaluate(raw(rows),"fixture.csv",42)
        self.assertEqual(result["rejected"],{"duplicate":1,"wrong column count":1,
                         "invalid measurement":6,"unknown or blank label":2})
        self.assertEqual(result["labels"],{"BENIGN":20,"PortScan":1})

    def test_conflicting_vectors(self):
        with self.assertRaisesRegex(ValueError,"conflicting"):
            flow.evaluate(raw(self.benign+[row(0,"PortScan")]),"conflict.csv",42)

    def test_partition_and_boundary(self):
        data=raw(self.benign+[row(20,"PortScan"),row(21,"PortScan"),row(20,"PortScan")])
        with patch.object(flow,"IsolationForest",autospec=True) as factory:
            model=factory.return_value
            model.offset_=-.5
            model.get_params.return_value={}
            model.decision_function.return_value=np.array([0,-.1,.1,.2,.3,.4,-.2,0])
            def trial(seed):
                report=flow.evaluate(data,"fixture.csv",seed)
                train=model.fit.call_args.args[0]
                test=model.decision_function.call_args.args[0]
                self.assertTrue(all(len(v)==7 and v[0]<20 for v in train))
                self.assertTrue(set(train).isdisjoint(test))
                self.assertEqual((len(train),len(test),len(set(train+test))),(14,8,22))
                return report,train
            r,training=trial(42)
            self.assertEqual(trial(42)[1],training)
            self.assertNotEqual(trial(43)[1],training)
            self.assertEqual([r[k] for k in ("tp","fp","tn","fn")],[1,1,5,1])
            for key,value in {"accuracy":.75,"precision":.5,"recall":.5,"f1":.5,"specificity":5/6,
                              "false_positive_rate":1/6,"false_negative_rate":.5}.items():
                self.assertEqual(r[key],value)

    def test_benign_only(self):
        result=flow.evaluate(raw(self.benign),"benign.csv",42)
        self.assertIsNone(result["recall"])
        self.assertIsNone(result["false_negative_rate"])
        self.assertNotIn("attack",result["decision_quantiles"])
        self.assertEqual(result["tn"]+result["fp"],6)

    def test_replay_conflicting_duplicate(self):
        rows=[{"features":{"x":1},"label":"BENIGN","is_attack":False},
              {"features":{"x":1.0},"label":"PortScan","is_attack":True}]
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"replay.json"
            path.write_text(json.dumps({"flows":rows}))
            source=CICIDSSource("ch-d",str(path))
            self.assertFalse(source.available)
            self.assertIn("conflicting",source.last_error)

    def test_bundled_class_totals(self):
        r=flow.evaluate(flow.SAMPLE.read_bytes(),flow.SAMPLE.name,42)
        for outcome in ("tp","fp","tn","fn"):
            self.assertEqual(sum(c.get(outcome,0) for c in r["per_class"].values()),r[outcome])
        self.assertEqual(r["training"]+r["testing"],1230)
        self.assertEqual(r["rejected"],{})
