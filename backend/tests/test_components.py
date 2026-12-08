"""Run from backend: python -m unittest discover -s tests -v"""
import unittest
import numpy as np
from qfids.core import hqnn
from qfids.core.detector import QFIDSDetector, extract_features
from qfids.core.bb84 import BB84Channel
from qfids.core.flow_evaluation import SAMPLE, evaluate


class ComponentTests(unittest.TestCase):
    def test_window_features(self):
        np.testing.assert_allclose(extract_features(np.ones(30)), [1,0,0,0,0,0,0])
        values = np.arange(30.)
        self.assertAlmostEqual(extract_features(values)[0], 14.5)
        self.assertAlmostEqual(extract_features(values)[5], 29)

    def test_detector(self):
        rng = np.random.default_rng(42)
        detector = QFIDSDetector("fixture")
        detector.bulk_train(rng.normal(size=3000))
        for x in rng.normal(8,4,size=30):
            result = detector.push(x)
        self.assertEqual(result.status,"ATTACK")
        self.assertIsNone(detector.push(float("nan")))
        self.assertFalse(detector.window)

    def test_bb84(self):
        for interception,expected in [(0,0),(1,.25)]:
            channel = BB84Channel("fixture",seed=12)
            channel.CHANNEL_LOSS=channel.BASIS_MISALIGNMENT=channel.DARK_COUNT_PROB=0
            channel.DETECTOR_EFF=1
            r=channel.run_window(12000,interception)
            self.assertEqual(r.n_received,12000)
            self.assertLessEqual(r.n_sample_size,r.n_sifted)
            self.assertEqual(r.qber,r.n_errors_sampled/r.n_sample_size)
            self.assertAlmostEqual(r.qber,expected,delta=.035)
        self.assertIsNone(channel.run_window(1).qber)

    def test_hqnn(self):
        np.testing.assert_allclose(hqnn.hqnn_forward(np.zeros(4),np.zeros(16)),np.ones(4))
        result=hqnn.self_test()
        for check in ("round_trip_ok","tamper_detected","wrong_key_rejected"):
            self.assertTrue(result[check],check)

    def test_dataset(self):
        raw=SAMPLE.read_bytes()
        report=evaluate(raw,"fixture.csv",42)
        self.assertEqual(report,evaluate(raw,"fixture.csv",42))
        self.assertEqual(report["testing"],sum(report[k] for k in ("tp","tn","fp","fn")))
        self.assertEqual(report["training"]+report["testing"],sum(report["labels"].values()))
        with self.assertRaises(ValueError):
            evaluate(b"unrecognized\n1\n","bad.csv",42)
