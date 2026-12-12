"""Synthetic packet callback through the real channel, forest and tick broadcast."""
import asyncio
import threading
import time
import unittest
from unittest.mock import Mock, patch

import numpy as np
from scapy.all import IP, UDP
from qfids.core import Blocklist, ChannelManager
from qfids.core import pcap_source
from qfids.core.detector import FEATURE_NAMES, QFIDSDetector, extract_features


class FeatureTests(unittest.TestCase):
    def test_order_and_reference(self):
        self.assertEqual(FEATURE_NAMES, ("mean","variance","std","skewness","kurtosis","p2p_range","iqr"))
        np.testing.assert_allclose(extract_features(np.arange(5.)), [2,2,np.sqrt(2),0,-1.3,4,2])
        np.testing.assert_array_equal(extract_features(np.ones(30)), [1,0,0,0,0,0,0])

    def test_short_and_invalid(self):
        for v in ([],[1],[1,2]):
            np.testing.assert_array_equal(extract_features(np.array(v)),np.zeros(7))
        for v in ([np.nan],[1,np.inf],[1,-np.inf,2]):
            with self.assertRaises(ValueError):
                extract_features(np.array(v))

    def test_large_measurements(self):
        v=extract_features(np.array([-1e100,0,1e100]))
        self.assertTrue(np.isfinite(v).all())
        self.assertAlmostEqual(v[4],-1.5)
        with self.assertRaises(ValueError):
            extract_features(np.array([-1e200,0,1e200]))

    def test_threshold_boundaries(self):
        detector=QFIDSDetector("ch-d",thr_suspicious=.45,thr_attack=.65)
        self.assertEqual([detector._classify(s) for s in (0,.449,.45,.649,.65,1)],
                         ["SAFE","SAFE","SUSPICIOUS","SUSPICIOUS","ATTACK","ATTACK"])


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.manager=ChannelManager(Blocklist())
        self.ch=self.manager.channels["ch-d"]
        self.manager.channels={"ch-d":self.ch}
        self.packet=IP(src="192.0.2.7")/UDP()
        self.clock=Mock()
        self.now=1000.
        self.clock.time.side_effect=lambda:self.now
        self.clock.monotonic.side_effect=lambda:self.now
        for item in (patch.object(pcap_source,"time",self.clock),
                     patch("qfids.core.manager.time",self.clock),
                     patch.object(pcap_source.PcapNoiseSource,"start"),
                     patch("qfids.core.manager.storage.save")):
            item.start()
            self.addCleanup(item.stop)
        self.start()

    def start(self):
        self.assertTrue(self.ch.switch_mode("pcap","synthetic")[0])
        self.source=self.ch.pcap_source

    def tick(self,count=1):
        for _ in range(count):
            self.now+=.001
            self.source._on_packet(self.packet)
        self.now+=.2
        return self.ch.tick()

    def test_bursts_gaps_and_recovery(self):
        self.assertEqual(self.tick(0).status,"AWAITING_PACKETS")
        for _ in range(150): self.tick()
        self.assertAlmostEqual(self.tick(0).learning_progress,.5)
        for _ in range(210): self.tick()
        scored=self.tick(20)
        self.assertEqual(scored.pcap_packets,380)
        self.assertEqual(scored.capture_status,"RECEIVING")
        np.testing.assert_allclose(list(scored.features.values()),extract_features(np.array(self.ch.detector.window)))
        self.assertIsNotNone(scored.scored_at)
        for _ in range(25):
            idle=self.tick(0)
            self.assertEqual((idle.score,idle.features,idle.scored_at,idle.samples_seen),
                             (scored.score,scored.features,scored.scored_at,scored.samples_seen))
        self.assertEqual(idle.capture_status,"AWAITING_PACKETS")
        self.source._error="fixture interruption"
        self.assertEqual(self.tick(0).capture_status,"CAPTURE_ERROR")
        self.source._error=None
        self.assertGreater(self.tick().scored_at,scored.scored_at)
        self.ch.reset()
        self.assertIsNone(self.tick(0).scored_at)
        self.ch.switch_mode("simulated")
        self.start()
        first=self.tick(0)
        self.assertEqual((first.pcap_packets,first.scored_at,first.features),(0,None,{}))

    def test_broadcast_and_rest_agree(self):
        from qfids.api import server
        async def check():
            queue=self.manager.subscribe()
            for _ in range(360): self.tick()
            self.now+=5
            await self.manager._tick()
            tick=(await queue.get())["channels"][0]
            with patch.object(server,"manager",self.manager):
                detail=(await server.channel_detail("ch-d"))["channel"]
                listed=(await server.list_channels())["channels"][0]
            for k in ("status","score","features","scored_at","capture_status","pcap_packets"):
                self.assertEqual(tick[k],detail[k])
                self.assertEqual(tick[k],listed[k])
            self.assertEqual(tick["capture_status"],"AWAITING_PACKETS")
            self.assertEqual(len(tick["features"]),7)
        asyncio.run(check())

    def test_sustained_packet_processing(self):
        import tracemalloc
        tracemalloc.start()
        start=time.perf_counter()
        cpu=time.process_time()
        try:
            for _ in range(1000): self.tick(10)
            elapsed=time.perf_counter()-start
            used=time.process_time()-cpu
            peak=tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        h=self.source.health()
        self.assertEqual((h["packets_seen"],h["recent_packets"],h["buffer_size"]),(10000,256,32))
        self.assertEqual(self.ch.samples_seen,1000)
        self.assertLessEqual(len(self.ch.history),self.ch.HISTORY)
        print(f"Synthetic combined callback/tick: {10000/elapsed:.0f} packets/s, "
              f"{1000/elapsed:.1f} ticks/s, {used:.2f} CPU s, {peak} traced peak bytes")


class ThreadTests(unittest.TestCase):
    def test_stop_closes_socket(self):
        entered=threading.Event()
        sock=Mock()
        def read(**kwargs):
            entered.set()
            time.sleep(.005)
        with patch.object(pcap_source.conf,"L2listen",return_value=sock),patch.object(pcap_source,"sniff",side_effect=read):
            source=pcap_source.PcapNoiseSource("ch-d","synthetic")
            try:
                self.assertTrue(entered.wait(2))
            finally:
                source.stop()
            self.assertFalse(source._thread.is_alive())
            sock.close.assert_called_once()
