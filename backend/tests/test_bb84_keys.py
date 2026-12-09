"""Simulated key provenance, rejection paths and session lifecycle."""
import unittest
from unittest.mock import Mock, patch

import numpy as np
from qfids.core.bb84 import BB84Channel
from qfids.core.bb84_source import BB84QKDSource
from qfids.core.hqnn_sessions import ExchangeStore
from qfids.core import hqnn


class KeyTests(unittest.TestCase):
    def test_only_unrevealed_agreeing_bits(self):
        channel = BB84Channel("ch-a")
        channel.CHANNEL_LOSS = channel.BASIS_MISALIGNMENT = 0
        channel.DETECTOR_EFF = 1
        # Both bases zero. Reveal the even positions (all zero in 01010101).
        channel.rng = Mock()
        channel.rng.integers.return_value = np.zeros(32, dtype=int)
        channel.rng.random.return_value = 0.5
        channel.rng.choice.return_value = np.arange(0, 32, 2)
        with patch("qfids.core.bb84.secrets.token_bytes", return_value=bytes([85])*4):
            material = channel.sift_for_key(32, 0, .5, 16)
        self.assertEqual(material, bytes([255, 255]))
        self.assertEqual(channel.history[-1].n_sample_size, 16)
        self.assertNotIn("material", vars(channel.history[-1]))

    def test_insufficient_and_unavailable_material(self):
        channel = BB84Channel("ch-a", seed=1)
        with self.assertRaisesRegex(ValueError, "Too few"):
            channel.sift_for_key(1, 0, .5, 256)
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            channel.sift_for_key(1000, 0, 1, 256)

    def test_high_qber_aborts(self):
        channel = BB84Channel("ch-a", seed=2)
        channel.BASIS_MISALIGNMENT = 1
        with self.assertRaisesRegex(ValueError, "QBER"):
            channel.sift_for_key(2048, 0, .5, 256)

    def test_fresh_material_despite_same_monitor_seed(self):
        first = BB84QKDSource("ch-a", seed=42)
        second = BB84QKDSource("ch-a", seed=42)
        self.assertNotEqual(first.take_sifted_key(256), second.take_sifted_key(256))
        self.assertEqual(first.health()["windows_run"], 0)

    def test_hkdf_provenance_wrong_key_and_tamper(self):
        store = ExchangeStore()
        source = BB84QKDSource("ch-a")
        with patch.object(source, "take_sifted_key", wraps=source.take_sifted_key) as sift:
            _, first = store.create(source, b"owner", "basic", 200)
            sift.assert_called_once_with(200)
        _, second = store.create(source, b"owner", "basic", 200)
        ct = hqnn.encrypt(b"hello", first.bits())
        self.assertEqual(hqnn.decrypt(ct, first.bits()), b"hello")
        self.assertIsNone(hqnn.decrypt(ct, second.bits()))
        ct.ciphertext = bytes([ct.ciphertext[0] ^ 1])+ct.ciphertext[1:]
        self.assertIsNone(hqnn.decrypt(ct, first.bits()))

    def test_expiry_capacity_and_binding(self):
        store = ExchangeStore(limit=1, ttl=10)
        src = BB84QKDSource("ch-a")
        with patch("qfids.core.hqnn_sessions.time.monotonic", return_value=1):
            handle, _ = store.create(src, b"A", "basic", 256)
            self.assertIsNone(store.find(handle,b"B","basic"))
            self.assertIsNone(store.find(handle,b"A","rotating"))
            self.assertIsNone(store.find(handle,b"A","basic","ch-b"))
            with self.assertRaisesRegex(ValueError,"capacity"):
                store.create(src,b"A","basic",256)
        with patch("qfids.core.hqnn_sessions.time.monotonic", return_value=11):
            self.assertIsNone(store.find(handle,b"A","basic"))
            self.assertFalse(store.entries)

    def test_active_adapter_without_private_bits_rejects_request(self):
        import asyncio
        from fastapi import HTTPException
        from starlette.requests import Request
        from types import SimpleNamespace
        from qfids.api import server

        src = BB84QKDSource("ch-a", sample_fraction=1)
        channel = SimpleNamespace(mode="bb84", bb84_source=src)
        request = Request({"type":"http","headers":[(b"cookie", b"qfids_operator=test")]})
        body = server.HQNNEncryptRequest(plaintext="example")
        store = ExchangeStore()
        with patch.dict(server.manager.channels, {"ch-a": channel}), patch.object(server, "exchanges", store):
            with self.assertRaises(HTTPException) as failure:
                asyncio.run(server.hqnn_encrypt(body, request))
        self.assertEqual(failure.exception.status_code, 409)
        self.assertIn("Insufficient unrevealed", failure.exception.detail)
        self.assertFalse(store.entries)
