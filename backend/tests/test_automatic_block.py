import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from qfids.core.response import Incident, ResponseEngine


class AutomaticBlockTests(unittest.IsolatedAsyncioTestCase):
    async def test_terminate_defers_only_for_matching_diverted_simulation(self):
        ip = "203.0.113.25"
        for mode, source, status, session_id, live_id, deferred in (
            ("simulated", ip, "DIVERTED", "hp-live", "hp-live", True),
            ("simulated", ip, "DIVERTED", "hp-live", None, False),
            ("simulated", ip, "DIVERTED", "hp-stale", "hp-live", False),
            ("simulated", ip, "CLEAR", "hp-live", "hp-live", False),
            ("simulated", ip, "BLOCKED", "hp-live", "hp-live", False),
            ("simulated", ip, None, "hp-live", "hp-live", False),
            ("dataset", ip, "DIVERTED", "hp-live", "hp-live", False),
            ("simulated", "127.0.0.1", "DIVERTED", "hp-live", "hp-live", False),
        ):
            with self.subTest(mode=mode, source=source, status=status, registered=session_id, live=live_id):
                blocks = Mock()
                engine = ResponseEngine(blocks)
                engine.STEP_DELAYS = [0.0] * len(engine.STEP_DEFS)
                channel = Mock()
                callback = AsyncMock()
                incident = Incident(incident_id="QF-TEST", channel_id="ch-a",
                                    started_at=0.0, attack_type="replace", attacker_ip=source,
                                    attacker_port=1234, peak_score=0.9, source_mode=mode)
                actor = SimpleNamespace(status=status, honeypot_session=session_id) if status else None
                sessions = {source: SimpleNamespace(session_id=live_id)} if live_id else {}
                with patch("qfids.core.attackers.get_registry", return_value=Mock(get=Mock(return_value=actor))), \
                     patch("qfids.core.quantum_honeypot.get_deception_engine",
                           return_value=SimpleNamespace(sessions=sessions)):
                    await engine._run_sequence(incident, channel, callback)
                channel.terminate.assert_called_once()
                channel.begin_reauth.assert_called_once()
                channel.activate_honeypot.assert_called_once()
                self.assertEqual([call.args[0] for call in callback.await_args_list],
                                 ["terminate", "reauthenticate", "reroute", "alert"])
                self.assertIsNotNone(incident.closed_at)
                if deferred:
                    blocks.add.assert_not_called()
                else:
                    blocks.add.assert_called_once_with(
                        source, reason="QF-IDS auto-block · QF-TEST", incident_id="QF-TEST")
