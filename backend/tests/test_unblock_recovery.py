import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from qfids.api import server
from qfids.core import storage
from qfids.core.attackers import AttackerRegistry
from qfids.core.blocklist import Blocklist


class UnblockEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def test_api_unblock_clears_stale_status_and_preserves_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(storage, "PATH", Path(tmp) / "test.sqlite3"), \
                 patch.dict(os.environ, {"QFIDS_OPERATOR_KEY": "test-operator-key-123456789"}):
                storage.initialize()

                test_blocklist = Blocklist()
                test_blocklist.set_storage(storage)

                registry = AttackerRegistry()
                ip = "198.51.100.7"

                registry.identify(ip=ip)
                registry.set_status(ip, "BLOCKED")
                registry.record_attempt(
                    ip, "ch-a", "mitm",
                    blocked=True, reason="hard-blocked"
                )
                test_blocklist.add(ip, "Operator test block")

                with patch.object(server, "blocklist", test_blocklist), \
                     patch.object(server._attackers, "get_registry",
                                  return_value=registry):

                    transport = httpx.ASGITransport(app=server.app)
                    async with httpx.AsyncClient(
                        transport=transport,
                        base_url="http://test"
                    ) as client:
                        login = await client.post(
                            "/api/operator/login",
                            json={"key": "test-operator-key-123456789"}
                        )
                        self.assertEqual(login.status_code, 200)
                        response = await client.post(
                            "/api/blocklist/remove",
                            json={"ip": ip}
                        )
                        self.assertEqual(response.status_code, 200)

                        status = await client.get(
                            "/api/attacker/status",
                            params={"source_ip": ip}
                        )
                        self.assertEqual(status.status_code, 200)
                        self.assertEqual(status.json()["status"], "CLEAR")
                        self.assertFalse(status.json()["blocked"])

                self.assertFalse(test_blocklist.is_blocked(ip))
                attacker = registry.get(ip)
                self.assertEqual(len(attacker.attempts), 1)
                self.assertEqual(attacker.blocked_count, 1)
                self.assertEqual(storage.history("blocklist", -1), [])


if __name__ == "__main__":
    unittest.main()
