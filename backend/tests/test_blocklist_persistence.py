import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qfids.core import storage
from qfids.core.blocklist import Blocklist
from qfids.core.attackers import AttackerRegistry


class BlocklistPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.path_patch = patch.object(
            storage,
            "PATH",
            Path(self.temp_dir.name) / "test.sqlite3",
        )
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)

        storage.initialize()
        self.blocklist = Blocklist()
        self.blocklist.set_storage(storage)

    def test_entry_survives_recreation_and_restore(self):
        self.blocklist.add(
            "198.51.100.7",
            "Test block",
            "QF-TEST-001",
        )

        restored = Blocklist()
        restored.set_storage(storage)
        restored.restore(storage.history("blocklist", -1))

        self.assertTrue(restored.is_blocked("198.51.100.7"))
        entry = restored.all()[0]
        self.assertEqual(entry["reason"], "Test block")
        self.assertEqual(entry["incident_id"], "QF-TEST-001")

    def test_remove_deletes_persisted_entry(self):
        self.blocklist.add("198.51.100.7", "Test block")

        self.assertTrue(self.blocklist.remove("198.51.100.7"))
        self.assertEqual(storage.history("blocklist", -1), [])

        restored = Blocklist()
        restored.restore(storage.history("blocklist", -1))
        self.assertFalse(restored.is_blocked("198.51.100.7"))

    def test_clear_removes_blocklist_only(self):
        self.blocklist.add("198.51.100.7", "Test block")
        storage.save("incident", {"id": "keep-me"}, "incident-1")

        self.blocklist.clear()

        self.assertEqual(storage.history("blocklist", -1), [])
        self.assertEqual(
            storage.history("incident", -1),
            [{"id": "keep-me"}],
        )

    def test_non_test_address_is_not_persisted(self):
        self.blocklist.add("8.8.8.8", "Should not be accepted")

        self.assertFalse(self.blocklist.is_blocked("8.8.8.8"))
        self.assertEqual(storage.history("blocklist", -1), [])

    def test_loopback_remains_allowlisted(self):
        self.blocklist.add("198.51.100.7", "Test block")

        self.assertFalse(self.blocklist.is_blocked("127.0.0.1"))
        self.assertFalse(self.blocklist.is_blocked("::1"))


if __name__ == "__main__":
    unittest.main()

class AttackerUnblockTests(unittest.TestCase):
    def setUp(self):
        self.registry = AttackerRegistry()
        self.ip = "198.51.100.7"
        self.attacker = self.registry.identify(self.ip)
        self.registry.set_status(self.ip, "BLOCKED")
        self.registry.record_attempt(
            self.ip, "ch-a", "mitm", blocked=True, reason="hard-blocked"
        )

    def test_unblock_status_can_be_cleared_without_losing_history(self):
        self.registry.set_status(self.ip, "CLEAR")

        attacker = self.registry.get(self.ip)
        self.assertEqual(attacker.status, "CLEAR")
        self.assertEqual(len(attacker.attempts), 1)
        self.assertEqual(attacker.blocked_count, 1)

    def test_other_attacker_status_is_unchanged(self):
        other_ip = "203.0.113.42"
        self.registry.identify(other_ip)
        self.registry.set_status(other_ip, "BLOCKED")

        self.registry.set_status(self.ip, "CLEAR")

        self.assertEqual(self.registry.get(self.ip).status, "CLEAR")
        self.assertEqual(self.registry.get(other_ip).status, "BLOCKED")
