"""Application block entries for controlled test identities."""
from __future__ import annotations

import ipaddress
import time

TEST_RANGES = tuple(ipaddress.ip_network(n) for n in
                    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def controlled_address(value):
    try:
        return any(ipaddress.ip_address(value) in net for net in TEST_RANGES)
    except ValueError:
        return False

import threading
from dataclasses import dataclass


@dataclass
class BlockEntry:
    ip: str
    reason: str
    added_at: float
    incident_id: str | None = None

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "added_at": self.added_at,
            "added_at_iso": time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(self.added_at)
            ),
            "incident_id": self.incident_id,
        }


class Blocklist:
    def __init__(self):
        self._entries: dict[str, BlockEntry] = {}
        self._lock = threading.Lock()
        self._storage = None
        # IPs we never block, even on attack (loopback, the dashboard itself)
        self._allowlist = {"127.0.0.1", "::1", "localhost"}

    def set_storage(self, storage):
        """Attach the SQLite storage module after database initialization."""
        with self._lock:
            self._storage = storage

    def restore(self, entries):
        """Restore validated entries without writing them back to storage."""
        restored = {}
        for item in entries:
            try:
                ip = item["ip"]
                if not controlled_address(ip):
                    continue
                restored[ip] = BlockEntry(
                    ip=ip,
                    reason=str(item["reason"]),
                    added_at=float(item["added_at"]),
                    incident_id=item.get("incident_id"),
                )
            except (KeyError, TypeError, ValueError):
                continue

        with self._lock:
            self._entries.update(restored)

    def is_blocked(self, ip: str) -> bool:
        if ip in self._allowlist:
            return False
        with self._lock:
            return ip in self._entries

    def add(self, ip: str, reason: str, incident_id: str | None = None):
        if not controlled_address(ip):
            return
        with self._lock:
            entry = BlockEntry(
                ip=ip,
                reason=reason,
                added_at=time.time(),
                incident_id=incident_id,
            )
            if self._storage is not None:
                self._storage.save("blocklist", entry.to_dict(), ip)
            self._entries[ip] = entry

    def remove(self, ip: str) -> bool:
        with self._lock:
            if self._storage is not None:
                self._storage.delete("blocklist", ip)
            existed = self._entries.pop(ip, None) is not None
            return existed

    def all(self) -> list[dict]:
        with self._lock:
            return [e.to_dict() for e in self._entries.values()]

    def clear(self):
        with self._lock:
            if self._storage is not None:
                self._storage.clear_kind("blocklist")
            self._entries.clear()
