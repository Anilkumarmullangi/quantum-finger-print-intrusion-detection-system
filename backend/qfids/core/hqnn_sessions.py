"""Ephemeral HQNN demo keys. API operations run on the single service event loop."""
from dataclasses import dataclass, field
import secrets
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(repr=False)
class Exchange:
    owner: bytes
    channel: str
    purpose: str
    expires: float
    key: bytes = field(repr=False)
    packet: object = None

    def bits(self):
        return [int(bit) for byte in self.key for bit in f"{byte:08b}"]


class ExchangeStore:
    def __init__(self, limit=128, ttl=600):
        self.limit = limit
        self.ttl = ttl
        self.entries = {}
        self.rotations = 0

    def purge(self, owner=None):
        now = time.monotonic()
        for handle, entry in list(self.entries.items()):
            if entry.expires <= now or entry.owner == owner:
                del self.entries[handle]

    def create(self, source, owner, purpose, count):
        self.purge()
        if len(self.entries) >= self.limit:
            raise ValueError("HQNN exchange capacity reached. Wait for expiry or sign out.")
        material = source.take_sifted_key(count)
        context = f"qfids/hqnn/v1/{purpose}/{source.channel_id}/{count}".encode()
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=secrets.token_bytes(32),
                   info=context).derive(material)
        handle = secrets.token_urlsafe(24)
        entry = Exchange(owner, source.channel_id, purpose, time.monotonic()+self.ttl, key)
        self.entries[handle] = entry
        if purpose == "rotating":
            self.rotations += 1
        return handle, entry

    def find(self, handle, owner, purpose, channel=None):
        self.purge()
        entry = self.entries.get(handle)
        if entry and (entry.owner, entry.purpose) == (owner, purpose):
            if channel is None or entry.channel == channel:
                return entry
        return None
