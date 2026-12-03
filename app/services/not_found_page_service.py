"""Three-layer 404 handling.

Layer 1: ordinary missing page.
Layer 2: path matches a well-known scanner probe.
Layer 3: client repeatedly hits missing pages (anti-fuzzing).

Clients are tracked only by a salted hash of their address (privacy by design);
raw IPs are never stored.
"""
import hashlib
import os
from collections import defaultdict
from dataclasses import dataclass

SCANNER_PATTERNS = (
    "wp-admin", "wp-login", ".env", ".git", "phpmyadmin", "xmlrpc.php", "admin",
)


@dataclass(frozen=True)
class NotFoundResult:
    layer: int


class NotFoundPageService:
    def __init__(self, threshold=10):
        self.threshold = threshold
        self._salt = os.urandom(16)
        self._counts = defaultdict(int)

    def _client_key(self, address):
        return hashlib.sha256(self._salt + address.encode()).hexdigest()

    def handle(self, path, address):
        key = self._client_key(address)
        self._counts[key] += 1
        if self._counts[key] > self.threshold:
            return NotFoundResult(3)
        lowered = path.lower()
        if any(p in lowered for p in SCANNER_PATTERNS):
            return NotFoundResult(2)
        return NotFoundResult(1)
