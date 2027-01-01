"""Lock the investigator sign-in after repeated wrong passwords.

There is one shared password, so there is one shared counter for the whole server.
Counting per browser would not help: an attacker could simply open a new tab.
The trade-off is that someone guessing can also keep the real user out for a while.
The counter lives in memory, so it starts again at zero when the app restarts.
"""
import hmac
import math
import threading
import time

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60


class LoginGuard:
    def __init__(self, max_failures=MAX_FAILURES, lock_seconds=LOCK_SECONDS, clock=time.monotonic):
        self.max_failures, self.lock_seconds, self._clock = max_failures, lock_seconds, clock
        self._mutex = threading.Lock()
        self._failures, self._locked_until = 0, None

    def _refresh(self):
        """Start a fresh count once a lock has run out. Call with the mutex held."""
        if self._locked_until is not None and self._clock() >= self._locked_until:
            self._failures, self._locked_until = 0, None

    def minutes_left(self) -> int:
        """Minutes until sign-in opens again, rounded up. 0 means it is open."""
        with self._mutex:
            self._refresh()
            return 0 if self._locked_until is None else math.ceil((self._locked_until - self._clock()) / 60)

    def try_password(self, given: str, expected: str) -> bool:
        """Check a password. While locked, even the right password is refused."""
        with self._mutex:       # held for the whole check, so parallel guesses are all counted
            self._refresh()
            if self._locked_until is not None:
                return False
            if expected and hmac.compare_digest(given.encode(), expected.encode()):
                self._failures = 0
                return True
            self._failures += 1
            if self._failures >= self.max_failures:
                self._locked_until = self._clock() + self.lock_seconds
            return False
