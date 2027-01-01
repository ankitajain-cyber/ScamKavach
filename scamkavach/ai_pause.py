"""Stop calling the AI for a while after it fails, so nobody waits for a service that is down.

The pause starts at one minute and doubles with each failure in a row, up to 30 minutes.
When it ends, one check tries the AI; the others keep using the offline model until it answers.
"""
import threading
import time

FIRST_PAUSE = 60
LONGEST_PAUSE = 30 * 60


class AiPause:
    def __init__(self, clock=time.monotonic):
        self._clock, self._mutex = clock, threading.Lock()
        self._failures, self._until, self._last_failure = 0, None, 0.0

    def may_call(self) -> bool:
        with self._mutex:
            if self._until is None:
                return True
            if self._clock() < self._until:
                return False
            self._until = self._clock() + FIRST_PAUSE       # this caller tries; the rest wait for its result
            return True

    def worked(self):
        with self._mutex:
            self._failures, self._until = 0, None

    def failed(self, started: float):
        """Report a failed call that began at `started` (from now())."""
        with self._mutex:
            if self._failures and started <= self._last_failure:
                return                                      # began before the pause: same outage, count it once
            self._failures += 1
            self._last_failure = self._clock()
            self._until = self._clock() + min(FIRST_PAUSE * 2 ** (self._failures - 1), LONGEST_PAUSE)

    def now(self) -> float:
        return self._clock()
