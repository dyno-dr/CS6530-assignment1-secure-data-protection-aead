import collections
import threading

DEFAULT_WINDOW_SIZE = 10_000


class ReplayDetector:
    def __init__(self, window_size: int = DEFAULT_WINDOW_SIZE):
        self._window_size = window_size
        self._order = collections.deque()
        self._seen  = set()
        self._lock  = threading.Lock()

    def is_replay(self, algo: str, counter: int) -> bool:
        with self._lock:
            return (algo, counter) in self._seen

    def mark_seen(self, algo: str, counter: int) -> None:
        with self._lock:
            key = (algo, counter)
            if key in self._seen:
                return
            self._order.append(key)
            self._seen.add(key)
            if len(self._order) > self._window_size:
                oldest = self._order.popleft()
                self._seen.discard(oldest)
