"""Register polls of linux/iopoll.h."""
import time
from typing import Callable


def read_poll_timeout(op: Callable[[], int], cond: Callable[[int], bool], sleep_us: int,
                      timeout_us: int) -> tuple[bool, int]:
    """Reads op() every sleep_us until cond(value) holds or timeout_us has passed, then once more. Sleeps
    under 1 ms are skipped. Returns (cond held, last value)."""
    deadline = time.perf_counter() + timeout_us / 1_000_000
    while True:
        val = op()
        if cond(val):
            return True, val
        if time.perf_counter() > deadline:
            val = op()
            return cond(val), val
        if sleep_us >= 1000:
            time.sleep(sleep_us / 1_000_000)
