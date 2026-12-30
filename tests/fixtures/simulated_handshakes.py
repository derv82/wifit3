"""Long recordings of one client that keeps reconnecting, with frames missed at random.

The frames are made up, but every MIC is real, so which handshakes crack is known."""
from __future__ import annotations

import random
from dataclasses import dataclass

from tests.fixtures.make_handshake_pcaps import HandshakeCase
from wifit3.models import ANoncePattern

M1_RESEND_S = 1.0
M1S_PER_CONNECTION = 4


@dataclass(frozen=True)
class SimulatedClient:
    """An AP and a client that reconnects ``reconnect_s`` after each connection ends."""
    name: str
    anonce_pattern: ANoncePattern
    has_old_password: bool = False
    reconnect_s: tuple[float, float] = (6.0, 10.0)
    first_counter: int = 1
    counter_starts_over: bool = True
    new_anonce_for_every_m1: bool = False
    new_snonce_for_every_m2: bool = False
    slowest_m2_s: float = 0.2

    def case(self, seed: int, connections: int, missed: float) -> HandshakeCase:
        rng = random.Random(seed)
        frames: list[tuple[float, str]] = []
        clock, counter, anonce_number = 0.0, self.first_counter, 0
        for _ in range(connections):
            clock += rng.uniform(*self.reconnect_s)
            if self.counter_starts_over:
                counter = self.first_counter
            anonce_number += 1
            for m1_number in range(M1S_PER_CONNECTION):
                if m1_number and self.new_anonce_for_every_m1:
                    anonce_number += 1
                anonce = f"A+{anonce_number}" if self.anonce_pattern is not ANoncePattern.RANDOM else f"A{anonce_number}"
                frames.append((clock, f"M1 c{counter} {anonce}"))
                client_heard_m1 = rng.random() < 0.9
                m2_time = clock + rng.uniform(0.003, self.slowest_m2_s)
                ap_accepts_m2 = rng.random() < 0.9 and m2_time < clock + M1_RESEND_S and not self.has_old_password
                if client_heard_m1:
                    options = " password=wrong" if self.has_old_password else ""
                    options += f" snonce={anonce_number}x{m1_number}" if self.new_snonce_for_every_m2 else ""
                    frames.append((m2_time, f"M2 c{counter} {anonce}{options}"))
                    if ap_accepts_m2:
                        frames.append((m2_time + 0.01, f"M3 c{counter + 1} {anonce}"))
                        frames.append((m2_time + 0.02, f"M4 c{counter + 1} {anonce}"))
                        clock, counter = m2_time + 0.02, counter + 2
                        break
                clock, counter = clock + M1_RESEND_S, counter + 1
        lines = []
        for time, frame in sorted(frames):
            lines.append(f"{time:.6f} ({frame})" if rng.random() < missed else f"{time:.6f} {frame}")
        return HandshakeCase(f"simulated_{self.name}", self.anonce_pattern, "\n".join(lines), ())


RANDOM, INCREMENTAL_LE = ANoncePattern.RANDOM, ANoncePattern.INCREMENTAL_LE
SIMULATED_CLIENTS = [
    SimulatedClient("random_old_password", RANDOM, has_old_password=True),
    SimulatedClient("random", RANDOM),
    SimulatedClient("random_deauth_attack", RANDOM, reconnect_s=(0.05, 1.0)),
    SimulatedClient("random_old_password_fast_reconnects", RANDOM, has_old_password=True, reconnect_s=(0.05, 1.0)),
    SimulatedClient("random_counter_never_starts_over", RANDOM, reconnect_s=(0.05, 1.0), counter_starts_over=False),
    SimulatedClient("random_first_counter_0", RANDOM, reconnect_s=(0.05, 1.0), first_counter=0),
    SimulatedClient("random_new_anonce_for_every_m1", RANDOM, has_old_password=True, new_anonce_for_every_m1=True),
    SimulatedClient("random_new_snonce_for_every_m2", RANDOM, has_old_password=True, new_snonce_for_every_m2=True),
    SimulatedClient("random_slow_m2", RANDOM, has_old_password=True, slowest_m2_s=1.5),
    SimulatedClient("random_new_anonce_for_every_m1_slow_m2", RANDOM, new_anonce_for_every_m1=True, slowest_m2_s=1.5),
    SimulatedClient("incremental_le", INCREMENTAL_LE),
    SimulatedClient("incremental_le_deauth_attack", INCREMENTAL_LE, reconnect_s=(0.05, 1.0)),
]
SIMULATED_CASES = [client.case(seed=1, connections=30, missed=0.5) for client in SIMULATED_CLIENTS]
