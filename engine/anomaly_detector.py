
import math
import time
import logging
import threading
from collections import deque
from typing import Dict, Deque

from utils.schema import Event, EventType, Severity, Source
from utils.event_bus import bus

logger = logging.getLogger("ids.anomaly")

EPSILON = 1e-6  
Z_THRESHOLD_MEDIUM   = 2.5
Z_THRESHOLD_HIGH     = 4.0
WINDOW_SIZE          = 200   


class RollingStats:

    def __init__(self, maxlen: int = WINDOW_SIZE):
        self._data: Deque[float] = deque(maxlen=maxlen)
        self._n    = 0
        self._mean = 0.0
        self._M2   = 0.0   

    def update(self, value: float):
        self._data.append(value)
        self._n += 1
        delta  = value - self._mean
        self._mean += delta / self._n
        delta2 = value - self._mean
        self._M2 += delta * delta2

    @property
    def mean(self) -> float:
        return self._mean

    @property
    def std(self) -> float:
        if self._n < 2:
            return 0.0
        return math.sqrt(self._M2 / (self._n - 1))

    def z_score(self, value: float) -> float:
        return (value - self.mean) / (self.std + EPSILON)

    @property
    def n(self) -> int:
        return self._n


class AnomalyDetector:

    def __init__(self, min_samples: int = 20):
        self._stats: Dict[str, RollingStats] = {}
        self._lock = threading.Lock()
        self._min_samples = min_samples

    def _get_stats(self, key: str) -> RollingStats:
        if key not in self._stats:
            self._stats[key] = RollingStats()
        return self._stats[key]

    def observe(self, feature: str, value: float, context: dict):

        with self._lock:
            stats = self._get_stats(feature)
            if stats.n >= self._min_samples:
                z = stats.z_score(value)
                self._check_anomaly(feature, value, z, stats, context)
            stats.update(value)

    def _check_anomaly(self, feature: str, value: float, z: float,
                       stats: RollingStats, context: dict):
        if abs(z) < Z_THRESHOLD_MEDIUM:
            return

        severity = Severity.HIGH if abs(z) >= Z_THRESHOLD_HIGH else Severity.MEDIUM
        score    = min(10.0, abs(z) * 1.5)

        event = Event(
            timestamp  = time.time(),
            source     = context.get("source", Source.IDS),
            event_type = EventType.IDS_ANOMALY,
            src_ip     = context.get("src_ip"),
            username   = context.get("username"),
            severity   = severity,
            score      = score,
            meta       = {
                "feature"  : feature,
                "value"    : round(value, 4),
                "z_score"  : round(z, 4),
                "mean"     : round(stats.mean, 4),
                "std"      : round(stats.std, 4),
                "threshold": Z_THRESHOLD_MEDIUM,
            },
        )
        bus.publish(event)
        logger.debug("Anomaly [%s] z=%.2f value=%.4f", feature, z, value)

    def reset(self):
        with self._lock:
            self._stats.clear()
