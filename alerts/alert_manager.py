
import time
import json
import logging
import threading
import uuid
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, asdict, field

from utils.schema import Event, Severity

logger = logging.getLogger("ids.alert_manager")

DEFAULT_COOLDOWN = {
    Severity.INFO    : 60.0,
    Severity.LOW     : 60.0,
    Severity.MEDIUM  : 45.0,
    Severity.HIGH    : 30.0,
    Severity.CRITICAL: 15.0,
}

# Deterministic chain rules may remain Critical even if a source is missing.
SINGLE_SOURCE_CRITICAL_ALLOWED_RULES = {
    "multi_step_intrusion_chain",
}



@dataclass
class Alert:
    alert_id   : str
    timestamp  : float
    entity     : str
    rule       : str
    severity   : str
    score      : float
    sources    : List[str]
    meta       : dict
    suppressed : bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)


class AlertManager:

    def __init__(self, log_file: Optional[str] = "logs/alerts.jsonl"):
        self._alerts: List[Alert] = []
        self._cooldown_map: Dict[Tuple[str, str], float] = {}  
        self._lock = threading.Lock()
        self._log_file = log_file
        self._callbacks = []

        if log_file:
            import os
            os.makedirs("logs", exist_ok=True)
            open(log_file, "w").close()  

    def on_alert(self, callback):
        self._callbacks.append(callback)

    def raise_alert(
        self,
        entity   : str,
        rule     : str,
        severity : Severity,
        score    : float,
        evidence : List[Event],
        meta     : dict = None,
    ) -> Optional[Alert]:
        meta = meta or {}
        sources = list({e.source for e in evidence})

        with self._lock:
            key = (entity, rule)
            now = time.time()
            last = self._cooldown_map.get(key, 0.0)
            cooldown = DEFAULT_COOLDOWN.get(severity, 30.0)

            if now - last < cooldown:
                logger.debug("Alert suppressed (cooldown) entity=%s rule=%s", entity, rule)
                return None

            self._cooldown_map[key] = now

        # Global failsafe for the core requirement: no single-source Critical alerts
        # unless the rule is a deterministic multi-step chain.
        if severity == Severity.CRITICAL and len(sources) < 2 and \
           rule not in SINGLE_SOURCE_CRITICAL_ALLOWED_RULES:
            severity = Severity.HIGH
            meta = dict(meta)
            meta["critical_downgraded"] = True
            meta["downgrade_reason"] = "single_source_evidence"

        alert = Alert(
            alert_id  = str(uuid.uuid4()),
            timestamp = time.time(),
            entity    = entity,
            rule      = rule,
            severity  = severity.value if hasattr(severity, "value") else str(severity),
            score     = round(score, 3),
            sources   = sources,
            meta      = meta,
        )

        with self._lock:
            self._alerts.append(alert)

        self._log(alert)
        self._dispatch(alert)

        level = logging.CRITICAL if alert.severity == "Critical" else \
                logging.WARNING  if alert.severity in ("High", "Medium") else \
                logging.INFO
        logger.log(level, "ALERT [%s] entity=%-15s rule=%-35s score=%.1f",
                   alert.severity, entity, rule, score)

        return alert

    @property
    def all_alerts(self) -> List[Alert]:
        with self._lock:
            return list(self._alerts)

    def get_alerts_by_severity(self, severity: str) -> List[Alert]:
        with self._lock:
            return [a for a in self._alerts if a.severity == severity]

    def clear(self):
        with self._lock:
            self._alerts.clear()
            self._cooldown_map.clear()

    def _log(self, alert: Alert):
        if self._log_file:
            try:
                with open(self._log_file, "a") as fh:
                    fh.write(alert.to_json() + "\n")
            except Exception as exc:
                logger.error("Failed to write alert log: %s", exc)

    def _dispatch(self, alert: Alert):
        for cb in self._callbacks:
            try:
                cb(alert)
            except Exception as exc:
                logger.exception("Alert callback error: %s", exc)
