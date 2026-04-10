
import time
import os
import json
import logging
import psutil
import threading
from dataclasses import dataclass, field, asdict
from typing import List, Dict

logger = logging.getLogger("ids.metrics")


@dataclass
class ExperimentResult:
    scenario         : str
    true_positives   : int   = 0
    false_positives  : int   = 0
    false_negatives  : int   = 0
    true_negatives   : int   = 0
    alert_latencies  : List[float] = field(default_factory=list)
    cpu_samples      : List[float] = field(default_factory=list)
    mem_samples      : List[float] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def fpr(self) -> float:
        denom = self.false_positives + self.true_negatives
        return self.false_positives / denom if denom else 0.0

    @property
    def fnr(self) -> float:
        denom = self.false_negatives + self.true_positives
        return self.false_negatives / denom if denom else 0.0

    @property
    def avg_latency_ms(self) -> float:
        return (sum(self.alert_latencies) / len(self.alert_latencies) * 1000
                if self.alert_latencies else 0.0)

    @property
    def avg_cpu(self) -> float:
        return sum(self.cpu_samples) / len(self.cpu_samples) if self.cpu_samples else 0.0

    @property
    def avg_mem_mb(self) -> float:
        return sum(self.mem_samples) / len(self.mem_samples) if self.mem_samples else 0.0

    def summary(self) -> dict:
        return {
            "scenario"       : self.scenario,
            "precision"      : round(self.precision, 4),
            "recall"         : round(self.recall, 4),
            "f1_score"       : round(self.f1, 4),
            "false_positive_rate": round(self.fpr, 4),
            "false_negative_rate": round(self.fnr, 4),
            "avg_latency_ms" : round(self.avg_latency_ms, 2),
            "avg_cpu_pct"    : round(self.avg_cpu, 2),
            "avg_mem_mb"     : round(self.avg_mem_mb, 2),
            "tp": self.true_positives,
            "fp": self.false_positives,
            "fn": self.false_negatives,
            "tn": self.true_negatives,
        }


class MetricsCollector:

    def __init__(self):
        self._results: Dict[str, ExperimentResult] = {}
        self._sampling = False
        self._lock = threading.Lock()
        self._current: str = None

    def start_scenario(self, name: str):
        with self._lock:
            self._current = name
            self._results[name] = ExperimentResult(scenario=name)
        self._start_resource_sampling()
        logger.info("Metrics: started scenario '%s'", name)

    def end_scenario(self) -> ExperimentResult:
        self._stop_resource_sampling()
        with self._lock:
            result = self._results.get(self._current)
        if result:
            logger.info("Metrics: scenario '%s' done — %s",
                        result.scenario, result.summary())
        return result

    def record_alert(self, is_true_positive: bool, latency_s: float):
        with self._lock:
            if not self._current:
                return
            r = self._results[self._current]
            if is_true_positive:
                r.true_positives += 1
            else:
                r.false_positives += 1
            r.alert_latencies.append(latency_s)

    def record_latency(self, latency_s: float):
        with self._lock:
            if not self._current:
                return
            self._results[self._current].alert_latencies.append(latency_s)

    def record_confusion_counts(self, tp: int, fp: int, fn: int, tn: int):
        with self._lock:
            if not self._current:
                return
            r = self._results[self._current]
            r.true_positives += tp
            r.false_positives += fp
            r.false_negatives += fn
            r.true_negatives += tn

    def record_missed(self):
        with self._lock:
            if self._current:
                self._results[self._current].false_negatives += 1

    def record_true_negative(self):
        with self._lock:
            if self._current:
                self._results[self._current].true_negatives += 1

    def _start_resource_sampling(self):
        self._sampling = True
        t = threading.Thread(target=self._sample_loop, daemon=True)
        t.start()

    def _stop_resource_sampling(self):
        self._sampling = False

    def _sample_loop(self):
        proc = psutil.Process(os.getpid())
        while self._sampling:
            with self._lock:
                if self._current and self._current in self._results:
                    r = self._results[self._current]
                    r.cpu_samples.append(psutil.cpu_percent(interval=None))
                    r.mem_samples.append(proc.memory_info().rss / 1e6)
            time.sleep(0.5)

    def save_report(self, path: str = "logs/metrics_report.json"):
        os.makedirs("logs", exist_ok=True)
        report = {name: r.summary() for name, r in self._results.items()}
        with open(path, "w") as fh:
            json.dump(report, fh, indent=2)
        logger.info("Metrics report saved to %s", path)
        return report

    def print_report(self):
        print("\n" + "=" * 70)
        print("  IDS PERFORMANCE METRICS REPORT")
        print("=" * 70)
        for name, r in self._results.items():
            s = r.summary()
            print(f"\n  Scenario: {s['scenario']}")
            print(f"    Precision : {s['precision']:.4f}")
            print(f"    Recall    : {s['recall']:.4f}")
            print(f"    F1-Score  : {s['f1_score']:.4f}")
            print(f"    FPR       : {s['false_positive_rate']:.4f}")
            print(f"    FNR       : {s['false_negative_rate']:.4f}")
            print(f"    Latency   : {s['avg_latency_ms']:.2f} ms")
            print(f"    CPU       : {s['avg_cpu_pct']:.2f}%")
            print(f"    Memory    : {s['avg_mem_mb']:.2f} MB")
            print(f"    TP/FP/FN/TN: {s['tp']}/{s['fp']}/{s['fn']}/{s['tn']}")
        print("=" * 70 + "\n")
