import math
import time
import threading
import logging
from collections import defaultdict
from typing import List, Dict, Tuple

from utils.schema import Event, EventType, Severity, Source
from utils.event_bus import bus
from engine.anomaly_detector import AnomalyDetector
from alerts.alert_manager import AlertManager

logger = logging.getLogger("ids.engine")

CORRELATION_WINDOW   = 120.0  
SCORE_CRITICAL       = 12.0   
SCORE_HIGH           = 5.0    
SCORE_MEDIUM         = 2.0    


class EvidenceWindow:
    def __init__(self, window_s: float = CORRELATION_WINDOW):
        self.window_s = window_s
        self._events: List[Event] = []
        self._lock = threading.Lock()

    def add(self, event: Event):
        with self._lock:
            self._events.append(event)
            self._purge()

    def _purge(self):
        cutoff = time.time() - self.window_s
        self._events = [e for e in self._events if e.timestamp >= cutoff]

    @property
    def events(self) -> List[Event]:
        with self._lock:
            self._purge()
            return list(self._events)

    @property
    def sources(self) -> set:
        return {e.source for e in self.events}

    @property
    def total_score(self) -> float:
        now = time.time()
        decay_rate = 0.015  # 
        return sum(e.score * math.exp(-decay_rate * (now - e.timestamp)) for e in self.events)

    @property
    def event_types(self) -> set:
        return {e.event_type for e in self.events}

    def has_multisource(self) -> bool:
        return len(self.sources) >= 2

    def count_type(self, etype: str) -> int:
        return sum(1 for e in self.events if e.event_type == etype)


class CorrelationEngine:
    def __init__(self, alert_manager: AlertManager):
        self._alert_manager = alert_manager
        self._anomaly       = AnomalyDetector()
        self._windows: Dict[str, EvidenceWindow] = defaultdict(EvidenceWindow)
        self._lock = threading.Lock()

    def on_event(self, event: Event):
        entity = self._entity_key(event)
        with self._lock:
            window = self._windows[entity]
        window.add(event)

        self._feed_anomaly(event)

        self._correlate(entity, window, event)

    def _feed_anomaly(self, event: Event):
        ctx = {"src_ip": event.src_ip, "username": event.username,
               "source": event.source}

        if event.event_type == EventType.HOST_LOGIN_FAIL:
            self._anomaly.observe("failed_login_rate", event.score, ctx)

        elif event.event_type == EventType.NET_PORT_SCAN:
            ports = event.meta.get("distinct_ports", 1)
            self._anomaly.observe("port_access_count", float(ports), ctx)

        elif event.event_type == EventType.NET_FLOW:
            self._anomaly.observe("request_rate", 1.0, ctx)

        elif event.event_type in (EventType.HOST_PROC_CREATE,
                                   EventType.HOST_PRIV_ESCALATE):
            self._anomaly.observe("process_score", event.score, ctx)

    def _correlate(self, entity: str, window: EvidenceWindow, trigger: Event):
        self._rule_multi_source_attack(entity, window, trigger)
        self._rule_brute_force_plus_scan(entity, window, trigger)
        self._rule_multi_step_intrusion(entity, window, trigger)
        self._rule_exact_replay_attack(entity, window, trigger)
        self._rule_fuzzy_replay_attack(entity, window, trigger)
        self._rule_noise_injected_attack(entity, window, trigger)

    def _rule_multi_source_attack(self, entity: str, window: EvidenceWindow,
                                   trigger: Event):
        if not window.has_multisource():
            return

        total = window.total_score
        
        if total < SCORE_CRITICAL:
            return

        severity = self._compute_severity(total, window.has_multisource())
        self._alert_manager.raise_alert(
            entity    = entity,
            rule      = "multi_source_correlated",
            severity  = severity,
            score     = total,
            evidence  = window.events[-5:],
            meta      = {
                "sources"     : list(window.sources),
                "event_types" : list(window.event_types),
                "total_score" : round(total, 2),
            },
        )

    def _rule_brute_force_plus_scan(self, entity: str, window: EvidenceWindow,
                                     trigger: Event):
        bf_events = [e for e in window.events if e.event_type == EventType.HOST_LOGIN_FAIL]
        has_multiple_failures = len(bf_events) >= 3
        has_scan = window.count_type(EventType.NET_PORT_SCAN) >= 1
        
        network_events = [e for e in window.events if e.source == Source.NETWORK]
        net_flows = [e for e in network_events if e.event_type == EventType.NET_FLOW]
        
        signal_events = [e for e in window.events 
                        if e.event_type not in (EventType.NET_FLOW, EventType.NET_SYN_FLOOD)]
        
        avg_score = window.total_score / len(window.events) if window.events else 0
        
        signal_ratio = len(signal_events) / len(window.events) if window.events else 0
        is_noisy = signal_ratio < 0.2 and len(net_flows) >= 20  
        
        if len(net_flows) >= 20:
            logger.debug(f"BF+Scan rule: has_scan={has_scan}, has_failures={has_multiple_failures}, "
                        f"signal_ratio={signal_ratio:.2f}, is_noisy={is_noisy}, "
                        f"net_flows={len(net_flows)}, total_events={len(window.events)}")
        
        if is_noisy:
            return 
            
        if not (has_scan and has_multiple_failures):
            return

        severity = Severity.CRITICAL if window.has_multisource() else Severity.HIGH
        self._alert_manager.raise_alert(
            entity   = entity,
            rule     = "brute_force_plus_port_scan",
            severity = severity,
            score    = window.total_score,
            evidence = window.events[-5:],
            meta     = {"rule_detail": "brute_force + port_scan combination"},
        )

    def _rule_multi_step_intrusion(self, entity: str, window: EvidenceWindow,
                                    trigger: Event):
        types = window.event_types
        has_port_scan = EventType.NET_PORT_SCAN in types
        has_login_fail = EventType.HOST_LOGIN_FAIL in types
        has_priv_esc = EventType.HOST_PRIV_ESCALATE in types
        
        match_count = sum([has_port_scan, has_login_fail, has_priv_esc])
        
        if match_count == 3:
            severity = Severity.CRITICAL
            self._alert_manager.raise_alert(
                entity   = entity,
                rule     = "multi_step_intrusion_chain",
                severity = severity,
                score    = window.total_score,
                evidence = window.events,
                meta     = {"chain": ["net_port_scan", "host_login_fail", "host_priv_escalate"],
                            "chain_complete": True,
                            "match_count": match_count},
            )

    def _rule_exact_replay_attack(self, entity: str, window: EvidenceWindow,
                                  trigger: Event):
        flows = [e for e in window.events if e.event_type == EventType.NET_FLOW]
        if len(flows) < 10:
            return

        sigs = [
            (e.src_ip, e.dst_ip, e.src_port, e.dst_port, e.protocol, e.meta.get("packet_count", 1))
            for e in flows
        ]
        most_common_count = max(sigs.count(s) for s in set(sigs))
        ratio = most_common_count / len(flows)

        if ratio > 0.8 and len(flows) >= 15:
            severity = Severity.HIGH if not window.has_multisource() else Severity.CRITICAL
            self._alert_manager.raise_alert(
                entity   = entity,
                rule     = "exact_replay_attack",
                severity = severity,
                score    = ratio * 10,
                evidence = flows[-3:],
                meta     = {"repeat_ratio": round(ratio, 3), "flow_count": len(flows)},
            )

    def _rule_fuzzy_replay_attack(self, entity: str, window: EvidenceWindow,
                                  trigger: Event):
        flows = [e for e in window.events if e.event_type == EventType.NET_FLOW]
        if len(flows) < 12:
            return

        fuzzy_sigs = [(e.dst_ip, e.dst_port, e.protocol) for e in flows]
        most_common_count = max(fuzzy_sigs.count(s) for s in set(fuzzy_sigs))
        ratio = most_common_count / len(flows)

        if ratio > 0.75 and len(flows) >= 15:
            dominant = max(set(fuzzy_sigs), key=fuzzy_sigs.count)
            dominant_flows = [
                e for e in flows
                if (e.dst_ip, e.dst_port, e.protocol) == dominant
            ]
            src_port_variety = len({e.src_port for e in dominant_flows if e.src_port is not None})
            pkt_variety = len({e.meta.get("packet_count", 1) for e in dominant_flows})

            if src_port_variety <= 1 and pkt_variety <= 1:
                return

            severity = Severity.HIGH if not window.has_multisource() else Severity.CRITICAL
            self._alert_manager.raise_alert(
                entity   = entity,
                rule     = "fuzzy_replay_attack",
                severity = severity,
                score    = min(10.0, ratio * 9.5),
                evidence = flows[-3:],
                meta     = {"fuzzy_repeat_ratio": round(ratio, 3), "flow_count": len(flows)},
            )

    def _rule_noise_injected_attack(self, entity: str, window: EvidenceWindow,
                                     trigger: Event):
        events = window.events
        total_score = window.total_score
        
        if len(events) < 10 or total_score < SCORE_MEDIUM:
            return

        network_events = [e for e in events if e.source == Source.NETWORK]
        host_events = [e for e in events if e.source == Source.HOST]
        
        net_flows = [e for e in network_events if e.event_type == EventType.NET_FLOW]
        syn_floods = [e for e in network_events if e.event_type == EventType.NET_SYN_FLOOD]
        port_scans = [e for e in network_events if e.event_type == EventType.NET_PORT_SCAN]
        bf_failures = [e for e in host_events if e.event_type == EventType.HOST_LOGIN_FAIL]
        
        if port_scans:
            return
        
        has_high_flow_count = len(net_flows) >= 10
        has_some_failures = len(bf_failures) >= 2
        
        noise_events = len(net_flows) + len(syn_floods)
        is_flow_dominant = noise_events / max(len(events), 1) > 0.6
        has_multisource = window.has_multisource()
        
        is_noise_attack = (
            has_high_flow_count and 
            has_some_failures and 
            is_flow_dominant and
            has_multisource and
            total_score >= SCORE_MEDIUM
        )
        
        if is_noise_attack:
            severity = Severity.HIGH if total_score < SCORE_CRITICAL else Severity.CRITICAL
            self._alert_manager.raise_alert(
                entity   = entity,
                rule     = "noise_injected_attack",
                severity = severity,
                score    = total_score,
                evidence = events[-5:],
                meta     = {"net_flows": len(net_flows),
                            "auth_failures": len(bf_failures),
                            "event_count": len(events)},
            )

    @staticmethod
    def _compute_severity(score: float, multi_source: bool) -> Severity:
        if score >= SCORE_CRITICAL:
            if multi_source or score >= SCORE_CRITICAL * 1.5:
                return Severity.CRITICAL
        if score >= SCORE_HIGH:
            return Severity.HIGH
        if score >= SCORE_MEDIUM:
            return Severity.MEDIUM
        return Severity.LOW

    @staticmethod
    def _entity_key(event: Event) -> str:
        if event.src_ip:
            return event.src_ip
        if event.username:
            return f"user:{event.username}"
        return "unknown"

    def reset(self):
        with self._lock:
            self._windows.clear()
        self._anomaly.reset()
        logger.info("CorrelationEngine evidence windows reset")

    def start(self):
        bus.subscribe(self.on_event)
        logger.info("CorrelationEngine started")

    def stop(self):
        logger.info("CorrelationEngine stopped")