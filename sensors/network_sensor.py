
import socket
import threading
import time
import logging
import random
from collections import defaultdict
from typing import Optional

from utils.schema import Event, EventType, Severity, Source
from utils.event_bus import bus

logger = logging.getLogger("ids.network_sensor")

SCAN_PORT_THRESHOLD   = 3     
SCAN_TIME_WINDOW      = 60.0  
SYN_FLOOD_THRESHOLD   = 30    
SYN_FLOOD_WINDOW      = 5.0


class NetworkSensor:

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._running = False
        self._port_access: dict = defaultdict(list)   
        self._conn_times:  dict = defaultdict(list)   
        self._lock = threading.Lock()


    def ingest_flow(self, flow: dict):
 
        if not self.enabled:
            return

        ts       = flow.get("timestamp", time.time())
        src_ip   = flow.get("src_ip", "0.0.0.0")
        dst_ip   = flow.get("dst_ip", "127.0.0.1")
        src_port = flow.get("src_port", 0)
        dst_port = flow.get("dst_port", 0)
        protocol = flow.get("protocol", "tcp")
        pkt_cnt  = flow.get("packet_count", 1)

        base_event = Event(
            timestamp  = ts,
            source     = Source.NETWORK,
            event_type = EventType.NET_FLOW,
            src_ip     = src_ip,
            dst_ip     = dst_ip,
            src_port   = src_port,
            dst_port   = dst_port,
            protocol   = protocol,
            severity   = Severity.INFO,
            score      = 1.0,
            meta       = {"packet_count": pkt_cnt},
        )
        bus.publish(base_event)

        with self._lock:
            self._detect_port_scan(src_ip, dst_ip, dst_port, ts)
            self._detect_syn_flood(src_ip, dst_ip, ts)


    def _detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int, ts: float):
        history = self._port_access[src_ip]
        history.append((ts, dst_port))
        history[:] = [(t, p) for t, p in history if ts - t <= SCAN_TIME_WINDOW]
        distinct_ports = {p for _, p in history}

        if len(distinct_ports) >= SCAN_PORT_THRESHOLD:
            score = min(10.0, len(distinct_ports) * 0.8)
            sev   = Severity.HIGH if len(distinct_ports) >= 20 else Severity.MEDIUM
            event = Event(
                timestamp  = ts,
                source     = Source.NETWORK,
                event_type = EventType.NET_PORT_SCAN,
                src_ip     = src_ip,
                dst_ip     = dst_ip,
                dst_port   = dst_port,
                severity   = sev,
                score      = score,
                meta       = {
                    "distinct_ports": len(distinct_ports),
                    "window_s": SCAN_TIME_WINDOW,
                },
            )
            bus.publish(event)
            logger.debug("Port scan detected from %s (%d ports)", src_ip, len(distinct_ports))

    def _detect_syn_flood(self, src_ip: str, dst_ip: str, ts: float):
        history = self._conn_times[src_ip]
        history.append(ts)
        history[:] = [t for t in history if ts - t <= SYN_FLOOD_WINDOW]

        rate = len(history) / SYN_FLOOD_WINDOW
        if rate >= SYN_FLOOD_THRESHOLD / SYN_FLOOD_WINDOW:
            score = min(10.0, rate * 0.5)
            event = Event(
                timestamp  = ts,
                source     = Source.NETWORK,
                event_type = EventType.NET_SYN_FLOOD,
                src_ip     = src_ip,
                dst_ip     = dst_ip,
                severity   = Severity.HIGH,
                score      = score,
                meta       = {"conn_rate_per_s": round(rate, 2)},
            )
            bus.publish(event)
            logger.debug("SYN flood from %s (rate=%.1f/s)", src_ip, rate)


    def start(self):
        self._running = True
        logger.info("NetworkSensor started (enabled=%s)", self.enabled)

    def stop(self):
        self._running = False
        logger.info("NetworkSensor stopped")

    def disable(self):
        """Simulate sensor failure."""
        self.enabled = False
        logger.warning("NetworkSensor DISABLED (sensor failure simulation)")

    def enable(self):
        self.enabled = True
        logger.info("NetworkSensor RE-ENABLED")

    def reset(self):
        """Reset sensor state (clear history)."""
        with self._lock:
            self._port_access.clear()
            self._conn_times.clear()
        logger.debug("NetworkSensor state reset")

