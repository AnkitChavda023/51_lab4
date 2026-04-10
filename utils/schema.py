import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, Any
from enum import Enum


class EventType(str, Enum):
    # Network events
    NET_CONNECTION      = "net_connection"
    NET_PORT_SCAN       = "net_port_scan"
    NET_SYN_FLOOD       = "net_syn_flood"
    NET_FLOW            = "net_flow"
    # Host events
    HOST_LOGIN_FAIL     = "host_login_fail"
    HOST_LOGIN_SUCCESS  = "host_login_success"
    HOST_PROC_CREATE    = "host_proc_create"
    HOST_FILE_ACCESS    = "host_file_access"
    HOST_PRIV_ESCALATE  = "host_priv_escalate"
    # IDS internal
    IDS_ALERT           = "ids_alert"
    IDS_ANOMALY         = "ids_anomaly"


class Severity(str, Enum):
    INFO     = "Info"
    LOW      = "Low"
    MEDIUM   = "Medium"
    HIGH     = "High"
    CRITICAL = "Critical"

    def numeric(self) -> int:
        return {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}[self.value]


class Source(str, Enum):
    NETWORK = "network"
    HOST    = "host"
    IDS     = "ids"


@dataclass
class Event:
    event_id:   str            = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp:  float          = field(default_factory=time.time)
    source:     str            = Source.NETWORK          # Source.NETWORK / Source.HOST / Source.IDS
    event_type: str            = EventType.NET_FLOW
    src_ip:     Optional[str]  = None
    dst_ip:     Optional[str]  = None
    src_port:   Optional[int]  = None
    dst_port:   Optional[int]  = None
    protocol:   Optional[str]  = None
    username:   Optional[str]  = None
    process:    Optional[str]  = None
    severity:   str            = Severity.INFO
    score:      float          = 0.0
    meta:       Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "Event":
        return Event(**{k: v for k, v in d.items() if k in Event.__dataclass_fields__})

    def __repr__(self):
        return (f"[{self.source.upper()}] {self.event_type} | "
                f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} | "
                f"sev={self.severity} score={self.score:.2f}")
