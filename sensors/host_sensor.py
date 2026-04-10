
import time
import logging
import threading
from collections import defaultdict

from utils.schema import Event, EventType, Severity, Source
from utils.event_bus import bus

logger = logging.getLogger("ids.host_sensor")

BRUTE_FORCE_THRESHOLD = 3     
BRUTE_FORCE_WINDOW    = 60.0  
PRIV_ESC_PROCESSES    = {    
    "sudo", "su", "passwd", "chmod", "chown", "visudo",
    "pkexec", "doas", "setuid",
}
SUSPICIOUS_PROCESSES  = {    
    "nc", "netcat", "ncat", "nmap", "masscan",
    "curl", "wget", "python", "python3", "bash", "sh",
    "perl", "ruby", "php", "socat", "msfconsole",
}


class HostSensor:


    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._fail_login: dict = defaultdict(list)   
        self._lock = threading.Lock()


    def ingest_log(self, log: dict):

        if not self.enabled:
            return

        ts        = log.get("timestamp", time.time())
        log_type  = log.get("log_type", "login")
        username  = log.get("username", "unknown")
        src_ip    = log.get("src_ip", "127.0.0.1")
        process   = log.get("process", "")
        success   = log.get("success", False)
        file_path = log.get("file_path", "")

        if log_type == "login":
            self._handle_login(ts, username, src_ip, success)
        elif log_type == "process":
            self._handle_process(ts, username, process, src_ip)
        elif log_type == "file":
            self._handle_file_access(ts, username, file_path, log.get("action", "read"))


    def _handle_login(self, ts: float, username: str, src_ip: str, success: bool):

        event_type = EventType.HOST_LOGIN_SUCCESS if success else EventType.HOST_LOGIN_FAIL
        base_score = 1.0 if success else 2.0

        event = Event(
            timestamp  = ts,
            source     = Source.HOST,
            event_type = event_type,
            src_ip     = src_ip,
            username   = username,
            severity   = Severity.INFO if success else Severity.LOW,
            score      = base_score,
            meta       = {"success": success},
        )
        bus.publish(event)

        if not success:
            key = f"{src_ip}:{username}"
            with self._lock:
                history = self._fail_login[key]
                history.append(ts)
                history[:] = [t for t in history if ts - t <= BRUTE_FORCE_WINDOW]
                count = len(history)

            if count >= BRUTE_FORCE_THRESHOLD:
                score = min(10.0, count * 1.2)
                sev   = Severity.HIGH if count >= 10 else Severity.MEDIUM
                bf_event = Event(
                    timestamp  = ts,
                    source     = Source.HOST,
                    event_type = EventType.HOST_LOGIN_FAIL,
                    src_ip     = src_ip,
                    username   = username,
                    severity   = sev,
                    score      = score,
                    meta       = {
                        "fail_count": count,
                        "window_s": BRUTE_FORCE_WINDOW,
                        "rule": "brute_force",
                    },
                )
                bus.publish(bf_event)
                logger.debug("Brute-force detected: user=%s ip=%s count=%d", username, src_ip, count)

    def _handle_process(self, ts: float, username: str, process: str, src_ip: str = None):
        proc_lower = process.lower()

        if any(p in proc_lower for p in PRIV_ESC_PROCESSES):
            event = Event(
                timestamp  = ts,
                source     = Source.HOST,
                event_type = EventType.HOST_PRIV_ESCALATE,
                src_ip     = src_ip,
                username   = username,
                process    = process,
                severity   = Severity.HIGH,
                score      = 7.0,
                meta       = {"rule": "priv_escalation"},
            )
            bus.publish(event)
            logger.debug("Privilege escalation process: %s by %s", process, username)

        elif any(p in proc_lower for p in SUSPICIOUS_PROCESSES):
            event = Event(
                timestamp  = ts,
                source     = Source.HOST,
                event_type = EventType.HOST_PROC_CREATE,
                src_ip     = src_ip,
                username   = username,
                process    = process,
                severity   = Severity.MEDIUM,
                score      = 4.0,
                meta       = {"rule": "suspicious_process"},
            )
            bus.publish(event)

        else:
            event = Event(
                timestamp  = ts,
                source     = Source.HOST,
                event_type = EventType.HOST_PROC_CREATE,
                src_ip     = src_ip,
                username   = username,
                process    = process,
                severity   = Severity.INFO,
                score      = 0.5,
                meta       = {},
            )
            bus.publish(event)

    def _handle_file_access(self, ts: float, username: str, file_path: str, action: str):
        sensitive_paths = [
            "/etc/passwd", "/etc/shadow", "/etc/sudoers",
            "/.ssh/", "/root/", "/var/log/auth",
            "id_rsa", ".bash_history", ".aws/credentials",
        ]
        is_sensitive = any(p in file_path for p in sensitive_paths)
        severity = Severity.MEDIUM if is_sensitive else Severity.INFO
        score    = 5.0 if is_sensitive else 0.5

        event = Event(
            timestamp  = ts,
            source     = Source.HOST,
            event_type = EventType.HOST_FILE_ACCESS,
            username   = username,
            severity   = severity,
            score      = score,
            meta       = {"file": file_path, "action": action, "sensitive": is_sensitive},
        )
        bus.publish(event)
        if is_sensitive:
            logger.debug("Sensitive file access: %s by %s", file_path, username)


    def start(self):
        logger.info("HostSensor started (enabled=%s)", self.enabled)

    def stop(self):
        logger.info("HostSensor stopped")

    def disable(self):
        self.enabled = False
        logger.warning("HostSensor DISABLED")

    def enable(self):
        self.enabled = True
        logger.info("HostSensor RE-ENABLED")

    def reset(self):
        """Reset sensor state (if needed)."""
        logger.debug("HostSensor state reset")

