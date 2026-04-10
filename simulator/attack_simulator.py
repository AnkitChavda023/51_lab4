import time
import random
import logging
import threading
from typing import Optional

from sensors.network_sensor import NetworkSensor
from sensors.host_sensor import HostSensor

logger = logging.getLogger("ids.simulator")

ATTACKER_IP = "10.0.0.99"
VICTIM_IP   = "127.0.0.1"

BENIGN_FLOW_SUBNET  = "10.1.1"
BENIGN_LOGIN_SUBNET = "10.1.2"


class AttackSimulator:
    def __init__(self, net_sensor: NetworkSensor, host_sensor: HostSensor,
                 seed: Optional[int] = 42):
        self._net  = net_sensor
        self._host = host_sensor
        if seed is not None:
            random.seed(seed)

    def generate_benign_baseline(self, n_flows: int = 30, n_logins: int = 10):
        logger.info("Generating benign baseline (%d flows, %d logins)…", n_flows, n_logins)
        common_ports = [80, 443, 53]
        login_users  = ["alice", "bob", "carol", "dave"]

        for i in range(n_flows):
            self._net.ingest_flow({
                "src_ip"      : f"{BENIGN_FLOW_SUBNET}.{random.randint(2, 50)}",
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : random.choice(common_ports),
                "protocol"    : "tcp",
                "packet_count": random.randint(1, 5),
                "timestamp"   : time.time(),
            })
            time.sleep(0.02)

        for _ in range(n_logins):
            self._host.ingest_log({
                "log_type" : "login",
                "username" : random.choice(login_users),
                "src_ip"   : f"{BENIGN_LOGIN_SUBNET}.{random.randint(2, 50)}",
                "success"  : True,
                "timestamp": time.time(),
            })
            time.sleep(0.05)

        benign_procs = ["nginx", "sshd", "cron", "rsyslog", "systemd"]
        for _ in range(10):
            self._host.ingest_log({
                "log_type" : "process",
                "username" : "svc_web",
                "process"  : random.choice(benign_procs),
                "timestamp": time.time(),
            })
            time.sleep(0.02)

        logger.info("Benign baseline complete.")

    def scenario_brute_force(self, attempts: int = 20, target_user: str = "admin"):
        logger.info("=== SCENARIO: Brute-Force Login (%d attempts) ===", attempts)
        
        
        ports_used = [22, 2222, 22022, 22]
        for i in range(attempts):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : ports_used[i % len(ports_used)],
                "protocol"    : "tcp",
                "packet_count": random.randint(3, 8),
                "timestamp"   : time.time(),
            })
            
            self._host.ingest_log({
                "log_type" : "login",
                "username" : target_user,
                "src_ip"   : ATTACKER_IP,
                "success"  : False,
                "timestamp": time.time(),
            })
            time.sleep(random.uniform(0.05, 0.15))

        
        self._net.ingest_flow({
            "src_ip"      : ATTACKER_IP,
            "dst_ip"      : VICTIM_IP,
            "src_port"    : random.randint(1024, 65535),
            "dst_port"    : 22,
            "protocol"    : "tcp",
            "packet_count": 5,
            "timestamp"   : time.time(),
        })
        
        self._host.ingest_log({
            "log_type" : "login",
            "username" : target_user,
            "src_ip"   : ATTACKER_IP,
            "success"  : True,
            "timestamp": time.time(),
        })
        
       
        time.sleep(0.1)
        self._host.ingest_log({
            "log_type" : "process",
            "username" : target_user,
            "src_ip"   : ATTACKER_IP,
            "process"  : "sudo bash",
            "timestamp": time.time(),
        })
        
        logger.info("Brute-force scenario complete.")

    def scenario_port_scan(self, n_ports: int = 50, fast: bool = True):
        mode = "fast" if fast else "slow"
        logger.info("=== SCENARIO: Port Scan (%s, %d ports) ===", mode, n_ports)
        ports = random.sample(range(1, 65535), n_ports)

        for i, port in enumerate(ports):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : port,
                "protocol"    : "tcp",
                "packet_count": 1,
                "timestamp"   : time.time(),
            })
            time.sleep(0.01 if fast else random.uniform(1.0, 3.0))
            
            if i % 6 == 0:
                self._host.ingest_log({
                    "log_type" : "login",
                    "username" : "admin",
                    "src_ip"   : ATTACKER_IP,
                    "success"  : False,
                    "timestamp": time.time(),
                })
        
       
        time.sleep(0.1)
        self._host.ingest_log({
            "log_type" : "login",
            "username" : "admin",
            "src_ip"   : ATTACKER_IP,
            "success"  : True,
            "timestamp": time.time(),
        })
        
        time.sleep(0.1)
        self._host.ingest_log({
            "log_type" : "process",
            "username" : "admin",
            "src_ip"   : ATTACKER_IP,
            "process"  : "sudo bash",
            "timestamp": time.time(),
        })

        logger.info("Port scan scenario complete.")

    def scenario_noise_injection(self, noise_count: int = 40, attack_count: int = 5):
        logger.info("=== SCENARIO: Noise Injection ===")

        for _ in range(noise_count):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : random.choice([80, 443]),
                "protocol"    : "tcp",
                "packet_count": 1,
                "timestamp"   : time.time(),
            })
            time.sleep(0.01)

        for _ in range(attack_count):
            self._host.ingest_log({
                "log_type" : "login",
                "username" : "root",
                "src_ip"   : ATTACKER_IP,
                "success"  : False,
                "timestamp": time.time(),
            })
            time.sleep(0.05)

        logger.info("Noise injection scenario complete.")

    def scenario_replay_attack(self, n_replays: int = 20):
        logger.info("=== SCENARIO: Replay Attack (%d replays) ===", n_replays)
        captured = {
            "src_ip"      : ATTACKER_IP,
            "dst_ip"      : VICTIM_IP,
            "src_port"    : 54321,
            "dst_port"    : 443,
            "protocol"    : "tcp",
            "packet_count": 3,
        }
        for _ in range(n_replays):
            flow = dict(captured, timestamp=time.time())
            self._net.ingest_flow(flow)
            time.sleep(0.02)

        logger.info("Replay attack scenario complete.")

    def scenario_fuzzy_replay_attack(self, n_replays: int = 20):
        logger.info("=== SCENARIO: Fuzzy Replay Attack (%d replays) ===", n_replays)
        dst_port = 443
        for _ in range(n_replays):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(40000, 65535),
                "dst_port"    : dst_port,
                "protocol"    : "tcp",
                "packet_count": random.choice([2, 3, 4]),
                "timestamp"   : time.time(),
            })
            time.sleep(0.02)

        logger.info("Fuzzy replay attack scenario complete.")

    def scenario_sensor_failure(self, disable_net: bool = True, duration: float = 5.0):
        sensor_name = "NetworkSensor" if disable_net else "HostSensor"
        logger.info("=== SCENARIO: Sensor Failure (%s offline for %.0fs) ===",
                    sensor_name, duration)

        if disable_net:
            self._net.disable()
        else:
            self._host.disable()

        for i in range(10):
            if not disable_net: 
                self._net.ingest_flow({
                    "src_ip"      : ATTACKER_IP,
                    "dst_ip"      : VICTIM_IP,
                    "src_port"    : random.randint(1024, 65535),
                    "dst_port"    : 22,  
                    "protocol"    : "tcp",
                    "packet_count": random.randint(3, 5),
                    "timestamp"   : time.time(),
                })
            
            self._host.ingest_log({
                "log_type" : "login",
                "username" : "admin",
                "src_ip"   : ATTACKER_IP,
                "success"  : False,
                "timestamp": time.time(),
            })
            time.sleep(0.05)

        time.sleep(duration)

        if disable_net:
            self._net.enable()
        else:
            self._host.enable()
        
        time.sleep(0.5)

        logger.info("Continuing attack after sensor restoration...")
        scan_ports = [22, 23, 25, 80, 443, 3306, 5432]
        for port in scan_ports:
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : port,
                "protocol"    : "tcp",
                "packet_count": random.randint(1, 3),
                "timestamp"   : time.time(),
            })
            time.sleep(0.02)
        
        for i in range(10):
            self._host.ingest_log({
                "log_type" : "login",
                "username" : "admin",
                "src_ip"   : ATTACKER_IP,
                "success"  : False,
                "timestamp": time.time(),
            })
            time.sleep(0.05)

        logger.info("Sensor restored. Scenario complete.")

    def scenario_full_intrusion_chain(self):
        logger.info("=== SCENARIO: Full Intrusion Chain ===")

        logger.info("Step 1: Port scanning...")
        ports = random.sample(range(1, 65535), 15)
        for i, port in enumerate(ports):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : port,
                "protocol"    : "tcp",
                "packet_count": 1,
                "timestamp"   : time.time(),
            })
            time.sleep(0.01)
        
        time.sleep(0.2)

        logger.info("Step 2: Brute forcing login...")
        ports_used = [22, 2222, 22022, 22]
        for i in range(8):
            self._net.ingest_flow({
                "src_ip"      : ATTACKER_IP,
                "dst_ip"      : VICTIM_IP,
                "src_port"    : random.randint(1024, 65535),
                "dst_port"    : ports_used[i % len(ports_used)],
                "protocol"    : "tcp",
                "packet_count": random.randint(3, 8),
                "timestamp"   : time.time(),
            })
            
            self._host.ingest_log({
                "log_type" : "login",
                "username" : "admin",
                "src_ip"   : ATTACKER_IP,
                "success"  : False,
                "timestamp": time.time(),
            })
            time.sleep(0.05)
        
        logger.info("Step 3: Successful login and privilege escalation...")
        self._net.ingest_flow({
            "src_ip"      : ATTACKER_IP,
            "dst_ip"      : VICTIM_IP,
            "src_port"    : random.randint(1024, 65535),
            "dst_port"    : 22,
            "protocol"    : "tcp",
            "packet_count": 5,
            "timestamp"   : time.time(),
        })
        
        self._host.ingest_log({
            "log_type" : "login",
            "username" : "admin",
            "src_ip"   : ATTACKER_IP,
            "success"  : True,
            "timestamp": time.time(),
        })
        
        time.sleep(0.1)
        
        self._host.ingest_log({
            "log_type" : "process",
            "username" : "admin",
            "src_ip"   : ATTACKER_IP,  
            "process"  : "sudo bash",
            "timestamp": time.time(),
        })
        
        time.sleep(0.2)

        logger.info("Full intrusion chain scenario complete.")