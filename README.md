# Lightweight Multi-Source IDS

A lightweight, modular **Intrusion Detection System** (IDS) written in Python that
combines evidence from **network-level** and **host-level** sensors to detect attacks
with high confidence and minimal false positives.

---

## Table of Contents

1. [How It Works](#how-it-works)
2. [System Architecture](#system-architecture)
3. [Component Descriptions](#component-descriptions)
4. [Detection Rules](#detection-rules)
5. [Attack Scenarios](#attack-scenarios)
6. [Setup & Installation](#setup--installation)
7. [Running Experiments](#running-experiments)
8. [Metrics & Evaluation](#metrics--evaluation)
9. [File Structure](#file-structure)
10. [Design Decisions](#design-decisions)

---

## How It Works

The IDS operates as a **pipeline**: raw events are collected → normalized → analyzed
→ converted into scored alerts.

```
  ┌────────────────────────────────────────────────────────────────────┐
  │                        ATTACK SIMULATOR                            │
  │         (generates synthetic network flows + host logs)            │
  └──────────────────────┬────────────────────────┬───────────────────┘
                         │                        │
                         ▼                        ▼
         ┌───────────────────────┐   ┌────────────────────────┐
         │    NETWORK SENSOR     │   │      HOST SENSOR        │
         │                       │   │                         │
         │  • Flow ingestion     │   │  • Login monitoring     │
         │  • Port scan detect   │   │  • Process tracking     │
         │  • SYN flood detect   │   │  • File access watch    │
         │  • Rule 1 & 2         │   │  • Rules 3, 4 & 5       │
         └──────────┬────────────┘   └───────────┬─────────────┘
                    │                             │
                    │   publish(Event)            │   publish(Event)
                    │                             │
                    ▼                             ▼
         ┌──────────────────────────────────────────────────────┐
         │                    EVENT BUS                          │
         │   Thread-safe publish/subscribe queue (JSON events)   │
         └──────────────────────────┬───────────────────────────┘
                                    │
                                    ▼
         ┌──────────────────────────────────────────────────────┐
         │              CORRELATION ENGINE                        │
         │                                                        │
         │  ┌──────────────────────────────────────────────┐    │
         │  │         EVIDENCE WINDOW (per entity)          │    │
         │  │   Sliding 60s window — accumulates events     │    │
         │  │   Tracks sources, scores, event types         │    │
         │  └──────────────────────────────────────────────┘    │
         │                                                        │
         │  ┌──────────────────────────────────────────────┐    │
         │  │        ANOMALY DETECTOR (statistical)         │    │
         │  │   Welford online mean/std per feature         │    │
         │  │   z-score: (x - μ) / (σ + ε)                 │    │
         │  │   Fires anomaly events on z > 2.5             │    │
         │  └──────────────────────────────────────────────┘    │
         │                                                        │
         │  Correlation Rules (6 non-trivial detectors):         │
         │    Rule 1 — Port Scan Detection                        │
         │    Rule 2 — SYN Flood Detection                        │
         │    Rule 3 — Brute-Force Login Detection                │
         │    Rule 4 — Suspicious/Priv-Escalation Process         │
         │    Rule 5 — Sensitive File Access                      │
         │    Rule 6 — Multi-Source Correlation ◄── CORE RULE     │
         │    Rule 7 — Brute Force + Port Scan Combo              │
         │    Rule 8 — Multi-Step Intrusion Chain                 │
         │    Rule 9 — Replay Attack Detection                    │
         │    Rule 10— Noise-Injected Attack Detection            │
         └──────────────────────────┬───────────────────────────┘
                                    │
                                    ▼
         ┌──────────────────────────────────────────────────────┐
         │                  ALERT MANAGER                         │
         │                                                        │
         │  • Severity: Info / Low / Medium / High / Critical     │
         │  • Deduplication (same rule+entity within cooldown)    │
         │  • Cooldown: 15–60s depending on severity              │
         │  • JSON log: logs/alerts.jsonl                         │
         │                                                        │
         │     CORE SECURITY RULE:                               │
         │     Critical ONLY when:                                │
         │       a) ≥ 2 independent sources agree in window, OR   │
         │       b) Deterministic multi-step chain confirmed       │
         └──────────────────────────┬───────────────────────────┘
                                    │
                                    ▼
         ┌──────────────────────────────────────────────────────┐
         │                 METRICS COLLECTOR                      │
         │   Precision / Recall / F1 / FPR / FNR                 │
         │   Alert latency / CPU / Memory usage                  │
         │   Output: logs/metrics_report.json                    │
         └──────────────────────────────────────────────────────┘
```

### Core Security Requirement (enforced in `engine/correlation_engine.py`)

```                                                                                                                               
  Single sensor fires:
    score < HIGH threshold  →  Info / Low / Medium
    score ≥ HIGH threshold  →  capped at HIGH  (never Critical)

  Two sensors agree (multi-source):
    score ≥ CRITICAL threshold  →  CRITICAL ✓

  Deterministic chain (scan→bruteforce→privesc):
    automatically CRITICAL regardless of score ✓
```

---

## System Architecture

### Data Flow

```
  Flow/Log  →  Sensor  →  EventBus  →  CorrelationEngine  →  AlertManager
                 ↑                            ↑
           AttackSimulator            AnomalyDetector
```

### Event Schema (unified JSON)

All components communicate through a single canonical `Event` object:

```json
{
  "event_id"  : "uuid",
  "timestamp" : 1700000000.0,
  "source"    : "network | host | ids",
  "event_type": "net_port_scan | host_login_fail | ...",
  "src_ip"    : "10.0.0.99",
  "dst_ip"    : "127.0.0.1",
  "src_port"  : 54321,
  "dst_port"  : 22,
  "protocol"  : "tcp",
  "username"  : null,
  "process"   : null,
  "severity"  : "High",
  "score"     : 7.5,
  "meta"      : { "fail_count": 12, "window_s": 30 }
}
```

### Sliding Time Window

Each unique entity (IP or username) maintains an `EvidenceWindow`:

```
  t=0     t=10    t=20    t=30    t=40    t=50    t=60
  |-------|-------|-------|-------|-------|-------|
  [e1  e2    e3        e4  e5         e6       e7]
                                 ▲
                         window expires for e1,e2 at t=62
                         (window = 60s, sliding)
```

---

## Component Descriptions

### `utils/schema.py`
Defines `Event`, `EventType`, `Severity`, `Source` enums.
All components import from here — **single source of truth** for the schema.

### `utils/event_bus.py`
Thread-safe publish/subscribe queue. Producers call `bus.publish(event)`.
The engine subscribes via `bus.subscribe(callback)`.

### `sensors/network_sensor.py`
Processes network flow records. Detects:
- Port scans (≥5 distinct ports in 30s window; handles both fast and slow scans)
- SYN floods (≥10 connections/s)

### `sensors/host_sensor.py`
Processes host log records. Detects:
- Brute-force login (≥5 failures in 30s)
- Privilege escalation processes (`sudo`, `su`, `passwd`, ...)
- Suspicious processes (`nc`, `nmap`, `python`, ...)
- Sensitive file access (`/etc/shadow`, `id_rsa`, ...)

### `engine/correlation_engine.py`
The core brain. Subscribes to all events, runs 5 correlation rules,
enforces the multi-source requirement for Critical alerts.

### `engine/anomaly_detector.py`
Statistical anomaly detection using **Welford's online algorithm** for
numerically stable mean/variance. Features tracked per entity:
- `failed_login_rate`
- `port_access_count`
- `request_rate`
- `process_score`

### `alerts/alert_manager.py`
Generates, deduplicates, and logs alerts.
Cooldown per severity: Critical=15s, High=30s, Medium=45s, Low/Info=60s.

### `simulator/attack_simulator.py`
Injects synthetic flows and host logs to test all scenarios.

### `experiments/run_experiments.py`
Structured experiment runner with ground-truth labelling and metrics.

---

## Detection Rules

| # | Name | Source | Trigger | Severity Cap |
|---|------|--------|---------|-------------|
| 1 | Port Scan | Network | ≥5 distinct ports / 30s (fast & slow) | High |
| 2 | SYN Flood | Network | ≥10 connections/s | High |
| 3 | Brute Force Login | Host | ≥5 fails / 30s | High |
| 4 | Priv Escalation | Host | sudo/su/passwd process | High |
| 5 | Sensitive File | Host | /etc/shadow, id_rsa, etc. | Medium |
| 6 | Multi-Source Correlation | Network + Host | Both sources in window | **Critical** |
| 7 | BF + Scan Combo | Network + Host | Rule 3 + Rule 1 together | **Critical** |
| 8 | Multi-Step Chain | Network + Host | scan → BF → privesc | **Critical** |
| 9 | Replay Attack | Network | >80% identical flows | High/Critical |
| 10 | Noise Injection | Network + Host | High volume, low avg score | High/Critical |
| A | Statistical Anomaly | Any | z-score > 2.5 | Medium/High |

---

## Attack Scenarios

### 1. Brute-Force Login
Simulates 20 failed SSH login attempts from `10.0.0.99`.
Expected alert: `brute_force_plus_port_scan` or `multi_source_correlated` (High).

### 2. Port Scan
Probes 50 random ports from `10.0.0.99` in fast or stealthy mode.
Expected alert: `multi_source_correlated` (Critical if host also active).

### 3. Noise Injection
40 benign-looking flows + 5 real brute-force attempts hidden within.
Expected alert: `noise_injected_attack` (Critical if multi-source).

### 4. Replay Attack
Repeats a captured flow signature 20+ times.
Expected alert: `replay_attack` (High if single-source, Critical if multi-source).

### 5. Sensor Failure
Network sensor disabled for 5 seconds; attack continues.
Expected: alerts capped at High (single-source enforcement in action).

### 6. Full Intrusion Chain
Port scan → brute force → `sudo bash`.
Expected alert: `multi_step_intrusion_chain` (Critical — deterministic rule).

---

## Setup & Installation

### Prerequisites
- Python 3.8+
- pip

### Install
```bash
psutil>=5.9.0
```

No Snort, Suricata, or any full IDS framework is used.

---

## Running Experiments

### Full experiment suite (all 6 scenarios)

```bash
python main.py --mode experiment
```

### Single scenario demo

```bash
python main.py --mode demo --scenario brute_force
python main.py --mode demo --scenario port_scan
python main.py --mode demo --scenario noise_injection
python main.py --mode demo --scenario replay_attack
python main.py --mode demo --scenario sensor_failure
python main.py --mode demo --scenario full_intrusion_chain
```

### Live mode (wait for manual event injection)

```bash
python main.py --mode run
```

### Debug logging

```bash
python main.py --mode experiment --log-level DEBUG
```

### Output files

```
logs/
  alerts.jsonl          — All alerts in JSON Lines format
  metrics_report.json   — Precision/Recall/F1 per scenario
```

---

## Metrics & Evaluation

The `MetricsCollector` reports per-scenario:

| Metric | Description |
|--------|-------------|
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1-Score | Harmonic mean of P and R |
| FPR | FP / (FP + TN) |
| FNR | FN / (FN + TP) |
| Avg Latency | Time from attack start to first alert (ms) |
| CPU % | Average CPU usage during scenario |
| Memory MB | Average RSS memory during scenario |

---

## File Structure

```
ids_project/
├── main.py                         # Entry point
├── requirements.txt
│
├── utils/
│   ├── schema.py                   # Unified event schema (canonical)
│   ├── event_bus.py                # Thread-safe pub/sub bus
│   └── metrics.py                  # Metrics collector
│
├── sensors/
│   ├── network_sensor.py           # Network flow processor (Rules 1-2)
│   └── host_sensor.py              # Host log processor (Rules 3-5)
│
├── engine/
│   ├── correlation_engine.py       # Multi-source correlation (Rules 6-10)
│   └── anomaly_detector.py         # Statistical z-score anomaly detector
│
├── alerts/
│   └── alert_manager.py            # Alert dedup, cooldown, severity, logging
│
├── simulator/
│   └── attack_simulator.py         # All 5 attack scenario generators
│
├── experiments/
│   └── run_experiments.py          # Structured experiment workflow
│
└── logs/
    ├── alerts.jsonl                # Generated at runtime
    └── metrics_report.json         # Generated at runtime
```

---

## Design Decisions

### Why flow-level only?
Deep packet inspection is complex and OS-dependent. Flow metadata (IPs, ports,
protocol, counts, timestamps) provides sufficient signal for all required
detectors while staying portable and lightweight.

### Why Welford's algorithm for anomaly detection?
Welford's online algorithm computes mean and variance in a single pass without
storing all samples, giving O(1) time and O(1) space per update — ideal for a
streaming IDS.

### Why a cooldown per severity level?
Critical alerts warrant faster re-alerting (15s) because the threat is urgent.
Low-severity alerts use a longer cooldown (60s) to prevent noise flooding from
repeated benign triggers.

### Why an event bus rather than direct function calls?
Decoupling sensors from the engine via a message queue allows:
- Independent start/stop of each component
- Easy addition of new sensors without modifying the engine
- Simulation of sensor failure without crashing the pipeline
