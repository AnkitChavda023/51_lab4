# SECURITY.md — IDS Security Design

## 1. Threat Model

The adversary is assumed to have **limited capabilities** and cannot fully compromise
the host. Specifically, the adversary may:

| Capability | Mitigations |
|------------|-------------|
| Brute-force login (SSH/service) | Rule 3: fail-count threshold + anomaly z-score |
| Port scanning (fast or stealthy) | Rule 1: 30s sliding-window detects ≥5 ports; fast scans (0.01s/port) and slow scans (1-3s/port) both caught |
| Replay previously captured benign traffic | Rule 9: repetition-ratio detector on flow tuples |
| Inject noise to mask malicious signals | Rule 10: cumulative score + noise-ratio detector |
| Disable one sensor temporarily | Single-sensor severity cap (max High); multi-source re-verification on restoration |
| Privilege escalation after foothold | Rule 4: process-name watchlist; Rule 8: multi-step chain |
| Sensitive data exfiltration | Rule 5: sensitive-path file-access monitoring |

The adversary **cannot**:
- Fully compromise the IDS process itself
- Forge events that appear to originate from both sensors simultaneously
- Modify the event schema in transit (in-process queue, not a network socket)

---

## 2. Core Security Requirement — Severity Enforcement

The most important security property of this IDS is that **a Critical alert
requires multi-source corroboration**.

### Rationale
Single-sensor evidence is easier to forge or spoof.  An attacker who controls
a single channel (e.g. generates fake network noise) cannot escalate alerts to
Critical.  Only when independent sensors agree does the system trust the evidence
enough to raise Critical.

### Implementation

```python
# engine/correlation_engine.py — _compute_severity()
def _compute_severity(score: float, multi_source: bool) -> Severity:
    if score >= SCORE_CRITICAL and multi_source:
        return Severity.CRITICAL      # ← requires BOTH conditions
    if score >= SCORE_HIGH:
        return Severity.HIGH          # ← single sensor capped here
    if score >= SCORE_MEDIUM:
        return Severity.MEDIUM
    return Severity.LOW
```

The only exception is the **deterministic multi-step chain rule** (port scan →
brute force → privilege escalation), where the sequence of events itself is
strong enough evidence to justify Critical regardless of sensor count.  This
exception is documented in the spec (`"A strong multi-step attack pattern
detected through deterministic rules"`).

---

## 3. False Positive Reduction

### Sliding Time Window
Evidence expires after 60 seconds.  A single port access does not accumulate
indefinitely — old events fall off the window, resetting the score naturally.

### Minimum Evidence Thresholds

| Rule | Minimum evidence required before alert |
|------|----------------------------------------|
| Port Scan | ≥ 5 distinct destination ports |
| Brute Force | ≥ 5 failed logins |
| Replay Attack | ≥ 15 flows AND > 80% identical signature |
| Noise Injection | ≥ 20 events AND cumulative score ≥ HIGH threshold |
| Anomaly | ≥ 20 baseline samples before z-score evaluated |
| Multi-Source Correlation | Evidence from ≥ 2 independent sources |

### Alert Cooldown

Duplicate alerts for the same `(entity, rule)` pair are suppressed:

```
Severity   Cooldown
─────────  ────────
Critical   15s
High       30s
Medium     45s
Low/Info   60s
```

This prevents alert storms when an attacker maintains a sustained attack.

### Statistical Anomaly — Minimum Samples

The anomaly detector does **not** fire until at least 20 samples have been
collected for a feature.  This prevents false positives during system startup
when the baseline has not been established.

---

## 4. Input Validation & Schema Enforcement

All events are normalized through the `Event` dataclass in `utils/schema.py`.
Fields are typed; the `from_dict` method silently ignores unknown keys.

- `timestamp`: always set to `time.time()` if not provided
- `source`: validated against the `Source` enum
- `severity`: validated against the `Severity` enum
- `score`: numeric float, clipped to `[0, 10]` by individual detectors

### Schema Consistency Guarantee
Every sensor and module imports `Event` from `utils/schema.py`.  There is no
duplicated schema definition anywhere in the codebase.

---

## 5. Resilience to Sensor Failure

When a sensor is disabled:

1. The event bus receives no events from that sensor.
2. The evidence window for each entity only accumulates single-source evidence.
3. The `has_multisource()` check in the correlation engine returns `False`.
4. All alerts are capped at `High` — the Critical threshold cannot be reached.

When the sensor recovers, new multi-source evidence begins accumulating immediately
in the sliding window.  No manual reset is required.

---

## 6. Replay Attack Resistance

The IDS detects replay attacks where an adversary re-injects previously observed
benign traffic:

- The replay detector tracks the **distribution of flow signatures** (src_ip,
  dst_port, protocol) in the evidence window.
- If more than 80% of flows share the same signature, a replay alert is raised.
- The score scales with the repetition ratio.

This means an adversary cannot "blend in" by replaying known-good traffic at
high frequency.

---

## 7. Noise Injection Resistance

Noise injection (flooding low-scoring events to mask real attacks) is countered by:

1. **Cumulative scoring**: even low-score events accumulate in the window.
2. **Noise ratio detector**: if avg event score < 1.5 but total score ≥ HIGH
   threshold, the `noise_injected_attack` rule fires.
3. **Statistical anomaly**: a sudden spike in request rate triggers a z-score
   anomaly, even if each individual flow looks benign.

---

## 8. Threading & Concurrency Safety

- The `EventBus` dispatch loop runs in a dedicated daemon thread.
- The `EvidenceWindow` uses a `threading.Lock` around all read/write operations.
- The `AlertManager` uses a `threading.Lock` around the alert list and cooldown map.
- The `AnomalyDetector` uses a `threading.Lock` around all stats updates.

No shared mutable state is accessed outside a lock.

---

## 9. Logging & Audit Trail

All alerts are written to `logs/alerts.jsonl` in JSON Lines format.
Each alert includes:
- Unique `alert_id` (UUID)
- `timestamp`
- `entity` (attacker IP or username)
- `rule` that triggered
- `severity` and `score`
- `sources` (which sensors contributed)
- `meta` (rule-specific detail)

This provides a complete, machine-readable audit trail for forensic analysis.

---

## 10. Known Limitations

| Limitation | Severity | Notes |
|------------|----------|-------|
| Synthetic logs only — not reading real `/var/log/auth.log` | Low | By design for portability; adapter can be added |
| No encryption of alert log | Low | In-scope for future hardening |
| Entity key is src_ip — NAT could conflate multiple hosts | Medium | VLAN/subnet context would improve this |
| Anomaly baseline is per-run — resets on restart | Medium | Persistent baseline via JSON serialization is future work |
| No authentication on the EventBus | Low | All components are in-process; no network exposure |
