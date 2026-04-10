
import time
import logging
from typing import Set

from utils.schema import Severity
from utils.event_bus import bus
from utils.metrics import MetricsCollector
from sensors.network_sensor import NetworkSensor
from sensors.host_sensor import HostSensor
from engine.correlation_engine import CorrelationEngine
from alerts.alert_manager import AlertManager, Alert
from simulator.attack_simulator import AttackSimulator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)-25s %(levelname)-8s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ids.experiments")

SCENARIO_TRUE_RULES: dict = {
    "benign"              : set(),
    "brute_force"         : {"multi_source_correlated", "brute_force_plus_port_scan",
                              "multi_step_intrusion_chain"},
    "port_scan"           : {"multi_source_correlated", "brute_force_plus_port_scan",
                              "multi_step_intrusion_chain"},
    "port_scan_slow"      : {"multi_source_correlated", "brute_force_plus_port_scan",
                              "multi_step_intrusion_chain"},
    "noise_injection"     : {"noise_injected_attack", "multi_source_correlated"},
    "replay_attack"       : {"exact_replay_attack"},
    "fuzzy_replay_attack" : {"fuzzy_replay_attack"},
    "sensor_failure"      : {"multi_source_correlated", "brute_force_plus_port_scan"},
    "full_intrusion_chain": {"multi_step_intrusion_chain", "brute_force_plus_port_scan",
                              "multi_source_correlated"},
}

ALL_ALERT_RULES: Set[str] = set().union(*SCENARIO_TRUE_RULES.values())


def run_experiment(
    scenario_name: str,
    net_sensor   : NetworkSensor,
    host_sensor  : HostSensor,
    alert_manager: AlertManager,
    engine       : CorrelationEngine,
    simulator    : AttackSimulator,
    metrics      : MetricsCollector,
    attack_fn,
    baseline_flows : int = 20,
    baseline_logins: int = 10,
) -> None:

    print(f"\n{'─'*60}")
    print(f"  EXPERIMENT: {scenario_name.upper().replace('_', ' ')}")
    print(f"{'─'*60}")

    alert_manager.clear()
    engine.reset()
    net_sensor.reset()
    host_sensor.reset()
    net_sensor.enable()
    host_sensor.enable()

    metrics.start_scenario(scenario_name)
    attack_start = time.time()

    tp_rules: Set[str] = SCENARIO_TRUE_RULES.get(scenario_name, set())

    detected_rules = set()
    rule_first_latency = {}

    def on_alert(alert: Alert):
        latency = time.time() - attack_start
        is_tp   = alert.rule in tp_rules
        detected_rules.add(alert.rule)
        if alert.rule not in rule_first_latency:
            rule_first_latency[alert.rule] = latency
        label = "✓ TP" if is_tp else "✗ FP"
        print(f"  [{label}] [{alert.severity:8s}] {alert.rule} "
              f"(score={alert.score:.1f}, entity={alert.entity})")

    alert_manager.on_alert(on_alert)

    logger.info("Generating benign baseline…")
    simulator.generate_benign_baseline(baseline_flows, baseline_logins)
    time.sleep(0.5)

    logger.info("Executing attack scenario: %s", scenario_name)
    attack_fn()

    time.sleep(0.5)

    tp = len(tp_rules & detected_rules)
    fp = len(detected_rules - tp_rules)
    fn = len(tp_rules - detected_rules)
    tn = len(ALL_ALERT_RULES - (tp_rules | detected_rules))

    metrics.record_confusion_counts(tp=tp, fp=fp, fn=fn, tn=tn)
    for latency in rule_first_latency.values():
        metrics.record_latency(latency)

    for rule in sorted(tp_rules - detected_rules):
        logger.warning("Missed expected rule: %s", rule)

    result = metrics.end_scenario()

    if on_alert in alert_manager._callbacks:
        alert_manager._callbacks.remove(on_alert)

    print(f"\n  Alerts raised: {len(alert_manager.all_alerts)}")
    for a in alert_manager.all_alerts:
        print(f"    • [{a.severity}] {a.rule}")

    return result


def run_all_experiments():

    alert_manager = AlertManager(log_file="logs/alerts.jsonl")
    net_sensor    = NetworkSensor()
    host_sensor   = HostSensor()
    engine        = CorrelationEngine(alert_manager)
    simulator     = AttackSimulator(net_sensor, host_sensor, seed=42)
    metrics       = MetricsCollector()

    bus.start()
    net_sensor.start()
    host_sensor.start()
    engine.start()

    try:
        run_experiment(
            scenario_name = "benign",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: None,
            baseline_flows = 30,
            baseline_logins = 15,
        )

        run_experiment(
            scenario_name = "brute_force",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_brute_force(attempts=20),
        )

        run_experiment(
            scenario_name = "port_scan",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_port_scan(n_ports=50, fast=True),
        )

        run_experiment(
            scenario_name = "port_scan_slow",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_port_scan(n_ports=20, fast=False),
        )

        run_experiment(
            scenario_name = "noise_injection",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_noise_injection(40, 5),
        )

        run_experiment(
            scenario_name = "replay_attack",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_replay_attack(n_replays=25),
        )

        run_experiment(
            scenario_name = "fuzzy_replay_attack",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_fuzzy_replay_attack(n_replays=25),
        )

        run_experiment(
            scenario_name = "sensor_failure",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = lambda: simulator.scenario_sensor_failure(
                                disable_net=True, duration=0.5),
        )

        run_experiment(
            scenario_name = "full_intrusion_chain",
            net_sensor    = net_sensor,
            host_sensor   = host_sensor,
            alert_manager = alert_manager,
            engine        = engine,
            simulator     = simulator,
            metrics       = metrics,
            attack_fn     = simulator.scenario_full_intrusion_chain,
        )

    finally:
        bus.stop()
        net_sensor.stop()
        host_sensor.stop()
        engine.stop()

    metrics.print_report()
    metrics.save_report("logs/metrics_report.json")
    print("Alerts written to: logs/alerts.jsonl")
    print("Metrics saved to : logs/metrics_report.json")


if __name__ == "__main__":
    run_all_experiments()
