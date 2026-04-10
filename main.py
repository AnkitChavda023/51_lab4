
import sys
import os
import argparse
import logging
import time

# ensure project root is on path
sys.path.insert(0, os.path.dirname(__file__))

logging.basicConfig(
    level  = logging.INFO,
    format = "%(asctime)s  %(name)-25s %(levelname)-8s %(message)s",
    datefmt= "%H:%M:%S",
)
logger = logging.getLogger("ids.main")


def parse_args():
    p = argparse.ArgumentParser(description="Lightweight Multi-Source IDS")
    p.add_argument("--mode", choices=["run", "demo", "experiment"],
                   default="experiment",
                   help="Execution mode (default: experiment)")
    p.add_argument("--scenario",
                   choices=["brute_force", "port_scan", "noise_injection",
                             "replay_attack", "sensor_failure",
                             "full_intrusion_chain"],
                   default="full_intrusion_chain",
                   help="Which scenario to run in demo mode")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p.parse_args()


def main():
    args = parse_args()
    logging.getLogger().setLevel(getattr(logging, args.log_level))

    print("""
╔══════════════════════════════════════════════════════════╗
║        Lightweight Multi-Source IDS  v1.0                ║
║  Network + Host correlation with statistical anomaly     ║
╚══════════════════════════════════════════════════════════╝
""")

    if args.mode == "experiment":
        from experiments.run_experiments import run_all_experiments
        run_all_experiments()

    elif args.mode == "demo":
        from utils.event_bus import bus
        from utils.metrics import MetricsCollector
        from sensors.network_sensor import NetworkSensor
        from sensors.host_sensor import HostSensor
        from engine.correlation_engine import CorrelationEngine
        from alerts.alert_manager import AlertManager
        from simulator.attack_simulator import AttackSimulator
        from experiments.run_experiments import run_experiment, SCENARIO_TRUE_RULES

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

        fn_map = {
            "brute_force"          : lambda: simulator.scenario_brute_force(),
            "port_scan"            : lambda: simulator.scenario_port_scan(),
            "noise_injection"      : lambda: simulator.scenario_noise_injection(),
            "replay_attack"        : lambda: simulator.scenario_replay_attack(),
            "sensor_failure"       : lambda: simulator.scenario_sensor_failure(),
            "full_intrusion_chain" : simulator.scenario_full_intrusion_chain,
        }

        try:
            run_experiment(
                scenario_name = args.scenario,
                net_sensor    = net_sensor,
                host_sensor   = host_sensor,
                alert_manager = alert_manager,
                engine        = engine,
                simulator     = simulator,
                metrics       = metrics,
                attack_fn     = fn_map[args.scenario],
            )
        finally:
            bus.stop()
            net_sensor.stop()
            host_sensor.stop()
            engine.stop()

        metrics.print_report()

    elif args.mode == "run":
        logger.info("Live mode — waiting for events (Ctrl-C to stop)")
        from utils.event_bus import bus
        from sensors.network_sensor import NetworkSensor
        from sensors.host_sensor import HostSensor
        from engine.correlation_engine import CorrelationEngine
        from alerts.alert_manager import AlertManager

        alert_manager = AlertManager(log_file="logs/alerts.jsonl")
        net_sensor    = NetworkSensor()
        host_sensor   = HostSensor()
        engine        = CorrelationEngine(alert_manager)

        bus.start()
        net_sensor.start()
        host_sensor.start()
        engine.start()

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("Shutting down…")
        finally:
            bus.stop()
            net_sensor.stop()
            host_sensor.stop()
            engine.stop()


if __name__ == "__main__":
    main()