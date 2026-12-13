import os
import sys
import json
import time
import asyncio
import threading
from typing import List, Dict

# Ensure backend directory is in sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# Allow Django ORM calls inside background async thread loop
os.environ["DJANGO_ALLOW_ASYNC_UNSAFE"] = "true"

from app.monitoring.system_monitor import get_system_metrics
from app.monitoring.network_monitor import NetworkMonitor
from app.monitoring.process_monitor import get_running_processes
from app.monitoring.connection_monitor import get_network_connections
from app.ml.predict import ThreatPredictor
from app.ml.rakshak_decision import RakshakDecisionEngine
from . import db_service

CIC_FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "Packet Length Std"
]

SETTINGS = {
    "auto_response_kill_process": True,
    "auto_response_block_ip": False,
    "cpu_threshold": 80.0,
    "failed_login_threshold": 5,
    "scan_interval": 3.0
}

SIMULATION_STATE = {
    "type": None,  # Can be "DoS", "PortScan", "BruteForce", "Malware", or None
    "duration": 0,
    "failed_logins": 0
}

predictor = ThreatPredictor()
decision_engine = RakshakDecisionEngine()
net_monitor = NetworkMonitor()

LATEST_PAYLOAD = {}
PAYLOAD_LOCK = threading.Lock()

class ConnectionManager:
    def __init__(self):
        self.active_connections = set()
        self.loop = None

    def add(self, ws):
        self.active_connections.add(ws)

    def remove(self, ws):
        self.active_connections.discard(ws)

    async def broadcast(self, message: dict):
        if not self.active_connections:
            return
        msg_str = json.dumps(message)
        dead = []
        for ws in list(self.active_connections):
            try:
                # WebSocket send
                await ws.send_text(msg_str)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.remove(ws)

manager = ConnectionManager()
_monitor_thread_started = False
_thread_lock = threading.Lock()

def get_latest_snapshot():
    with PAYLOAD_LOCK:
        return dict(LATEST_PAYLOAD)

def start_telemetry_thread():
    global _monitor_thread_started
    with _thread_lock:
        if _monitor_thread_started:
            return
        _monitor_thread_started = True
        t = threading.Thread(target=_run_loop, daemon=True, name="AegisTelemetryDaemon")
        t.start()
        print("[+] Aegis Background Telemetry Daemon started successfully.")

def _run_loop():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    manager.loop = loop
    loop.run_until_complete(_monitor_tick())

async def _monitor_tick():
    global SIMULATION_STATE
    net_monitor.start()
    db_service.seed_initial_data()

    while True:
        try:
            # 1. Gather Telemetry
            sys_metrics = get_system_metrics()
            net_metrics = net_monitor.get_metrics()
            proc_metrics = get_running_processes(limit=12)
            conn_metrics = get_network_connections()

            # 2. Extract features
            cpu = sys_metrics["cpu_usage"]
            ram = sys_metrics["ram_usage"]
            pps = net_metrics["packets_per_sec"]
            incoming = net_metrics["incoming_traffic_mbps"]
            outgoing = net_metrics["outgoing_traffic_mbps"]
            open_ports = conn_metrics["open_ports"]
            conn_rate = round(len(conn_metrics["connections_list"]) * 1.5, 1)
            unknown_procs = proc_metrics["unknown_process_count"]

            # 3. Attack Simulation overrides
            sim_type = SIMULATION_STATE["type"]
            if sim_type:
                SIMULATION_STATE["duration"] -= 1
                if SIMULATION_STATE["duration"] <= 0:
                    SIMULATION_STATE["type"] = None
                    SIMULATION_STATE["failed_logins"] = 0
                    print("Simulation ended.")

                if sim_type == "DoS":
                    cpu = 92.5
                    pps = 6800.0
                    incoming = 320.0
                    conn_rate = 85.0
                elif sim_type == "PortScan":
                    open_ports = 78
                    conn_rate = 520.0
                    pps = 920.0
                elif sim_type == "BruteForce":
                    SIMULATION_STATE["failed_logins"] = 12
                elif sim_type == "Malware":
                    cpu = 88.0
                    ram = 82.5
                    unknown_procs = 7
                    proc_metrics["processes_list"].insert(0, {
                        "pid": 9999,
                        "name": "malicious_script.py",
                        "cpu": 82.0,
                        "memory": "250.0 MB",
                        "memory_bytes": 250000000,
                        "user": "Administrator",
                        "status": "Threat"
                    })

            # 4. Feature vector creation
            cic = dict(net_metrics["cic_features"])
            if sim_type == "DoS":
                cic["Flow Packets/s"] = pps
                cic["Flow Bytes/s"] = incoming * 1024 * 1024 / 8
            elif sim_type == "PortScan":
                cic["Total Fwd Packets"] = max(cic["Total Fwd Packets"], conn_rate)
                cic["Flow Packets/s"] = pps
            elif sim_type == "BruteForce":
                cic["Flow Packets/s"] = max(cic["Flow Packets/s"], 10.0)
                cic["Total Fwd Packets"] = max(cic["Total Fwd Packets"], 15.0)
            elif sim_type == "Malware":
                cic["Flow Bytes/s"] = max(cic["Flow Bytes/s"], outgoing * 1024 * 1024 / 8)

            features = [cic.get(name, 0.0) for name in CIC_FEATURE_COLUMNS]

            # 5. ML Threat Prediction & Central Decision Arbiter
            decision_data = decision_engine.evaluate(
                network_features=features,
                process_malware_flag=(sim_type == "Malware" or unknown_procs > 0),
                simulation_type=sim_type
            )

            prediction_result = {
                "prediction": decision_data["attack"],
                "decision": decision_data["decision"],   # NORMAL | ATTACK | MALWARE
                "confidence": decision_data["confidence"],
                "severity": decision_data["severity"],
                "risk_score": decision_data["risk_score"],
                "active_engine": decision_data["active_engine"],
                "method": decision_data["network_engine"]["method"]
            }

            timestamp = time.strftime("%H:%M:%S")
            full_timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

            # 6. Auto response logic
            action_taken = "None"
            alert_triggered = False

            if decision_data["decision"] != "NORMAL":
                alert_triggered = True
                if prediction_result["severity"] in ["Critical", "High"]:
                    if SETTINGS["auto_response_kill_process"] and (unknown_procs > 0 or sim_type == "Malware" or decision_data["decision"] == "MALWARE"):
                        action_taken = "Suspicious Process Terminated"
                        if sim_type == "Malware":
                            SIMULATION_STATE["type"] = None
                    elif SETTINGS["auto_response_block_ip"] and (sim_type == "DoS" or pps > 1000):
                        action_taken = "Attacking IP Blocked"
                        attack_ip = "192.168.1.100" if sim_type == "DoS" else "185.220.101.5"
                        db_service.add_blocked_ip(attack_ip)
                    else:
                        action_taken = "Alert Sent to Administrator"

            # 7. Save log if threat detected
            log_entry = {
                "time": timestamp,
                "full_timestamp": full_timestamp,
                "attack": prediction_result["prediction"],
                "decision": decision_data["decision"],
                "confidence": f"{prediction_result['confidence']}%",
                "severity": prediction_result["severity"],
                "risk_score": prediction_result["risk_score"],
                "action": action_taken,
                "system_status": sys_metrics["status"]
            }

            if alert_triggered:
                db_service.save_log(log_entry)

            history_logs = db_service.load_logs(limit=25)
            blocked_ips = db_service.load_blocked_ips()
            db_stat = db_service.get_connection_status()

            payload = {
                "system": sys_metrics,
                "network": net_metrics,
                "processes": proc_metrics["processes_list"],
                "connections": conn_metrics["connections_list"][:12],
                "prediction": prediction_result,
                "rakshak_decision": decision_data,
                "decision": decision_data["decision"],
                "latest_log": log_entry if alert_triggered else None,
                "history_logs": history_logs[:15],
                "blocked_ips_count": len(blocked_ips),
                "blocked_ips": blocked_ips,
                "simulation": SIMULATION_STATE["type"],
                "db_status": db_stat,
                "unread_notifications": db_service.get_unread_alerts_count()
            }

            with PAYLOAD_LOCK:
                LATEST_PAYLOAD.clear()
                LATEST_PAYLOAD.update(payload)

            # Broadcast to WebSocket clients
            await manager.broadcast(payload)

        except Exception as e:
            print(f"[-] Telemetry cycle error: {e}")

        await asyncio.sleep(SETTINGS["scan_interval"])
